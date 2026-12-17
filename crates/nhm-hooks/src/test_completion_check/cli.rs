//! CLI subcommand handlers for `Test-Completion-Check`.

use std::path::Path;

use chrono::Utc;
use nhm_core::git_meta::get_repository_state_evidence;
use nhm_core::hash::short_hash;
use nhm_core::paths::normalize_path;
use regex::Regex;
use serde_json::json;

use crate::common::hookmaker_state_dir;

use super::audit::export_completion_evidence_audit;
use super::evidence::{convert_to_utc_time, val_str};
use super::ledger::CompletionLedger;
use super::recovery::{
    get_disposition_authorization, read_disposition_document, set_verified_incident_recovery,
};

/// CLI handler for `-ResolveIncident`, `-AuditEvidence`, and `-DispositionRequest`.
pub fn resolve_incident_cli(
    incident_key: &str,
    recovery_run_id: &str,
    project_root: &str,
    reason: &str,
) -> Result<(), String> {
    let re_key = Regex::new(r"^[a-fA-F0-9]{10}$").map_err(|e| e.to_string())?;
    let re_run = Regex::new(r"^[A-Za-z0-9._-]{1,128}$").map_err(|e| e.to_string())?;
    if !re_key.is_match(incident_key)
        || !re_run.is_match(recovery_run_id)
        || project_root.trim().is_empty()
        || reason.trim().len() < 80
    {
        return Err("Recovery: --resolve-incident <key> --recovery-run-id <verified ID> --project-root <dir> --reason >=80 UTF-8 bytes.".to_owned());
    }
    let key = incident_key.to_ascii_lowercase();
    let state_dir =
        hookmaker_state_dir().ok_or_else(|| "State directory unavailable.".to_owned())?;
    let pk = short_hash(&normalize_path(project_root).to_lowercase());
    let mut ledger = CompletionLedger::load(&state_dir, project_root, &pk, 12);
    ledger.save_with_lock(true, |l| {
        set_verified_incident_recovery(l, &key, recovery_run_id, reason)
    })?;
    println!(
        "Recovery association recorded for incident {key}. Current-run evidence checks remain independent."
    );
    Ok(())
}

pub fn audit_evidence_cli(project_root: &str, audit_path: &Path) -> Result<(), String> {
    let state_dir =
        hookmaker_state_dir().ok_or_else(|| "State directory unavailable.".to_owned())?;
    let pk = short_hash(&normalize_path(project_root).to_lowercase());
    let repo_state = get_repository_state_evidence(project_root);
    export_completion_evidence_audit(audit_path, &state_dir, &pk, 12, &repo_state)
}

pub fn apply_disposition_cli(
    project_root: &str,
    request_path: &Path,
    transcript_path: &Path,
    record_id: &str,
) -> Result<(), String> {
    let req = read_disposition_document(request_path)?;
    let d = &req.doc;
    let created = convert_to_utc_time(d.get("createdUtc"))
        .ok_or_else(|| "Disposition: invalid/missing exact identity/reason/time.".to_owned())?;
    let _auth = get_disposition_authorization(
        transcript_path,
        record_id,
        &req.sha256,
        project_root,
        created,
    )?;
    let state_dir =
        hookmaker_state_dir().ok_or_else(|| "State directory unavailable.".to_owned())?;
    let pk = short_hash(&normalize_path(project_root).to_lowercase());
    let mut ledger = CompletionLedger::load(&state_dir, project_root, &pk, 12);
    let rid = val_str(d, "runId");
    ledger.save_with_lock(true, |l| {
        l.historical_dispositions.insert(
            rid.clone(),
            json!({
                "schema": 1,
                "runId": rid,
                "projectRoot": normalize_path(project_root),
                "disposition": val_str(d, "disposition"),
                "requestPath": req.path,
                "requestSha256": req.sha256,
                "evidencePath": val_str(d, "evidencePath"),
                "evidenceSha256": val_str(d, "evidenceSha256"),
                "receiptSha256": val_str(d, "receiptSha256"),
                "authorization": _auth,
                "recordedUtc": Utc::now().to_rfc3339(),
            }),
        );
        Ok(())
    })?;
    println!("Historical disposition saved; original kept. No recovery/PASS/current proof.");
    Ok(())
}
