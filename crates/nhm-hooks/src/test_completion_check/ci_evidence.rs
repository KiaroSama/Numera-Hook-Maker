//! Port of `_cievidence.ps1`, `_failedrun.ps1`, `_failureadmission.ps1`, and `_diagnostic.ps1`.

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_core::clock::{Duration, Utc};
use nhm_core::git_meta::{RepositoryStateEvidence, get_git_hub_repository};
use nhm_core::hash::{sha256_hex, short_hash};
use nhm_core::paths::normalize_path;
use nhm_protocol::ci_provenance::read_ci_provenance;
use nhm_protocol::client::HookInput;
use nhm_protocol::delivery::{
    DeliveryClaimOutcome, get_delivery_hash, get_delivery_identity, invoke_delivery_claim,
};
use nhm_protocol::scope::is_reparse_or_symlink;
use serde_json::Value;

use super::evidence::{
    convert_to_utc_time, get_observed_fingerprint, get_result_incident_key,
    test_result_matches_observed, val_str,
};
use super::ledger::CompletionLedger;

pub struct FailedRunVerdict {
    pub blocking: bool,
    pub lines: Vec<String>,
}

pub(super) fn incident_command(key: &str, project_root: &str) -> String {
    let quote = crate::cross_project_sync::route_state::convert_to_sync_command_argument;
    let invoke = if cfg!(windows) { "& " } else { "" };
    format!(
        "{invoke}{} hook Test-Completion-Check --resolve-incident {} --recovery-run-id {} --project-root {} --reason {}",
        quote("Numera Hook Maker"),
        quote(key),
        quote("<id>"),
        quote(project_root),
        quote("<>=80B verified repair>")
    )
}

pub fn test_ci_cleared_failure(
    project_root: &str,
    failure_ended_utc: Option<Utc>,
    state_dir: &Path,
) -> Result<String, String> {
    let Some(end) = failure_ended_utc else {
        return Err("no failure end time".to_owned());
    };
    let Some(repo) = get_git_hub_repository(project_root) else {
        return Err("no GitHub remote".to_owned());
    };
    if repo.repository.trim().is_empty() {
        return Err("no GitHub remote".to_owned());
    }
    let head_out = Command::new("git")
        .args(["-C", project_root, "rev-parse", "HEAD"])
        .output()
        .map_err(|_| "HEAD unknown".to_owned())?;
    let head = String::from_utf8_lossy(&head_out.stdout).trim().to_owned();
    if !head_out.status.success() || head.is_empty() {
        return Err("HEAD unknown".to_owned());
    }
    let dirty_out = Command::new("git")
        .args(["-C", project_root, "status", "--porcelain"])
        .output()
        .map_err(|_| "working tree unreadable".to_owned())?;
    if !dirty_out.status.success() {
        return Err("working tree unreadable".to_owned());
    }
    if !String::from_utf8_lossy(&dirty_out.stdout).trim().is_empty() {
        return Err("dirty tree: CI cannot verify".to_owned());
    }
    let key = short_hash(&format!(
        "{}|{}",
        project_root.to_lowercase(),
        repo.repository.to_lowercase()
    ));
    let ci_path = state_dir.join(format!("CiStatusCheck-{key}.txt"));
    if !ci_path.is_file() {
        return Err("no CI observation".to_owned());
    }
    let Ok(raw) = fs::read_to_string(&ci_path) else {
        return Err("CI observation unreadable".to_owned());
    };
    let lines: Vec<String> = raw.lines().map(str::to_owned).collect();
    let end_iso = end.to_rfc3339();
    if read_ci_provenance(&lines, &repo.repository, &head, Some(&end_iso)).is_none() {
        return Err("CI provenance missing/stale/mismatched or predates failure".to_owned());
    }
    Ok(head)
}

pub fn resolve_failed_run_verdict(
    doc: &Value,
    path: &str,
    last_progress: &str,
    project_root: &str,
    allow_ci_recovery: bool,
    no_ci_recovery_reason: &str,
    ledger: &mut CompletionLedger,
) -> FailedRunVerdict {
    let exit_code = val_str(doc, "exitCode");
    let key = get_result_incident_key(doc, path);
    if !allow_ci_recovery {
        return FailedRunVerdict {
            blocking: true,
            lines: vec![
                format!(
                    "failed runId={}; cmd={}; ended={}; failedField={}; exit={}.",
                    val_str(doc, "runId"),
                    val_str(doc, "commandFingerprint"),
                    val_str(doc, "endedUtc"),
                    no_ci_recovery_reason,
                    exit_code
                ),
                "Retain receipt; SAME COMPLETE argv/scope, unrelated CI!=repair.".to_owned(),
            ],
        };
    }
    let ended = convert_to_utc_time(doc.get("endedUtc"));
    match test_ci_cleared_failure(project_root, ended, &ledger.state_dir) {
        Ok(sha) => {
            if !key.is_empty() {
                ledger.add_resolved_incident(&key);
            }
            let short = &sha[..sha.len().min(7)];
            // V106 111.md fix: CI green supersedes completed local failure; never advertise local CI/test fallback.
            FailedRunVerdict {
                blocking: false,
                lines: vec![format!(
                    "guarded failure exit={exit_code}, CI green for {short} (clean HEAD). CI green; wait until all checks pass and fix remaining failures in one batch."
                )],
            }
        }
        Err(why) => FailedRunVerdict {
            blocking: true,
            lines: vec![
                format!("latest guarded run FAILED, exit={exit_code}."),
                if last_progress.is_empty() {
                    "No progress.".to_owned()
                } else {
                    format!("Progress: {last_progress}")
                },
                "Wait until ALL checks finish, collect every failure, fix all in one batch, then rerun SAME \"Numera Hook Maker\" run-tests-guarded overall=ok or clean-HEAD CI; no weaker assertions/exits, unresolved!=pass.".to_owned(),
                format!("CI: {why}."),
                format!("SAME WHOLE argv green survives edits, three suites!=one. {}", incident_command(&key, project_root)),
            ],
        },
    }
}

pub fn get_failed_receipt_delivery_claim(
    input: &HookInput,
    doc: &Value,
    path: &str,
    evidence_paths: &[String],
    state_dir: &Path,
) -> Option<DeliveryClaimOutcome> {
    let input_val = input.to_value();
    let identity = get_delivery_identity(&input_val);
    if identity.is_empty() {
        return None;
    }
    let snapshot = get_failed_receipt_delivery_fingerprint(input, doc, path, evidence_paths)?;
    let root = normalize_path(input.cwd.as_deref().unwrap_or(""));
    let key = get_delivery_hash(&root.to_lowercase());
    let reservation = state_dir.join(format!("FailedReceiptDelivery-{key}.json"));
    invoke_delivery_claim(
        &reservation,
        &format!("{identity}|{snapshot}"),
        &snapshot,
        -1,
        false,
    )
    .ok()
}

pub fn get_failed_receipt_delivery_fingerprint(
    input: &HookInput,
    doc: &Value,
    path: &str,
    evidence_paths: &[String],
) -> Option<String> {
    let exit_code = doc
        .get("exitCode")
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
        })
        .unwrap_or(0);
    let leaks_empty = doc
        .get("leakedProcessIds")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty);
    let cwd = input.cwd.as_deref().unwrap_or("");
    let same_path = |a: &str, b: &str| {
        if cfg!(windows) {
            a.eq_ignore_ascii_case(b)
        } else {
            a == b
        }
    };
    if !matches!(doc.get("schema").and_then(Value::as_i64), Some(2 | 3))
        || val_str(doc, "overall") != "failed"
        || exit_code == 0
        || doc.get("terminated").and_then(Value::as_bool) != Some(false)
        || !leaks_empty
        || !same_path(
            &normalize_path(&val_str(doc, "workingDirectory")),
            &normalize_path(cwd),
        )
    {
        return None;
    }

    let mut unique = HashSet::new();
    let mut paths = Vec::new();
    for ep in evidence_paths {
        let norm = normalize_path(ep);
        if unique.insert(if cfg!(windows) {
            norm.to_ascii_lowercase()
        } else {
            norm.clone()
        }) {
            paths.push(norm);
            if paths.len() > 1024 {
                return None;
            }
        }
    }
    paths.sort_by_key(|p| {
        if cfg!(windows) {
            p.to_ascii_lowercase()
        } else {
            p.clone()
        }
    });
    let norm_path = normalize_path(path);
    if paths.is_empty() || !paths.iter().any(|p| same_path(p, &norm_path)) {
        return None;
    }

    let mut pins = Vec::new();
    let mut total_bytes = 0u64;
    for entry in &paths {
        let ep = Path::new(entry);
        let meta = fs::symlink_metadata(ep).ok()?;
        if meta.is_dir() || meta.len() > 1_048_576 || is_reparse_or_symlink(ep) {
            return None;
        }
        total_bytes += meta.len();
        if total_bytes > 16_777_216 {
            return None;
        }
        let bytes = fs::read(ep).ok()?;
        if bytes.len() as u64 != meta.len() {
            return None;
        }
        let text = std::str::from_utf8(&bytes).ok()?;
        let parsed: Value = serde_json::from_str(text.trim_start_matches('\u{feff}')).ok()?;
        if !parsed.is_object() {
            return None;
        }
        if same_path(entry, &norm_path)
            && serde_json::to_string(&parsed).ok()? != serde_json::to_string(doc).ok()?
        {
            return None;
        }
        let hash = sha256_hex(&bytes);
        pins.push(format!(
            "{}|{}",
            if cfg!(windows) {
                entry.to_lowercase()
            } else {
                entry.clone()
            },
            hash
        ));
    }
    Some(get_delivery_hash(&pins.join("\n")))
}

pub fn get_observation_matching_field(
    observed: Option<&Value>,
    result: Option<&Value>,
    state_fp: &str,
) -> String {
    let Some(res) = result else {
        return "resultDocument:missing".to_owned();
    };
    let Some(obs) = observed else {
        return "resultDocument:missing".to_owned();
    };
    for name in ["commandFingerprint", "projectFingerprint"] {
        if val_str(res, name).trim().is_empty() {
            return format!("{name}:missing");
        }
    }
    let Some(started) = convert_to_utc_time(res.get("startedUtc")) else {
        return "startedUtc:invalid".to_owned();
    };
    let Some(ended) = convert_to_utc_time(res.get("endedUtc")) else {
        return "endedUtc:invalid".to_owned();
    };
    if val_str(res, "commandFingerprint") != val_str(obs, "commandFingerprint") {
        return "commandFingerprint:mismatch".to_owned();
    }
    if val_str(res, "projectFingerprint") != get_observed_fingerprint(obs) {
        return "projectFingerprint:mismatch".to_owned();
    }
    if !state_fp.is_empty() && val_str(res, "projectFingerprint") != state_fp {
        return "repositoryStateFingerprint:mismatch".to_owned();
    }
    if let Some(at) = convert_to_utc_time(obs.get("observedUtc"))
        && started < at - Duration::from_secs(2)
    {
        return "startedUtc:beforeObservation".to_owned();
    }
    if ended < started - Duration::from_secs(2) {
        return "endedUtc:beforeStart".to_owned();
    }
    if obs.get("runIdControlled").and_then(Value::as_bool) == Some(true)
        && val_str(res, "runId") != val_str(obs, "runId")
    {
        return "runId:mismatch".to_owned();
    }
    "resultAssignment:alreadyConsumedOrUnproven".to_owned()
}

pub fn get_unresolved_observation_lines(
    observed: Option<&Value>,
    result: Option<&Value>,
    state: &RepositoryStateEvidence,
    fresh: bool,
    project_root: &str,
    evidence_minutes: i64,
) -> Vec<String> {
    let mut field = get_observation_matching_field(observed, result, &state.binding_fingerprint);
    if state.state == "unavailable" && field == "resultAssignment:alreadyConsumedOrUnproven" {
        field = "repositoryStateFingerprint:unavailable".to_owned();
    }
    if state.state != "unavailable"
        && let (Some(o), Some(r)) = (observed, result)
        && test_result_matches_observed(r, o, &state.binding_fingerprint)
    {
        field = if !fresh {
            "recordedUtc:STALE".to_owned()
        } else {
            format!("overall:{}", val_str(r, "overall"))
        };
    }

    let mut lines = Vec::new();
    if result.is_none() {
        lines.push("exact observation lacks guarded result.".to_owned());
    }
    if field == "recordedUtc:STALE" {
        lines.push(format!("STALE >{evidence_minutes}min."));
    }
    if observed.is_some_and(|o| o.get("guarded").and_then(Value::as_bool) == Some(false)) {
        lines.push("UNGUARDED: no owner/bound.".to_owned());
    }
    let obs_at = observed
        .and_then(|o| convert_to_utc_time(o.get("observedUtc")))
        .map(|t| t.to_rfc3339())
        .unwrap_or_else(|| "<invalid or missing>".to_owned());
    lines.push(format!(
        "UNRESOLVED; runId={}; commandFingerprint={}; observedUtc={}; failedField={}.",
        observed.map(|o| val_str(o, "runId")).unwrap_or_default(),
        observed
            .map(|o| val_str(o, "commandFingerprint"))
            .unwrap_or_default(),
        obs_at,
        field
    ));
    lines.push("Missing/different run/argv/state!=pass; prove scope.".to_owned());
    lines.push(format!(
        "Repository={}; key={}; cand={}; overall={}.",
        state.state,
        state.project_key,
        result.map(|r| val_str(r, "runId")).unwrap_or_default(),
        result.map(|r| val_str(r, "overall")).unwrap_or_default()
    ));
    if state.state == "available"
        && observed
            .is_some_and(|o| get_observed_fingerprint(o) == state.repository_state_fingerprint)
    {
        lines.push("CURRENT needs same scope.".to_owned());
    }
    if state.state == "unavailable" {
        lines.push(format!(
            "Access={}; owner consent required.",
            state.diagnosis
        ));
        lines.push(
            "Git read only; keep failures, no trust/ACL/owner edits; unrelated!=identity."
                .to_owned(),
        );
    }
    lines.push(
        "Recovery: paired SAME COMPLETE argv + consent; no backfill/delete, UNKNOWN!=SUCCESS."
            .to_owned(),
    );
    lines.push(format!(
        "Audit: \"Numera Hook Maker\" hook Test-Completion-Check --audit-evidence --project-root \"{project_root}\" --audit-path \"<JSON>\"."
    ));
    lines
}
