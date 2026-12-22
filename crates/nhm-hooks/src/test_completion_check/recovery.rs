//! Port of `hooks/Test-Completion-Check/_recovery.ps1` + `_disposition.ps1` + `_dispositionauthorization.ps1`.

use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use nhm_core::clock::{Duration, Utc};
use nhm_core::git_meta::{RepositoryStateEvidence, get_repository_state_evidence};
use nhm_core::paths::normalize_path;
use nhm_core::process_tree::test_process_gone;
use nhm_protocol::scope::is_reparse_or_symlink;
use regex::Regex;
use serde_json::{Value, json};

use super::evidence::{
    RecoveryReceipt, StateEntry, convert_to_utc_time, get_active_marker_state,
    get_completion_state_entries_for_project, get_result_incident_key,
    load_process_snapshot_cached, non_empty_leaks, read_recovery_receipt, val_str,
};
use super::ledger::{CompletionLedger, MAX_RESOLVED_INCIDENTS, MIN_NOTE_BYTES, get_note_text};

pub fn test_recovery_receipt_retained(ledger: &CompletionLedger, run_id: &str) -> bool {
    if run_id.is_empty() {
        return false;
    }
    ledger.recovery_associations.values().any(|a| {
        val_str(a, "negativeRunId") == run_id
            || val_str(a, "recoveryRunId") == run_id
            || a.get("negativeReceipts")
                .and_then(Value::as_array)
                .is_some_and(|arr| arr.iter().any(|r| val_str(r, "runId") == run_id))
    })
}

pub fn set_verified_incident_recovery(
    ledger: &mut CompletionLedger,
    incident_key: &str,
    recovery_run_id: &str,
    reason: &str,
) -> Result<(), String> {
    let access = get_repository_state_evidence(&ledger.cwd);
    if access.state == "unavailable" {
        return Err(format!(
            "Recovery requires verified repository read access; diagnosis={}. Originals remain unchanged.",
            access.diagnosis
        ));
    }
    let mut malformed = Vec::new();
    let entries = get_completion_state_entries_for_project(
        &ledger.state_dir,
        &ledger.project_key,
        "result",
        Some(&ledger.cwd),
        &mut malformed,
    );
    if !malformed.is_empty() {
        return Err("Malformed evidence: recovery refused; originals retained.".to_owned());
    }
    let neg_matches: Vec<&StateEntry> = entries
        .iter()
        .filter(|e| get_result_incident_key(&e.doc, &e.path) == incident_key)
        .collect();
    let rec_matches: Vec<&StateEntry> = entries
        .iter()
        .filter(|e| val_str(&e.doc, "runId") == recovery_run_id)
        .collect();
    if neg_matches.is_empty() || neg_matches.len() > 50 || rec_matches.len() != 1 {
        return Err("Recovery: bounded original group + ONE requested run-ID receipt.".to_owned());
    }
    let mut negatives: Vec<RecoveryReceipt> = neg_matches
        .iter()
        .map(|e| read_recovery_receipt(Path::new(&e.path)))
        .collect::<Result<_, _>>()?;
    negatives.sort_by_key(|a| val_str(&a.doc, "runId"));
    let negative = &negatives[0];
    let recovery = read_recovery_receipt(Path::new(&rec_matches[0].path))?;
    if get_result_incident_key(&negative.doc, &negative.path) != incident_key
        || val_str(&recovery.doc, "runId") != recovery_run_id
    {
        return Err("Receipt changed; await writer, retry.".to_owned());
    }
    for r in negatives.iter().chain(std::iter::once(&recovery)) {
        let wd = val_str(&r.doc, "workingDirectory");
        if wd.trim().is_empty()
            || !normalize_path(&wd).eq_ignore_ascii_case(&normalize_path(&ledger.cwd))
        {
            return Err("Original/recovery root != exact project.".to_owned());
        }
    }
    let mut pins = Vec::new();
    let mut ids = HashSet::new();
    for orig in &negatives {
        let id = val_str(&orig.doc, "runId");
        if get_result_incident_key(&orig.doc, &orig.path) != incident_key
            || id.trim().is_empty()
            || !ids.insert(id.clone())
            || id == recovery_run_id
        {
            return Err("Originals: same incident, distinct IDs, not recovery.".to_owned());
        }
        pins.push(json!({
            "runId": id,
            "receiptSha256": orig.sha256,
            "commandFingerprint": val_str(&orig.doc, "commandFingerprint"),
            "projectFingerprint": val_str(&orig.doc, "projectFingerprint"),
            "endedUtc": orig.doc.get("endedUtc").cloned().unwrap_or(Value::Null),
        }));
    }

    let neg_id = val_str(&negative.doc, "runId");
    let rec_fp = val_str(&recovery.doc, "projectFingerprint");
    let rec_cmd = val_str(&recovery.doc, "commandFingerprint");
    if neg_id.trim().is_empty() {
        return Err("Original runId missing; incident/recovery indistinguishable.".to_owned());
    }
    if neg_id == recovery_run_id {
        return Err("Same incident/recovery ID; need distinct later clean run.".to_owned());
    }
    if rec_cmd.trim().is_empty() {
        return Err("commandFingerprint missing: UNKNOWN. New run ID via \"Numera Hook Maker\" run-tests-guarded.".to_owned());
    }
    if rec_fp.trim().is_empty() {
        return Err("projectFingerprint missing: use Test-Run-Guard replacement/valid -ProjectFingerprint/new run ID.".to_owned());
    }
    let exit_ok = recovery.doc.get("exitCode").and_then(Value::as_i64) == Some(0);
    let leaks_empty = recovery
        .doc
        .get("leakedProcessIds")
        .and_then(Value::as_array)
        .is_some_and(Vec::is_empty);
    if val_str(&recovery.doc, "overall") != "ok"
        || !exit_ok
        || recovery.doc.get("terminated").and_then(Value::as_bool) != Some(false)
        || !leaks_empty
    {
        return Err(
            "Recovery requires overall=ok/exitCode=0/terminated=false/leakedProcessIds=[]."
                .to_owned(),
        );
    }
    let Some(rec_start) = convert_to_utc_time(recovery.doc.get("startedUtc")) else {
        return Err(
            "Recovery: strictly after incident end; valid ordered nonfuture timestamps.".to_owned(),
        );
    };
    let Some(rec_end) = convert_to_utc_time(recovery.doc.get("endedUtc")) else {
        return Err(
            "Recovery: strictly after incident end; valid ordered nonfuture timestamps.".to_owned(),
        );
    };
    if rec_end < rec_start || rec_end > Utc::now() + Duration::from_secs(2) {
        return Err(
            "Recovery: strictly after incident end; valid ordered nonfuture timestamps.".to_owned(),
        );
    }

    let snap = load_process_snapshot_cached();
    let actives = get_completion_state_entries_for_project(
        &ledger.state_dir,
        &ledger.project_key,
        "active",
        Some(&ledger.cwd),
        &mut malformed,
    );
    if !malformed.is_empty() {
        return Err("Malformed active evidence prevents recovery admission.".to_owned());
    }
    for act in &actives {
        let st = get_active_marker_state(
            &act.doc,
            &act.path,
            ledger.active_marker_max_hours,
            &entries,
            snap.as_deref(),
        );
        if st.state == "live" {
            return Err("A guarded run is still active for this project. Recovery cannot be recorded while owned work is running.".to_owned());
        }
        if matches!(st.state, "died" | "unknown") {
            return Err("An active marker has unresolved ownership or outcome; recovery cannot certify unfinished work.".to_owned());
        }
    }
    for orig in &negatives {
        let Some(neg_end) = convert_to_utc_time(orig.doc.get("endedUtc")) else {
            return Err("Recovery starts strictly after ALL incident originals ended.".to_owned());
        };
        if rec_start <= neg_end {
            return Err("Recovery starts strictly after ALL incident originals ended.".to_owned());
        }
        let identities = super::evidence::leaked_identities(&orig.doc);
        if orig.doc.get("leakedProcessIdentities").is_some() && identities.is_none() {
            return Err(
                "Leaked process identities are inconsistent; recovery unverified.".to_owned(),
            );
        }
        if orig.doc.get("leakCheckComplete").and_then(Value::as_bool) == Some(false) {
            return Err("Leaked process inventory was incomplete; recovery unverified.".to_owned());
        }
        for lk in non_empty_leaks(&orig.doc) {
            let pid: i64 =
                lk.parse().ok().filter(|&p| p > 0).ok_or_else(|| {
                    "A recorded leaked process ID cannot be validated.".to_owned()
                })?;
            let expected = identities
                .as_ref()
                .and_then(|rows| rows.iter().find(|row| i64::from(row.id) == pid))
                .map(|row| row.created);
            if !test_process_gone(pid, expected) {
                return Err("Leaked PID present/ownership uncertain: verify identity + cleanup before recovery.".to_owned());
            }
        }
    }
    for r in negatives.iter().chain(std::iter::once(&recovery)) {
        if read_recovery_receipt(Path::new(&r.path))?.sha256 != r.sha256 {
            return Err("Receipt changed during recovery validation.".to_owned());
        }
    }
    if let Some(pending) = ledger.pending_notes.get(incident_key)
        && !ledger.test_note_obligation_actionable(pending)
    {
        return Err(
            "Legacy origin UNKNOWN: audit first; grouped recovery cannot invent/retire it."
                .to_owned(),
        );
    }

    let repeat_assoc = ledger.recovery_associations.contains_key(incident_key);
    if repeat_assoc {
        let prior = &ledger.recovery_associations[incident_key];
        let same_pins = if let Some(arr) = prior.get("negativeReceipts").and_then(Value::as_array) {
            arr.len() == pins.len()
                && arr
                    .iter()
                    .map(|p| format!("{}:{}", val_str(p, "runId"), val_str(p, "receiptSha256")))
                    .collect::<Vec<_>>()
                    == pins
                        .iter()
                        .map(|p| format!("{}:{}", val_str(p, "runId"), val_str(p, "receiptSha256")))
                        .collect::<Vec<_>>()
        } else {
            negatives.len() == 1 && val_str(prior, "negativeReceiptSha256") == negative.sha256
        };
        if !same_pins
            || val_str(prior, "recoveryRunId") != recovery_run_id
            || val_str(prior, "recoveryReceiptSha256") != recovery.sha256
        {
            return Err("Different recovery already pinned; no silent replacement.".to_owned());
        }
    }

    if ledger.pending_notes.contains_key(incident_key) {
        if !ledger.test_pending_note_satisfied(incident_key) {
            return Err(
                "Termination/leak: own exact tag + substantive growth beyond baseline required."
                    .to_owned(),
            );
        }
        let substantive = has_substantive_incident_section(
            &get_note_text(&ledger.cwd),
            incident_key,
            MIN_NOTE_BYTES as usize,
        );
        if !substantive {
            return Err("Own tag: substantive recovery, not unrelated growth.".to_owned());
        }
    }
    if reason.trim().len() < 80 {
        return Err("Reason: substantive equivalent scope + verified repair required.".to_owned());
    }

    if repeat_assoc {
        ledger.add_resolved_incident(incident_key);
        return Ok(());
    }
    ledger.recovery_associations.insert(
        incident_key.to_owned(),
        json!({
            "incidentKey": incident_key,
            "negativeReceipts": pins,
            "negativeRunId": neg_id,
            "negativeCommandFingerprint": val_str(&negative.doc, "commandFingerprint"),
            "negativeProjectFingerprint": val_str(&negative.doc, "projectFingerprint"),
            "negativeReceiptSha256": negative.sha256,
            "recoveryRunId": recovery_run_id,
            "recoveryCommandFingerprint": rec_cmd,
            "recoveryProjectFingerprint": rec_fp,
            "recoveryReceiptSha256": recovery.sha256,
            "recoveryEndedUtc": rec_end.to_rfc3339(),
            "associatedUtc": Utc::now().to_rfc3339(),
            "reason": reason.trim(),
        }),
    );
    while ledger.recovery_associations.len() > MAX_RESOLVED_INCIDENTS {
        if let Some(first) = ledger.recovery_associations.keys().next().cloned() {
            ledger.recovery_associations.remove(&first);
        } else {
            break;
        }
    }
    ledger.add_resolved_incident(incident_key);
    Ok(())
}

pub fn read_disposition_document(path: &Path) -> Result<RecoveryReceipt, String> {
    let abs = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let meta = fs::symlink_metadata(&abs).map_err(|e| e.to_string())?;
    if meta.is_dir() || meta.len() > 65_536 {
        return Err("Disposition: regular file <=64 KiB required.".to_owned());
    }
    if abs.ancestors().any(is_reparse_or_symlink) {
        return Err("Linked disposition evidence is refused.".to_owned());
    }
    let rec = read_recovery_receipt(&abs)?;
    if !rec.doc.is_object() {
        return Err("Malformed disposition document.".to_owned());
    }
    Ok(rec)
}

pub fn get_disposition_authorization(
    transcript_path: &Path,
    record_id: &str,
    request_hash: &str,
    root: &str,
    created: Utc,
) -> Result<Value, String> {
    let re_uuid =
        Regex::new(r"^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$").map_err(|e| e.to_string())?;
    if !re_uuid.is_match(record_id) {
        return Err("Disposition requires the exact user message UUID.".to_owned());
    }
    let meta = fs::symlink_metadata(transcript_path).map_err(|e| e.to_string())?;
    if meta.is_dir() || is_reparse_or_symlink(transcript_path) {
        return Err("A regular client transcript is required.".to_owned());
    }
    let mut f = File::open(transcript_path).map_err(|e| e.to_string())?;
    let total = f.metadata().map_err(|e| e.to_string())?.len();
    let offset = total.saturating_sub(1_048_576);
    f.seek(SeekFrom::Start(offset)).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&buf);
    let body = if offset > 0 {
        text.split_once('\n').map(|(_, r)| r).unwrap_or("")
    } else {
        &text
    };
    let found: Vec<Value> = body
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line.trim_start_matches('\u{feff}')).ok())
        .filter(|v| val_str(v, "uuid") == record_id)
        .collect();
    if found.len() != 1 {
        return Err(
            "Exact authorization record is missing, duplicated or outside the bounded transcript tail."
                .to_owned(),
        );
    }
    let r = &found[0];
    let msg = r.get("message").unwrap_or(&Value::Null);
    let at = convert_to_utc_time(r.get("timestamp"));
    let now = Utc::now();
    if val_str(r, "type") != "user"
        || val_str(msg, "role") != "user"
        || r.get("isMeta").and_then(Value::as_bool) == Some(true)
        || msg.get("isMeta").and_then(Value::as_bool) == Some(true)
        || r.get("sourceToolAssistantUUID")
            .is_some_and(|v| !v.is_null())
        || r.get("toolUseResult").is_some_and(|v| !v.is_null())
        || r.get("source").is_some_and(|v| !v.is_null())
        || val_str(r, "sessionId").trim().is_empty()
        || !normalize_path(&val_str(r, "cwd")).eq_ignore_ascii_case(&normalize_path(root))
        || at.is_none_or(|t| {
            t < created || t < now - Duration::from_hours(1) || t > now + Duration::from_secs(2)
        })
    {
        return Err(
            "Disposition authorization is not a fresh exact-project human record.".to_owned(),
        );
    }
    let content = msg.get("content").unwrap_or(&Value::Null);
    let txt = if let Some(s) = content.as_str() {
        s.to_owned()
    } else if let Some(arr) = content.as_array()
        && arr.len() == 1
        && val_str(&arr[0], "type") == "text"
        && arr[0].get("annotations").is_none_or(Value::is_null)
    {
        val_str(&arr[0], "text")
    } else {
        return Err("Disposition authorization must be plain explicit user text.".to_owned());
    };
    if txt.trim_end_matches(&['\r', '\n'][..]) != format!("::test-disposition {request_hash}") {
        return Err("Human authorization does not name these exact request bytes.".to_owned());
    }
    Ok(json!({
        "recordId": record_id,
        "sessionId": val_str(r, "sessionId"),
        "authorizedUtc": at.map(|t| t.to_rfc3339()).unwrap_or_default(),
        "requestSha256": request_hash,
    }))
}

pub fn test_historical_disposition(
    ledger: &CompletionLedger,
    doc: &Value,
    path: &str,
    access: &RepositoryStateEvidence,
) -> bool {
    let id = val_str(doc, "runId");
    let Some(pin) = ledger.historical_dispositions.get(&id) else {
        return false;
    };
    if pin.get("schema").and_then(Value::as_i64) != Some(1)
        || !matches!(
            val_str(pin, "disposition").as_str(),
            "obsolete" | "cancelled"
        )
        || !normalize_path(&val_str(pin, "projectRoot"))
            .eq_ignore_ascii_case(&normalize_path(&ledger.cwd))
    {
        return false;
    }
    let Ok(rec) = read_recovery_receipt(Path::new(path)) else {
        return false;
    };
    if rec.sha256 != val_str(pin, "receiptSha256") {
        return false;
    }
    let Ok(req) = read_disposition_document(Path::new(&val_str(pin, "requestPath"))) else {
        return false;
    };
    let Ok(ev) = read_disposition_document(Path::new(&val_str(&req.doc, "evidencePath"))) else {
        return false;
    };
    let _ = access;
    req.sha256 == val_str(pin, "requestSha256")
        && ev.sha256 == val_str(pin, "evidenceSha256")
        && val_str(&req.doc, "runId") == id
        && val_str(&req.doc, "receiptSha256") == val_str(pin, "receiptSha256")
}

fn is_markdown_heading_line(line: &str) -> bool {
    let trimmed = line.trim_start_matches([' ', '\t']);
    let hashes = trimmed.bytes().take_while(|&b| b == b'#').count();
    (1..=6).contains(&hashes)
        && trimmed
            .as_bytes()
            .get(hashes)
            .is_some_and(|&b| b == b' ' || b == b'\t')
}

fn has_substantive_incident_section(note_text: &str, incident_key: &str, min_bytes: usize) -> bool {
    let mut in_section = false;
    let mut body = String::new();
    for line in note_text.lines() {
        let trimmed_start = line.trim_start_matches([' ', '\t']);
        if let Some(rest) = trimmed_start.strip_prefix("Test incident:") {
            if in_section && body.trim().len() >= min_bytes {
                return true;
            }
            body.clear();
            in_section = rest.trim() == incident_key;
            continue;
        }
        if in_section {
            if is_markdown_heading_line(line) {
                if body.trim().len() >= min_bytes {
                    return true;
                }
                body.clear();
                in_section = false;
                continue;
            }
            body.push_str(line);
            body.push('\n');
        }
    }
    in_section && body.trim().len() >= min_bytes
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/completion_recovery_unit.rs"]
mod coverage_completion_recovery_unit;
