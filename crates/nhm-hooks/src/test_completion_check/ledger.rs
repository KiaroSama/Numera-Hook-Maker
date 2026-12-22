//! Port of `hooks/Test-Completion-Check/_notes.ps1` + `_ledger.ps1` + `_noteobligations.ps1`.

use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

use nhm_core::clock::Utc;
use nhm_core::hash::short_hash;
use nhm_core::paths::normalize_path;
use serde_json::{Value, json};

use super::evidence::{
    StateEntry, get_active_marker_state, get_completion_state_entries_for_project,
    get_incident_reason_from_doc, get_result_incident_key, get_result_incident_key_legacy,
    load_process_snapshot_cached, read_recovery_receipt, val_str,
};

pub const MAX_RESOLVED_INCIDENTS: usize = 50;
pub const MAX_PENDING_NOTES: usize = 50;
pub const MAX_EXPIRED_MARKERS: usize = 20;
pub const MIN_NOTE_BYTES: i64 = 80;
use super::ledger_notes::{copy_pending_note_entry, earliest_baseline};
pub use super::ledger_notes::{
    get_abandoned_incident_key, get_note_bytes, get_note_text, test_note_tag_present,
};

#[derive(Clone)]
pub struct CompletionLedger {
    pub state_dir: PathBuf,
    pub state_path: PathBuf,
    pub cwd: String,
    pub project_key: String,
    pub active_marker_max_hours: i64,
    pub resolved_incidents: Vec<String>,
    pub expired_markers: Vec<Value>,
    pub pending_notes: BTreeMap<String, Value>,
    pub retired_notes: BTreeMap<String, Value>,
    pub recovery_associations: BTreeMap<String, Value>,
    pub historical_dispositions: BTreeMap<String, Value>,
    pub note_diagnostic_fingerprint: String,
    pub deferred_fingerprint: String,
    pub legacy_backup: String,
    pub pending_overflow: bool,
    pub write_failed: String,
}

fn same_canonical_path(a: &Path, b: &Path) -> bool {
    let ca = std::fs::canonicalize(a).unwrap_or_else(|_| a.to_path_buf());
    let cb = std::fs::canonicalize(b).unwrap_or_else(|_| b.to_path_buf());
    normalize_path(&ca.to_string_lossy())
        .eq_ignore_ascii_case(&normalize_path(&cb.to_string_lossy()))
}

impl CompletionLedger {
    pub fn load(
        state_dir: &Path,
        cwd: &str,
        project_key: &str,
        active_marker_max_hours: i64,
    ) -> Self {
        let state_path = state_dir.join(format!("TestCompletionCheck-{project_key}.json"));
        let mut ledger = Self {
            state_dir: state_dir.to_path_buf(),
            state_path: state_path.clone(),
            cwd: cwd.to_owned(),
            project_key: project_key.to_owned(),
            active_marker_max_hours,
            resolved_incidents: Vec::new(),
            expired_markers: Vec::new(),
            pending_notes: BTreeMap::new(),
            retired_notes: BTreeMap::new(),
            recovery_associations: BTreeMap::new(),
            historical_dispositions: BTreeMap::new(),
            note_diagnostic_fingerprint: String::new(),
            deferred_fingerprint: String::new(),
            legacy_backup: String::new(),
            pending_overflow: false,
            write_failed: String::new(),
        };
        match super::ledger_notes::read_ledger_document(&state_path) {
            Ok(prev) => ledger.apply_disk_document(&prev, true),
            Err(error) => ledger.write_failed = error,
        }
        ledger
    }

    pub(super) fn apply_disk_document(&mut self, doc: &Value, initial: bool) {
        if initial {
            self.note_diagnostic_fingerprint = val_str(doc, "noteDiagnosticFingerprint");
            self.deferred_fingerprint = val_str(doc, "deferredFingerprint");
            self.legacy_backup = val_str(doc, "legacyBackupPath");
        }
        if let Some(arr) = doc.get("retiredNotes").and_then(Value::as_array) {
            for r in arr {
                let rk = val_str(r, "key");
                if !rk.is_empty() {
                    self.retired_notes.insert(rk, r.clone());
                }
            }
        }
        if let Some(arr) = doc.get("recoveryAssociations").and_then(Value::as_array) {
            for a in arr {
                let ak = val_str(a, "incidentKey");
                if !ak.is_empty() {
                    self.recovery_associations.insert(ak, a.clone());
                }
            }
        }
        if let Some(arr) = doc.get("historicalDispositions").and_then(Value::as_array) {
            for d in arr {
                let rid = val_str(d, "runId");
                if !rid.is_empty() {
                    self.historical_dispositions.insert(rid, d.clone());
                }
            }
        }
        if let Some(arr) = doc.get("resolvedIncidents").and_then(Value::as_array) {
            for k in arr {
                if let Some(ks) = k.as_str()
                    && !ks.is_empty()
                    && !self.resolved_incidents.iter().any(|x| x == ks)
                {
                    self.resolved_incidents.push(ks.to_owned());
                }
            }
        } else if initial {
            let legacy = val_str(doc, "resolvedIncident");
            if !legacy.is_empty() {
                self.resolved_incidents.push(legacy);
            }
        }
        while self.resolved_incidents.len() > MAX_RESOLVED_INCIDENTS {
            self.resolved_incidents.remove(0);
        }

        if let Some(arr) = doc.get("pendingNotes").and_then(Value::as_array) {
            for entry in arr {
                let ek = val_str(entry, "key");
                if ek.is_empty()
                    || self.resolved_incidents.iter().any(|r| r == &ek)
                    || self.retired_notes.contains_key(&ek)
                {
                    continue;
                }
                let eb = entry.get("baseline").and_then(Value::as_i64).unwrap_or(-1);
                if initial {
                    self.pending_notes
                        .entry(ek)
                        .or_insert_with(|| copy_pending_note_entry(entry, eb));
                } else if let Some(cur) = self.pending_notes.get(&ek).cloned() {
                    let cur_base = cur.get("baseline").and_then(Value::as_i64).unwrap_or(-1);
                    let merged_base = earliest_baseline(cur_base, eb);
                    let winner = if !self.test_note_obligation_actionable(&cur)
                        && self.test_note_obligation_actionable(entry)
                    {
                        entry
                    } else {
                        &cur
                    };
                    self.pending_notes
                        .insert(ek, copy_pending_note_entry(winner, merged_base));
                } else {
                    self.pending_notes
                        .insert(ek, copy_pending_note_entry(entry, eb));
                }
            }
        } else if initial {
            let lk = val_str(doc, "pendingNoteKey");
            if !lk.is_empty() {
                let lb = doc
                    .get("pendingNoteBaseline")
                    .and_then(Value::as_i64)
                    .unwrap_or(-1);
                self.pending_notes.insert(
                    lk,
                    json!({
                        "reason": val_str(doc, "pendingNoteReason"),
                        "baseline": lb,
                        "origin": doc.get("pendingNoteOrigin").cloned().unwrap_or(Value::Null),
                    }),
                );
            }
        }

        if let Some(arr) = doc.get("expiredMarkers").and_then(Value::as_array) {
            for e in arr {
                let rid = val_str(e, "runId");
                if !rid.is_empty() {
                    self.add_expired_marker(&rid, &val_str(e, "detail"));
                }
            }
        }
        let res_set: HashSet<String> = self.resolved_incidents.iter().cloned().collect();
        self.pending_notes
            .retain(|k, _| !res_set.contains(k) && !self.retired_notes.contains_key(k));
        self.pending_overflow |= self.pending_notes.len() > MAX_PENDING_NOTES;
    }

    pub fn add_expired_marker(&mut self, run_id: &str, detail: &str) {
        let key = if run_id.trim().is_empty() {
            "(no run id)"
        } else {
            run_id
        };
        if self
            .expired_markers
            .iter()
            .any(|e| val_str(e, "runId") == key)
        {
            return;
        }
        self.expired_markers.push(json!({
            "runId": key,
            "detail": detail,
            "expiredUtc": Utc::now().to_rfc3339(),
        }));
        while self.expired_markers.len() > MAX_EXPIRED_MARKERS {
            self.expired_markers.remove(0);
        }
    }

    pub fn test_incident_resolved(&self, key: &str) -> bool {
        !key.trim().is_empty() && self.resolved_incidents.iter().any(|r| r == key)
    }

    pub fn add_resolved_incident(&mut self, key: &str) {
        if key.trim().is_empty() {
            return;
        }
        if !self.resolved_incidents.iter().any(|r| r == key) {
            self.resolved_incidents.push(key.to_owned());
        }
        while self.resolved_incidents.len() > MAX_RESOLVED_INCIDENTS {
            self.resolved_incidents.remove(0);
        }
        self.pending_notes.remove(key);
    }

    pub fn test_result_incident_resolved(&self, doc: &Value, path: &str) -> bool {
        let key = get_result_incident_key(doc, path);
        if !key.is_empty()
            && let Some(assoc) = self.recovery_associations.get(&key)
        {
            let pins: Vec<Value> =
                if let Some(arr) = assoc.get("negativeReceipts").and_then(Value::as_array) {
                    arr.clone()
                } else {
                    let nrid = val_str(assoc, "negativeRunId");
                    let nrsh = val_str(assoc, "negativeReceiptSha256");
                    if !nrid.is_empty() || !nrsh.is_empty() {
                        vec![json!({"runId": nrid, "receiptSha256": nrsh})]
                    } else {
                        Vec::new()
                    }
                };
            if !pins.is_empty() {
                let matching: Vec<&Value> = pins
                    .iter()
                    .filter(|p| val_str(p, "runId") == val_str(doc, "runId"))
                    .collect();
                if matching.len() != 1 || path.trim().is_empty() {
                    return false;
                }
                let Ok(rec) = read_recovery_receipt(Path::new(path)) else {
                    return false;
                };
                return self.test_incident_resolved(&key)
                    && rec.sha256 == val_str(matching[0], "receiptSha256");
            }
        }
        (!key.is_empty() && self.test_incident_resolved(&key)) || {
            let lk = get_result_incident_key_legacy(doc, path);
            !lk.is_empty() && self.test_incident_resolved(&lk)
        }
    }

    pub fn register_pending_note(&mut self, key: &str, reason: &str, origin: Option<Value>) {
        if key.trim().is_empty() || reason.trim().is_empty() {
            return;
        }
        let Some(org) = origin else {
            return;
        };
        if !self.test_note_origin(&org) {
            return;
        }
        if self.test_incident_resolved(key) || self.pending_notes.contains_key(key) {
            return;
        }
        if self.pending_notes.len() >= MAX_PENDING_NOTES {
            let satisfied = self
                .pending_notes
                .keys()
                .find(|k| self.test_pending_note_satisfied(k))
                .cloned();
            if let Some(fk) = satisfied {
                self.add_resolved_incident(&fk);
            } else {
                self.pending_overflow = true;
                return;
            }
        }
        self.pending_notes.insert(
            key.to_owned(),
            json!({
                "reason": reason.trim(),
                "baseline": get_note_bytes(&self.cwd),
                "origin": org,
            }),
        );
    }

    pub fn test_pending_note_satisfied(&self, key: &str) -> bool {
        let Some(entry) = self.pending_notes.get(key) else {
            return false;
        };
        if !self.test_note_obligation_actionable(entry) {
            return false;
        }
        let base = entry.get("baseline").and_then(Value::as_i64).unwrap_or(-1);
        if base < 0 || (get_note_bytes(&self.cwd) - base) < MIN_NOTE_BYTES {
            return false;
        }
        test_note_tag_present(&self.cwd, key)
    }

    pub fn new_note_origin(&self, kind: &str, path: &str) -> Option<Value> {
        if !matches!(kind, "result" | "ownerless" | "always") {
            return None;
        }
        let rec = read_recovery_receipt(Path::new(path)).ok()?;
        let wd = val_str(&rec.doc, "workingDirectory");
        let run = val_str(&rec.doc, "runId");
        let cmd = val_str(&rec.doc, "commandFingerprint");
        let expected_kind = if kind == "ownerless" {
            "active"
        } else {
            "result"
        };
        let prefix = format!("TestRunGuard-{expected_kind}-{}", self.project_key);
        let parent = Path::new(&rec.path).parent()?;
        let leaf = Path::new(&rec.path).file_name()?.to_string_lossy();
        if !same_canonical_path(parent, &self.state_dir)
            || !leaf.starts_with(&prefix)
            || !leaf.ends_with(".json")
        {
            return None;
        }
        if !wd.is_empty() && !same_canonical_path(Path::new(&wd), Path::new(&self.cwd)) {
            return None;
        }
        if kind == "always" && (run.trim().is_empty() || cmd.trim().is_empty()) {
            return None;
        }
        Some(json!({
            "kind": kind,
            "projectKey": self.project_key,
            "workingDirectory": normalize_path(&self.cwd),
            "receiptPath": rec.path,
            "receiptSha256": rec.sha256,
            "runId": run,
            "commandFingerprint": cmd,
            "overall": if kind == "ownerless" { "ownerless".to_owned() } else { val_str(&rec.doc, "overall") },
            "endedUtc": val_str(&rec.doc, "endedUtc"),
            "recordedUtc": Utc::now().to_rfc3339(),
        }))
    }

    pub fn test_note_origin(&self, origin: &Value) -> bool {
        let kind = val_str(origin, "kind");
        if !matches!(kind.as_str(), "result" | "ownerless" | "always") {
            return false;
        }
        let wd = val_str(origin, "workingDirectory");
        if wd.trim().is_empty()
            || val_str(origin, "projectKey") != self.project_key
            || !same_canonical_path(Path::new(&wd), Path::new(&self.cwd))
        {
            return false;
        }
        let sha = val_str(origin, "receiptSha256");
        let path = val_str(origin, "receiptPath");
        if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) || path.trim().is_empty()
        {
            return false;
        }
        let expected_kind = if kind == "ownerless" {
            "active"
        } else {
            "result"
        };
        let prefix = format!("TestRunGuard-{expected_kind}-{}", self.project_key);
        let Some(parent) = Path::new(&path).parent() else {
            return false;
        };
        let Some(leaf) = Path::new(&path).file_name().and_then(|s| s.to_str()) else {
            return false;
        };
        if !same_canonical_path(parent, &self.state_dir)
            || !leaf.starts_with(&prefix)
            || !leaf.ends_with(".json")
        {
            return false;
        }
        if kind == "always"
            && (val_str(origin, "runId").trim().is_empty()
                || val_str(origin, "commandFingerprint").trim().is_empty())
        {
            return false;
        }
        true
    }

    pub fn test_note_obligation_actionable(&self, entry: &Value) -> bool {
        !val_str(entry, "reason").trim().is_empty()
            && entry
                .get("origin")
                .is_some_and(|o| self.test_note_origin(o))
    }

    pub fn get_unknown_note_diagnostic(&mut self) -> Vec<String> {
        let mut unknown: Vec<String> = self
            .pending_notes
            .iter()
            .filter(|(_, e)| !self.test_note_obligation_actionable(e))
            .map(|(k, _)| k.clone())
            .collect();
        unknown.sort();
        if unknown.is_empty() {
            return Vec::new();
        }
        let fp = short_hash(
            &unknown
                .iter()
                .map(|k| format!("{k}|{}", val_str(&self.pending_notes[k], "reason")))
                .collect::<Vec<_>>()
                .join(";"),
        );
        if fp == self.note_diagnostic_fingerprint {
            return Vec::new();
        }
        self.note_diagnostic_fingerprint = fp;
        let shown: Vec<String> = unknown.iter().take(5).cloned().collect();
        let cap_note = if unknown.len() > 5 { " (first 5)" } else { "" };
        vec![format!(
            "TEST COMPLETION CHECK: {} legacy note(s) UNKNOWN origin/cause: {}{cap_note}. Preserved; correlate receipt first.",
            unknown.len(),
            shown.join(", ")
        )]
    }

    pub fn repair_legacy_obligations(&mut self) -> Result<(), String> {
        self.repair_legacy_obligations_from_snapshot(load_process_snapshot_cached)
    }

    fn repair_legacy_obligations_from_snapshot(
        &mut self,
        snapshot: impl FnOnce() -> Option<Vec<nhm_core::process_tree::ProcessSnapshotEntry>>,
    ) -> Result<(), String> {
        let mut dummy = Vec::new();
        let results = get_completion_state_entries_for_project(
            &self.state_dir,
            &self.project_key,
            "result",
            Some(&self.cwd),
            &mut dummy,
        );
        let actives = get_completion_state_entries_for_project(
            &self.state_dir,
            &self.project_key,
            "active",
            Some(&self.cwd),
            &mut dummy,
        );
        let snap = snapshot();
        let keys: Vec<String> = self.pending_notes.keys().cloned().collect();
        for key in keys {
            let entry = self.pending_notes[&key].clone();
            if entry
                .get("origin")
                .is_some_and(|o| self.test_note_origin(o))
            {
                continue;
            }
            let matched: Vec<&StateEntry> = results
                .iter()
                .filter(|r| {
                    get_result_incident_key(&r.doc, &r.path) == key
                        || get_result_incident_key_legacy(&r.doc, &r.path) == key
                })
                .collect();
            if matched.len() != 1 {
                let markers: Vec<&StateEntry> = actives
                    .iter()
                    .filter(|a| get_abandoned_incident_key(&a.doc) == key)
                    .collect();
                if markers.len() != 1 {
                    continue;
                }
                let ms = get_active_marker_state(
                    &markers[0].doc,
                    &markers[0].path,
                    self.active_marker_max_hours,
                    &results,
                    snap.as_deref(),
                );
                if ms.state != "died" {
                    continue;
                }
                let Some(org) = self.new_note_origin("ownerless", &markers[0].path) else {
                    continue;
                };
                if let Ok(rec) = read_recovery_receipt(Path::new(&markers[0].path))
                    && get_abandoned_incident_key(&rec.doc) != key
                {
                    continue;
                }
                self.backup_completion_ledger()?;
                let base = entry.get("baseline").and_then(Value::as_i64).unwrap_or(-1);
                self.pending_notes.insert(
                    key,
                    json!({
                        "reason": format!("a guarded run died without recording its outcome: {}", ms.detail),
                        "baseline": base,
                        "origin": org,
                    }),
                );
                continue;
            }
            let Some(org) = self.new_note_origin("result", &matched[0].path) else {
                continue;
            };
            let Ok(rec) = read_recovery_receipt(Path::new(&matched[0].path)) else {
                continue;
            };
            if rec.sha256 != val_str(&org, "receiptSha256")
                || (get_result_incident_key(&rec.doc, &rec.path) != key
                    && get_result_incident_key_legacy(&rec.doc, &rec.path) != key)
            {
                continue;
            }
            let cause = get_incident_reason_from_doc(&rec.doc);
            let ordinary = !val_str(&rec.doc, "workingDirectory").trim().is_empty()
                && !val_str(&rec.doc, "runId").trim().is_empty()
                && !val_str(&rec.doc, "commandFingerprint").trim().is_empty()
                && val_str(&rec.doc, "overall") == "failed"
                && rec.doc.get("terminated").and_then(Value::as_bool) == Some(false)
                && val_str(&rec.doc, "terminateReason").trim().is_empty()
                && cause.trim().is_empty();
            if cause.is_empty() && !(ordinary && val_str(&entry, "reason").trim().is_empty()) {
                continue;
            }
            let backup = self.backup_completion_ledger()?;
            if ordinary {
                self.retired_notes.insert(
                    key.clone(),
                    json!({
                        "key": key,
                        "reason": "ordinary assertion failure is not note-eligible",
                        "origin": org,
                        "backupPath": backup,
                        "retiredUtc": Utc::now().to_rfc3339(),
                    }),
                );
                self.pending_notes.remove(&key);
            } else {
                let base = entry.get("baseline").and_then(Value::as_i64).unwrap_or(-1);
                self.pending_notes.insert(
                    key,
                    json!({ "reason": cause, "baseline": base, "origin": org }),
                );
            }
        }
        while self.retired_notes.len() > MAX_PENDING_NOTES {
            if let Some(first) = self.retired_notes.keys().next().cloned() {
                self.retired_notes.remove(&first);
            } else {
                break;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/completion_ledger_unit.rs"]
mod coverage_completion_ledger_unit;
