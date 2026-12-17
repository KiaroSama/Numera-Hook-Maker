//! Ledger persistence and `.ai/` note-file inspection helpers for `Test-Completion-Check`.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

use chrono::Utc;
use nhm_core::hash::short_hash;
use nhm_core::json_io::{acquire_file_lock, read_json_file, write_json_file_atomic};
use nhm_protocol::scope::is_reparse_or_symlink;
use regex::Regex;
use serde_json::{Map, Value};

use super::evidence::{read_recovery_receipt, val_str};
use super::ledger::CompletionLedger;

pub const NOTE_FILES: &[&str] = &[
    ".ai/BUGS.md",
    ".ai/TESTING_NOTES.md",
    ".ai/COMMANDS.md",
    ".ai/LESSON.md",
];

impl CompletionLedger {
    pub fn backup_completion_ledger(&mut self) -> Result<String, String> {
        if !self.legacy_backup.is_empty() {
            return Ok(self.legacy_backup.clone());
        }
        let original = read_recovery_receipt(&self.state_path)?;
        let dir = self.state_dir.join("completion-backups");
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        if is_reparse_or_symlink(&dir) {
            return Err("Completion backup directory must not be a reparse point.".to_owned());
        }
        let leaf = self
            .state_path
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("ledger.json");
        let path = dir.join(format!(
            "{leaf}.{}-{}.bak",
            Utc::now().format("%Y%m%d-%H%M%S"),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        let bytes = fs::read(&self.state_path).map_err(|e| e.to_string())?;
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .map_err(|e| e.to_string())?;
        f.write_all(&bytes).map_err(|e| e.to_string())?;
        drop(f);
        if read_recovery_receipt(&path)?.sha256 != original.sha256 {
            return Err(
                "Completion ledger changed while its backup was being verified.".to_owned(),
            );
        }
        let s = path.to_string_lossy().into_owned();
        self.legacy_backup = s.clone();
        Ok(s)
    }

    pub fn save_with_lock<F>(&mut self, strict: bool, hook_fn: F) -> Result<(), String>
    where
        F: FnOnce(&mut Self) -> Result<(), String>,
    {
        let Ok(_guard) = acquire_file_lock(&self.state_path, 5000) else {
            if strict {
                return Err(
                    "The incident ledger is busy or inaccessible. Retry after the current writer finishes."
                        .to_owned(),
                );
            }
            return Ok(());
        };
        if let Ok(disk) = read_json_file(self.state_path.to_string_lossy().into_owned()) {
            self.apply_disk_document(&disk, false);
        }
        self.repair_legacy_obligations();
        hook_fn(self)?;

        let mut notes_arr = Vec::new();
        for (k, entry) in &self.pending_notes {
            let mut obj = entry.as_object().cloned().unwrap_or_default();
            obj.insert("key".to_owned(), Value::String(k.clone()));
            notes_arr.push(Value::Object(obj));
        }
        let mut payload: Map<String, Value> =
            read_json_file(self.state_path.to_string_lossy().into_owned())
                .ok()
                .and_then(|v| v.as_object().cloned())
                .unwrap_or_default();
        for legacy_k in [
            "resolvedIncident",
            "pendingNoteKey",
            "pendingNoteReason",
            "pendingNoteBaseline",
        ] {
            payload.remove(legacy_k);
        }
        payload.insert(
            "resolvedIncidents".to_owned(),
            Value::Array(
                self.resolved_incidents
                    .iter()
                    .cloned()
                    .map(Value::String)
                    .collect(),
            ),
        );
        payload.insert(
            "expiredMarkers".to_owned(),
            Value::Array(self.expired_markers.clone()),
        );
        payload.insert("pendingNotes".to_owned(), Value::Array(notes_arr));
        payload.insert(
            "retiredNotes".to_owned(),
            Value::Array(self.retired_notes.values().cloned().collect()),
        );
        payload.insert(
            "noteDiagnosticFingerprint".to_owned(),
            Value::String(self.note_diagnostic_fingerprint.clone()),
        );
        payload.insert(
            "recoveryAssociations".to_owned(),
            Value::Array(self.recovery_associations.values().cloned().collect()),
        );
        payload.insert(
            "historicalDispositions".to_owned(),
            Value::Array(self.historical_dispositions.values().cloned().collect()),
        );
        payload.insert(
            "deferredFingerprint".to_owned(),
            Value::String(self.deferred_fingerprint.clone()),
        );
        if !self.legacy_backup.is_empty() {
            payload.insert(
                "legacyBackupPath".to_owned(),
                Value::String(self.legacy_backup.clone()),
            );
        }
        payload.insert(
            "updatedUtc".to_owned(),
            Value::String(Utc::now().to_rfc3339()),
        );

        let res = write_json_file_atomic(
            Value::Object(payload),
            self.state_path.to_string_lossy().into_owned(),
        );
        if let Err(e) = res {
            if strict {
                return Err(e);
            }
            self.write_failed = e;
        }
        Ok(())
    }
}

pub fn get_abandoned_incident_key(doc: &Value) -> String {
    short_hash(&format!(
        "abandoned|{}|{}|{}",
        val_str(doc, "runId"),
        val_str(doc, "ownerPid"),
        val_str(doc, "markerCreatedUtc")
    ))
}

pub fn get_note_bytes(root: &str) -> i64 {
    NOTE_FILES
        .iter()
        .map(|rel| Path::new(root).join(rel))
        .filter(|p| p.is_file())
        .filter_map(|p| fs::metadata(p).ok().map(|m| m.len() as i64))
        .sum()
}

pub fn get_note_text(root: &str) -> String {
    let mut out = String::new();
    for rel in NOTE_FILES {
        let p = Path::new(root).join(rel);
        if p.is_file()
            && let Ok(txt) = fs::read_to_string(&p)
        {
            out.push_str(&txt);
            out.push('\n');
        }
    }
    out
}

pub fn test_note_tag_present(root: &str, key: &str) -> bool {
    if key.trim().is_empty() {
        return false;
    }
    let text = get_note_text(root);
    if text.trim().is_empty() {
        return false;
    }
    let pat = format!(
        r"(?m)^[ \t]*Test incident:[ \t]*{}[ \t]*\r?$",
        regex::escape(key)
    );
    Regex::new(&pat).is_ok_and(|r| r.is_match(&text))
}

pub(super) fn copy_pending_note_entry(entry: &Value, baseline: i64) -> Value {
    let mut obj = entry.as_object().cloned().unwrap_or_default();
    obj.remove("key");
    obj.insert("reason".to_owned(), Value::String(val_str(entry, "reason")));
    obj.insert("baseline".to_owned(), Value::from(baseline));
    Value::Object(obj)
}

pub(super) fn earliest_baseline(a: i64, b: i64) -> i64 {
    if a < 0 {
        b
    } else if b < 0 {
        a
    } else {
        a.min(b)
    }
}
