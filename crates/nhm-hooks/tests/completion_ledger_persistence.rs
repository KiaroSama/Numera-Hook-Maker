use std::{fs, path::PathBuf};

use nhm_core::paths::normalize_path;

use nhm_hooks::test_completion_check::ledger::CompletionLedger;
use serde_json::json;
use tempfile::tempdir;

#[test]
fn ledger_preserves_unknown_notes_but_diagnoses_them_once_per_change() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    fs::create_dir(&state).unwrap();
    let cwd = dir.path().to_str().unwrap();
    let path = state.join("TestCompletionCheck-proj.json");
    fs::write(&path, r#"{"resolvedIncident":"legacy-resolved","pendingNoteKey":"legacy-open","pendingNoteBaseline":42,"pendingNoteReason":"needs context","custom":"kept"}"#).unwrap();
    let mut ledger = CompletionLedger::load(&state, cwd, "proj", 1);
    assert!(ledger.test_incident_resolved("legacy-resolved"));
    assert_eq!(ledger.pending_notes["legacy-open"]["baseline"], 42);
    assert!(!ledger.test_pending_note_satisfied("legacy-open"));
    let diag = ledger.get_unknown_note_diagnostic();
    assert_eq!(diag.len(), 1);
    assert!(diag[0].contains("legacy-open"));
    assert!(ledger.get_unknown_note_diagnostic().is_empty());

    let backup = ledger.backup_completion_ledger().unwrap();
    assert_eq!(fs::read(&backup).unwrap(), fs::read(&path).unwrap());
    assert_eq!(ledger.backup_completion_ledger().unwrap(), backup);
    ledger.save_with_lock(true, |_| Ok(())).unwrap();
    let on_disk: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert!(on_disk.get("pendingNoteKey").is_none());
    assert_eq!(on_disk["custom"], "kept");
    let mut again = CompletionLedger::load(&state, cwd, "proj", 1);
    assert!(again.pending_notes.contains_key("legacy-open"));
    assert!(again.get_unknown_note_diagnostic().is_empty());
}

#[test]
fn ledger_merges_sequential_writers_and_removes_resolved_pending_obligations() {
    let dir = tempdir().unwrap();
    // Match the canonical parent returned by the receipt reader. Windows runner
    // temp paths may use a different spelling of that directory.
    let canonical = fs::canonicalize(dir.path()).expect("canonical fixture state directory");
    let state = PathBuf::from(normalize_path(canonical.to_str().unwrap()));
    let cwd = state.to_str().unwrap();
    let mut first = CompletionLedger::load(&state, cwd, "proj", 1);
    let mut second = CompletionLedger::load(&state, cwd, "proj", 1);
    let receipt = state.join("TestRunGuard-result-proj-1.json");
    fs::write(&receipt, json!({"workingDirectory":cwd,"runId":"fixture-1","commandFingerprint":"cargo-test","overall":"failed"}).to_string()).unwrap();
    let origin = first
        .new_note_origin("result", receipt.to_str().unwrap())
        .expect("regular result receipt belongs to the canonical fixture state directory");
    first.register_pending_note("one", "first receipt", Some(origin.clone()));
    first.register_pending_note("two", "second note", Some(origin));
    first.add_expired_marker("marker", "one");
    first.save_with_lock(true, |_| Ok(())).unwrap();
    second.add_resolved_incident("one");
    second.add_expired_marker("marker", "different description from another writer");
    second.save_with_lock(true, |_| Ok(())).unwrap();
    let done = CompletionLedger::load(&state, cwd, "proj", 1);
    assert!(done.test_incident_resolved("one"));
    assert!(!done.pending_notes.contains_key("one"));
    assert_eq!(done.pending_notes["two"]["reason"], "second note");
    assert_eq!(done.expired_markers.len(), 1);
}
