use std::fs;

use nhm_core::hash::short_hash;
use serde_json::{Value, json};
use tempfile::tempdir;

use super::super::ledger_notes::{
    copy_pending_note_entry, earliest_baseline, get_abandoned_incident_key, get_note_bytes,
    get_note_text, test_note_tag_present,
};
use super::{
    CompletionLedger, MAX_EXPIRED_MARKERS, MAX_PENDING_NOTES, MAX_RESOLVED_INCIDENTS,
    MIN_NOTE_BYTES,
};

#[test]
fn ledger_load_merges_legacy_fields_caps_lists_and_persists_with_lock() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let proj = dir.path().join("proj");
    fs::create_dir_all(&state).unwrap();
    fs::create_dir_all(proj.join(".ai")).unwrap();
    let root = proj.to_string_lossy().into_owned();
    let pk = "projkey123";
    let state_path = state.join(format!("TestCompletionCheck-{pk}.json"));

    let legacy_doc = json!({
        "resolvedIncident": "legacy-res",
        "pendingNoteKey": "legacy-note",
        "pendingNoteReason": "legacy reason",
        "pendingNoteBaseline": 10,
        "pendingNoteOrigin": null,
        "noteDiagnosticFingerprint": "diag-1",
        "deferredFingerprint": "def-1",
        "expiredMarkers": [{"runId":"e1","detail":"old"}],
        "retiredNotes": [{"key":"ret1","reason":"ordinary"}],
        "recoveryAssociations": [{"incidentKey":"rec1","recoveryRunId":"r-ok"}],
        "historicalDispositions": [{"runId":"hd1","schema":1}],
    });
    fs::write(&state_path, legacy_doc.to_string()).unwrap();

    let mut ledger = CompletionLedger::load(&state, &root, pk, 12);
    assert_eq!(ledger.note_diagnostic_fingerprint, "diag-1");
    assert_eq!(ledger.deferred_fingerprint, "def-1");
    assert!(ledger.test_incident_resolved("legacy-res"));
    assert!(ledger.pending_notes.contains_key("legacy-note"));
    assert!(ledger.retired_notes.contains_key("ret1"));
    assert!(ledger.recovery_associations.contains_key("rec1"));
    assert!(ledger.historical_dispositions.contains_key("hd1"));
    assert_eq!(ledger.expired_markers.len(), 1);

    // Backup creates a verified copy and caches path.
    let backup1 = ledger.backup_completion_ledger().unwrap();
    let backup2 = ledger.backup_completion_ledger().unwrap();
    assert_eq!(backup1, backup2);
    assert!(std::path::Path::new(&backup1).is_file());

    // Cap enforcement on resolved_incidents and expired_markers.
    ledger.add_resolved_incident("   ");
    for i in 0..(MAX_RESOLVED_INCIDENTS + 5) {
        ledger.add_resolved_incident(&format!("res-{i}"));
    }
    assert_eq!(ledger.resolved_incidents.len(), MAX_RESOLVED_INCIDENTS);

    for i in 0..(MAX_EXPIRED_MARKERS + 5) {
        ledger.add_expired_marker(&format!("exp-{i}"), "detail");
    }
    ledger.add_expired_marker("exp-10", "dup ignored");
    ledger.add_expired_marker("   ", "blank runId");
    assert_eq!(ledger.expired_markers.len(), MAX_EXPIRED_MARKERS);

    // Unknown note diagnostic reports once per fingerprint.
    let diag = ledger.get_unknown_note_diagnostic();
    assert_eq!(diag.len(), 1);
    assert!(diag[0].contains("legacy-note"));
    assert!(ledger.get_unknown_note_diagnostic().is_empty());

    // Save with lock removes legacy singular fields and persists arrays.
    ledger.save_with_lock(true, |_| Ok(())).unwrap();
    let saved: Value = serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
    assert!(saved.get("resolvedIncident").is_none());
    assert!(saved.get("pendingNoteKey").is_none());
    assert!(saved.get("legacyBackupPath").is_some());
    assert!(saved["resolvedIncidents"].as_array().unwrap().len() == MAX_RESOLVED_INCIDENTS);
}

#[test]
fn note_origin_registration_satisfaction_and_overflow_handling() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let proj = dir.path().join("proj");
    fs::create_dir_all(&state).unwrap();
    fs::create_dir_all(proj.join(".ai")).unwrap();
    let root = proj.to_string_lossy().into_owned();
    let pk = "pknotes";
    let mut ledger = CompletionLedger::load(&state, &root, pk, 12);

    assert_eq!(earliest_baseline(-1, 5), 5);
    assert_eq!(earliest_baseline(5, -1), 5);
    assert_eq!(earliest_baseline(9, 3), 3);
    let copied = copy_pending_note_entry(&json!({"key":"x","reason":"r"}), 12);
    assert!(copied.get("key").is_none());
    assert_eq!(copied["baseline"], 12);

    let ab_key = get_abandoned_incident_key(&json!({
        "runId":"r1","ownerPid":99,"markerCreatedUtc":"2026-01-01T00:00:00Z"
    }));
    assert_eq!(ab_key.len(), 10);

    let res_path = state.join(format!("TestRunGuard-result-{pk}-r1.json"));
    fs::write(
        &res_path,
        json!({
            "runId":"r1","commandFingerprint":"cmd1","workingDirectory":root,
            "overall":"terminated","terminateReason":"timeout","endedUtc":"2026-01-01T00:00:00Z"
        })
        .to_string(),
    )
    .unwrap();
    assert!(
        ledger
            .new_note_origin("invalid", res_path.to_str().unwrap())
            .is_none()
    );
    let org = ledger
        .new_note_origin("result", res_path.to_str().unwrap())
        .unwrap();
    assert!(ledger.test_note_origin(&org));
    let mut bad_org = org.clone();
    bad_org["receiptSha256"] = json!("short");
    assert!(!ledger.test_note_origin(&bad_org));

    let inc_key = short_hash("inc-1");
    ledger.register_pending_note(&inc_key, "timeout happened", Some(org.clone()));
    assert!(ledger.pending_notes.contains_key(&inc_key));
    assert!(!ledger.test_pending_note_satisfied(&inc_key));
    assert!(!test_note_tag_present(&root, ""));
    assert!(!test_note_tag_present(&root, &inc_key));

    let note_file = proj.join(".ai/BUGS.md");
    fs::write(
        &note_file,
        format!(
            "Test incident: {inc_key}\n{}\n",
            "x".repeat(MIN_NOTE_BYTES as usize + 20)
        ),
    )
    .unwrap();
    assert!(get_note_bytes(&root) > MIN_NOTE_BYTES);
    assert!(get_note_text(&root).contains(&inc_key));
    assert!(test_note_tag_present(&root, &inc_key));
    assert!(ledger.test_pending_note_satisfied(&inc_key));

    // Overflow auto-resolves a satisfied entry before flagging overflow.
    for i in 0..(MAX_PENDING_NOTES - 1) {
        ledger.register_pending_note(&format!("k{i:03}"), "timeout", Some(org.clone()));
    }
    assert_eq!(ledger.pending_notes.len(), MAX_PENDING_NOTES);
    ledger.register_pending_note("overflow-after-resolve", "timeout", Some(org.clone()));
    assert!(!ledger.pending_overflow);
    assert!(ledger.test_incident_resolved(&inc_key));

    ledger.register_pending_note("overflow-real", "timeout", Some(org));
    assert!(ledger.pending_overflow);
}

#[test]
fn repair_legacy_obligations_retires_ordinary_failure_and_repairs_terminated_result() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let proj = dir.path().join("proj");
    fs::create_dir_all(&state).unwrap();
    fs::create_dir_all(&proj).unwrap();
    let root = proj.to_string_lossy().into_owned();
    let pk = "pkrep";
    let state_path = state.join(format!("TestCompletionCheck-{pk}.json"));
    fs::write(&state_path, "{}").unwrap();

    // Ordinary assertion failure receipt -> should be retired.
    let ord_doc = json!({
        "runId":"ord1","commandFingerprint":"cmd-ord","workingDirectory":root,
        "overall":"failed","terminated":false,"terminateReason":"","leakedProcessIds":[],
        "endedUtc":"2026-01-01T00:00:00Z"
    });
    let ord_path = state.join(format!("TestRunGuard-result-{pk}-ord1.json"));
    fs::write(&ord_path, ord_doc.to_string()).unwrap();
    let ord_key = short_hash("cmd-ord|failed||");

    // Terminated receipt -> should be repaired with actionable origin.
    let term_doc = json!({
        "runId":"term1","commandFingerprint":"cmd-term","workingDirectory":root,
        "overall":"terminated","terminated":true,"terminateReason":"timeout","leakedProcessIds":[],
        "endedUtc":"2026-01-01T00:00:00Z"
    });
    let term_path = state.join(format!("TestRunGuard-result-{pk}-term1.json"));
    fs::write(&term_path, term_doc.to_string()).unwrap();
    let term_key = short_hash("cmd-term|terminated|timeout|");

    let mut ledger = CompletionLedger::load(&state, &root, pk, 12);
    ledger
        .pending_notes
        .insert(ord_key.clone(), json!({"reason":"","baseline":0}));
    ledger
        .pending_notes
        .insert(term_key.clone(), json!({"reason":"old","baseline":5}));

    ledger.repair_legacy_obligations().unwrap();
    assert!(ledger.retired_notes.contains_key(&ord_key));
    assert!(!ledger.pending_notes.contains_key(&ord_key));
    assert!(ledger.test_note_obligation_actionable(&ledger.pending_notes[&term_key]));

    // Test result_incident_resolved with recovery association hash verification.
    let orig_bytes = fs::read(&term_path).unwrap();
    let sha = nhm_core::hash::sha256_hex(&orig_bytes);
    ledger.recovery_associations.insert(
        term_key.clone(),
        json!({
            "incidentKey": term_key,
            "negativeReceipts": [{"runId":"term1","receiptSha256":sha}]
        }),
    );
    ledger.add_resolved_incident(&term_key);
    assert!(ledger.test_result_incident_resolved(&term_doc, term_path.to_str().unwrap()));
    assert!(!ledger.test_result_incident_resolved(&term_doc, ""));
}

#[test]
fn apply_disk_document_handles_legacy_fields_expired_markers_and_caps() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let proj = dir.path().join("proj");
    fs::create_dir_all(&state).unwrap();
    fs::create_dir_all(&proj).unwrap();
    let root = proj.to_string_lossy().into_owned();
    let pk = "pklg";
    let mut resolved: Vec<String> = (0..(MAX_RESOLVED_INCIDENTS + 5))
        .map(|i| format!("res-{i}"))
        .collect();
    resolved.push("res-dup".to_owned());
    let mut pending: Vec<serde_json::Value> = (0..(MAX_PENDING_NOTES + 5))
        .map(|i| json!({"key": format!("pk-{i}"), "reason": "r", "baseline": i}))
        .collect();
    pending.push(json!({"key": "res-dup", "reason": "skip", "baseline": 1}));
    let doc = json!({
        "retiredNotes": [{"key": "ret-1", "reason": "old"}],
        "recoveryAssociations": [{"incidentKey": "inc-1", "negativeReceipts": []}],
        "historicalDispositions": [{"runId": "hr-1", "reason": "disp"}],
        "resolvedIncidents": resolved,
        "pendingNotes": pending,
        "expiredMarkers": [{"runId": "exp-1", "detail": "d"}, {"runId": "", "detail": "empty"}],
    });
    fs::write(
        state.join(format!("TestCompletionCheck-{pk}.json")),
        doc.to_string(),
    )
    .unwrap();
    let ledger = CompletionLedger::load(&state, &root, pk, 12);
    assert!(ledger.retired_notes.contains_key("ret-1"));
    assert!(ledger.recovery_associations.contains_key("inc-1"));
    assert!(ledger.historical_dispositions.contains_key("hr-1"));
    assert!(ledger.resolved_incidents.len() <= MAX_RESOLVED_INCIDENTS);
    assert_eq!(ledger.pending_notes.len(), MAX_PENDING_NOTES + 5);
    assert!(ledger.pending_overflow);

    // Re-apply disk doc (non-initial) merges actionable entry over non-actionable.
    let merge_doc = json!({
        "pendingNotes": [
            {"key": "merge-1", "reason": "new", "baseline": 2, "origin": {"kind": "result", "path": "a.json"}}
        ],
        "expiredMarkers": [{"runId": "exp-2", "detail": "d2"}]
    });
    let mut merge_ledger = CompletionLedger::load(&state, &root, "pk-merge1", 12);
    merge_ledger
        .pending_notes
        .insert("merge-1".to_owned(), json!({"reason": "", "baseline": 10}));
    merge_ledger.apply_disk_document(&merge_doc, false);
    assert!(merge_ledger.pending_notes.contains_key("merge-1"));

    // Legacy single-field format when arrays are omitted.
    let leg_doc = json!({
        "resolvedIncident": "leg-res",
        "pendingNoteKey": "leg-pend",
        "pendingNoteReason": "why",
        "pendingNoteBaseline": 4,
    });
    let mut leg_ledger = CompletionLedger::load(&state, &root, "pk-leg2", 12);
    leg_ledger.apply_disk_document(&leg_doc, true);
    assert!(leg_ledger.resolved_incidents.iter().any(|x| x == "leg-res"));
    assert!(leg_ledger.pending_notes.contains_key("leg-pend"));
}

#[test]
fn legacy_ownerless_repair_requires_proven_inactive_owner_and_keeps_receipt_pin() {
    use nhm_core::clock::{Duration, Utc};
    use nhm_core::process_tree::ProcessSnapshotEntry;
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let project = dir.path().join("project");
    fs::create_dir_all(&state).unwrap();
    fs::create_dir_all(&project).unwrap();
    let cwd = project.to_string_lossy().into_owned();
    let pk = "repair-pk";
    fs::write(state.join(format!("TestCompletionCheck-{pk}.json")), "{}").unwrap();
    let mut ledger = CompletionLedger::load(&state, &cwd, pk, 12);
    let timestamp = Utc::now() - Duration::from_mins(5);
    let marker = |run, pid| {
        json!({
            "workingDirectory":cwd, "runId":run, "commandFingerprint":"cmd",
            "ownerPid":pid, "ownerProcessStartUtc":timestamp.to_rfc3339(),
            "markerCreatedUtc":timestamp.to_rfc3339()
        })
    };
    let gone = marker("gone", 10001);
    let live = marker("live", 10002);
    for (id, doc) in [("gone", &gone), ("live", &live)] {
        fs::write(
            state.join(format!("TestRunGuard-active-{pk}-{id}.json")),
            doc.to_string(),
        )
        .unwrap();
    }
    let gone_key = get_abandoned_incident_key(&gone);
    let live_key = get_abandoned_incident_key(&live);
    for key in [&gone_key, &live_key] {
        ledger
            .pending_notes
            .insert(key.clone(), json!({"reason":"legacy","baseline":17}));
    }
    // No inventory cannot establish death.
    ledger
        .repair_legacy_obligations_from_snapshot(|| None)
        .unwrap();
    assert!(ledger.pending_notes[&gone_key].get("origin").is_none());
    let inventory = vec![ProcessSnapshotEntry {
        process_id: 10002,
        parent_process_id: 0,
        creation_date: Some(timestamp),
        name: "fixture".into(),
        executable_path: String::new(),
        command_line: String::new(),
    }];
    ledger
        .repair_legacy_obligations_from_snapshot(|| Some(inventory))
        .unwrap();
    let repaired = &ledger.pending_notes[&gone_key];
    assert_eq!(repaired["origin"]["kind"], "ownerless");
    assert_eq!(repaired["origin"]["runId"], "gone");
    assert_eq!(repaired["baseline"], 17);
    assert!(
        repaired["reason"]
            .as_str()
            .unwrap()
            .contains("owner process 10001 is gone")
    );
    assert!(ledger.test_note_obligation_actionable(repaired));
    assert!(ledger.pending_notes[&live_key].get("origin").is_none());
    assert!(std::path::Path::new(&ledger.backup_completion_ledger().unwrap()).exists());
    assert!(
        state
            .join(format!("TestRunGuard-active-{pk}-gone.json"))
            .exists()
    );
}

#[test]
fn legacy_single_recovery_pin_rejects_changed_receipt_and_wrong_run() {
    use super::super::evidence::get_result_incident_key;
    let dir = tempdir().unwrap();
    let cwd = dir.path().to_str().unwrap();
    let mut ledger = CompletionLedger::load(dir.path(), cwd, "legacy-pin", 12);
    let doc = json!({"runId":"negative","overall":"failed","commandFingerprint":"cmd","workingDirectory":cwd});
    let path = dir
        .path()
        .join("TestRunGuard-result-legacy-pin-negative.json");
    fs::write(&path, doc.to_string()).unwrap();
    let path = path.to_str().unwrap();
    let key = get_result_incident_key(&doc, path);
    let fingerprint = nhm_core::hash::sha256_hex(doc.to_string().as_bytes());
    ledger.add_resolved_incident(&key);
    ledger.recovery_associations.insert(
        key.clone(),
        json!({"negativeRunId":"negative","negativeReceiptSha256":fingerprint}),
    );
    assert!(ledger.test_result_incident_resolved(&doc, path));

    ledger.recovery_associations.get_mut(&key).unwrap()["negativeRunId"] = json!("wrong");
    assert!(!ledger.test_result_incident_resolved(&doc, path));
    ledger.recovery_associations.get_mut(&key).unwrap()["negativeRunId"] = json!("negative");
    fs::write(path, "changed").unwrap();
    assert!(!ledger.test_result_incident_resolved(&doc, path));
    fs::write(path, format!("{}\n", doc)).unwrap();
    assert!(!ledger.test_result_incident_resolved(&doc, path));
}
