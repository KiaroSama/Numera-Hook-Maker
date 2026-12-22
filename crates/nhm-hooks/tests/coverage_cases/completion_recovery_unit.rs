use std::fs;
use std::process::Command;

use nhm_core::clock::{Duration, Utc};
use nhm_core::git_meta::RepositoryStateEvidence;
use nhm_core::hash::{sha256_hex, short_hash};
use serde_json::json;
use tempfile::tempdir;

use super::super::ledger::CompletionLedger;
use super::{
    get_disposition_authorization, has_substantive_incident_section, is_markdown_heading_line,
    read_disposition_document, set_verified_incident_recovery, test_historical_disposition,
};

fn init_git_repo(root: &std::path::Path) {
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
    };
    git(&["init"]);
    fs::write(root.join("README.md"), "# Demo\n").unwrap();
    git(&["add", "README.md"]);
    git(&[
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-m",
        "init",
    ]);
}

#[test]
fn markdown_heading_and_substantive_incident_section_checks() {
    assert!(is_markdown_heading_line("# Heading"));
    assert!(is_markdown_heading_line("  ######\tHeading"));
    assert!(!is_markdown_heading_line("####### Too deep"));
    assert!(!is_markdown_heading_line("#NoSpace"));
    assert!(!is_markdown_heading_line("plain text"));

    let key = "0123456789";
    let short_body = format!(
        "Test incident: {key}\ntoo short\n## Next\n{}",
        "x".repeat(200)
    );
    assert!(!has_substantive_incident_section(&short_body, key, 80));

    let good_body = format!(
        "Test incident: otherkey\n{}\nTest incident: {key}\n{}\n## Next\nshort",
        "z".repeat(120),
        "Cause and verified repair details exceeding eighty bytes cleanly for this incident."
    );
    assert!(has_substantive_incident_section(&good_body, key, 80));

    let eof_body = format!(
        "Test incident: {key}\n{}\n",
        "Substantive explanation right at the end of the file with no following heading line."
    );
    assert!(has_substantive_incident_section(&eof_body, key, 80));

    let wrong_key = format!("Test incident: deadbeef00\n{}\n", "a".repeat(120));
    assert!(!has_substantive_incident_section(&wrong_key, key, 80));
}

#[test]
fn disposition_document_authorization_and_historical_verification() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let req_path = root.join("req.json");
    let ev_path = root.join("ev.json");
    let rec_path = root.join("rec.json");
    let bad_array = root.join("arr.json");
    let big = root.join("big.json");

    fs::write(&bad_array, "[1,2,3]").unwrap();
    assert!(
        read_disposition_document(&bad_array)
            .unwrap_err()
            .contains("Malformed")
    );
    fs::File::create(&big).unwrap().set_len(65_537).unwrap();
    assert!(
        read_disposition_document(&big)
            .unwrap_err()
            .contains("<=64 KiB")
    );

    let ev_bytes = json!({"detail":"obsolete fixture"}).to_string();
    fs::write(&ev_path, &ev_bytes).unwrap();
    let ev_sha = sha256_hex(ev_bytes.as_bytes());

    let rec_bytes = json!({"runId":"r-hist","overall":"failed"}).to_string();
    fs::write(&rec_path, &rec_bytes).unwrap();
    let rec_sha = sha256_hex(rec_bytes.as_bytes());

    let created = Utc::now() - Duration::from_mins(5);
    let req_bytes = json!({
        "runId":"r-hist",
        "evidencePath": ev_path.to_string_lossy(),
        "receiptSha256": rec_sha,
        "createdUtc": created.to_rfc3339()
    })
    .to_string();
    fs::write(&req_path, &req_bytes).unwrap();
    let req = read_disposition_document(&req_path).unwrap();

    let tx = root.join("transcript.jsonl");
    let uuid = "12345678-1234-1234-1234-123456789abc";
    let bad_uuid = get_disposition_authorization(
        &tx,
        "not-a-uuid",
        &req.sha256,
        root.to_str().unwrap(),
        created,
    );
    assert!(bad_uuid.unwrap_err().contains("UUID"));

    let auth_line = json!({
        "uuid": uuid,
        "type": "user",
        "sessionId": "sess-1",
        "cwd": root.to_string_lossy(),
        "timestamp": (Utc::now() - Duration::from_secs(10)).to_rfc3339(),
        "message": {
            "role": "user",
            "content": [{"type":"text","text": format!("::test-disposition {}", req.sha256)}]
        }
    });
    fs::write(&tx, auth_line.to_string()).unwrap();
    let auth =
        get_disposition_authorization(&tx, uuid, &req.sha256, root.to_str().unwrap(), created)
            .unwrap();
    assert_eq!(auth["recordId"], uuid);
    assert_eq!(auth["requestSha256"], req.sha256);

    // Wrong command text rejected.
    let bad_text = json!({
        "uuid": uuid,
        "type": "user",
        "sessionId": "sess-1",
        "cwd": root.to_string_lossy(),
        "timestamp": (Utc::now() - Duration::from_secs(10)).to_rfc3339(),
        "message": {"role":"user","content":"wrong"}
    });
    fs::write(&tx, bad_text.to_string()).unwrap();
    assert!(
        get_disposition_authorization(&tx, uuid, &req.sha256, root.to_str().unwrap(), created)
            .unwrap_err()
            .contains("exact request bytes")
    );

    let mut ledger = CompletionLedger::load(root, root.to_str().unwrap(), "pk", 12);
    let access = RepositoryStateEvidence {
        project_key: "pk".into(),
        repository_state_fingerprint: "tree".into(),
        state: "available".into(),
        binding_fingerprint: "tree".into(),
        diagnosis: String::new(),
        repository_root: root.to_string_lossy().into_owned(),
        git_environment: Default::default(),
    };
    assert!(!test_historical_disposition(
        &ledger,
        &json!({"runId":"r-hist"}),
        rec_path.to_str().unwrap(),
        &access
    ));
    ledger.historical_dispositions.insert(
        "r-hist".into(),
        json!({
            "schema": 1,
            "disposition": "obsolete",
            "projectRoot": root.to_string_lossy(),
            "receiptSha256": rec_sha,
            "requestPath": req_path.to_string_lossy(),
            "requestSha256": req.sha256,
            "evidenceSha256": ev_sha,
        }),
    );
    assert!(test_historical_disposition(
        &ledger,
        &json!({"runId":"r-hist"}),
        rec_path.to_str().unwrap(),
        &access
    ));
    // Tampering receipt invalidates disposition.
    fs::write(
        &rec_path,
        json!({"runId":"r-hist","overall":"ok"}).to_string(),
    )
    .unwrap();
    assert!(!test_historical_disposition(
        &ledger,
        &json!({"runId":"r-hist"}),
        rec_path.to_str().unwrap(),
        &access
    ));
}

#[test]
fn set_verified_incident_recovery_validates_note_and_reason_and_active_markers() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    init_git_repo(root);
    let state = root.join("state");
    fs::create_dir(&state).unwrap();
    let pk = "fix";
    let key = short_hash("suite|terminated|timeout|");
    let neg_path = state.join(format!("TestRunGuard-result-{pk}-neg.json"));
    let neg_doc = json!({
        "runId":"neg","commandFingerprint":"suite","projectFingerprint":"fp",
        "workingDirectory":root,"startedUtc":"2020-01-01T10:00:00Z",
        "endedUtc":"2020-01-01T10:05:00Z","overall":"terminated",
        "terminateReason":"timeout","exitCode":124,"terminated":true,"leakedProcessIds":[]
    });
    fs::write(&neg_path, serde_json::to_vec(&neg_doc).unwrap()).unwrap();
    let rec_path = state.join(format!("TestRunGuard-result-{pk}-rec.json"));
    let rec_doc = json!({
        "runId":"rec","commandFingerprint":"suite","projectFingerprint":"fp",
        "workingDirectory":root,"startedUtc":"2020-01-01T10:06:00Z",
        "endedUtc":"2020-01-01T10:07:00Z","overall":"ok",
        "exitCode":0,"terminated":false,"leakedProcessIds":[]
    });
    fs::write(&rec_path, serde_json::to_vec(&rec_doc).unwrap()).unwrap();

    let mut ledger = CompletionLedger::load(&state, root.to_str().unwrap(), pk, 12);
    let org = ledger.new_note_origin("result", neg_path.to_str().unwrap());
    ledger.register_pending_note(&key, "timeout occurred", org);

    let long_reason = "The same integration suite was rerun after fixing the timeout source and completed cleanly with zero leaks.";
    let err_no_note =
        set_verified_incident_recovery(&mut ledger, &key, "rec", long_reason).unwrap_err();
    assert!(err_no_note.contains("baseline"), "{err_no_note}");

    // Unrelated growth without tag fails.
    fs::create_dir_all(root.join(".ai")).unwrap();
    fs::write(root.join(".ai/BUGS.md"), "a".repeat(200)).unwrap();
    assert!(
        set_verified_incident_recovery(&mut ledger, &key, "rec", long_reason)
            .unwrap_err()
            .contains("baseline")
    );

    // Tag with short section + unrelated growth fails substantive incident section check.
    fs::write(
        root.join(".ai/BUGS.md"),
        format!(
            "Test incident: {key}\nshort\n## Other\n{}\n",
            "b".repeat(200)
        ),
    )
    .unwrap();
    let err_sub =
        set_verified_incident_recovery(&mut ledger, &key, "rec", long_reason).unwrap_err();
    assert!(err_sub.contains("substantive recovery"), "{err_sub}");

    // Short reason fails even when note is substantive.
    fs::write(
        root.join(".ai/BUGS.md"),
        format!(
            "Test incident: {key}\n{}\n",
            "Root cause identified, bounded timeout repaired, and verified with a clean rerun of the full suite."
        ),
    )
    .unwrap();
    assert!(
        set_verified_incident_recovery(&mut ledger, &key, "rec", "too short")
            .unwrap_err()
            .contains("Reason:")
    );

    // Active malformed marker refuses recovery.
    let bad_active = state.join(format!("TestRunGuard-active-{pk}-bad.json"));
    fs::write(&bad_active, "{bad").unwrap();
    assert!(
        set_verified_incident_recovery(&mut ledger, &key, "rec", long_reason)
            .unwrap_err()
            .contains("Malformed active")
    );
    fs::remove_file(bad_active).unwrap();

    // Valid recovery succeeds.
    set_verified_incident_recovery(&mut ledger, &key, "rec", long_reason).unwrap();
    assert!(ledger.test_incident_resolved(&key));
}

#[test]
fn recovery_rejects_inconsistent_leaks_unverified_active_owners_and_unactionable_notes() {
    use super::super::evidence::get_result_incident_key;
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let proj = dir.path().join("proj");
    fs::create_dir_all(&state).unwrap();
    fs::create_dir_all(&proj).unwrap();
    init_git_repo(&proj);
    let root = proj.to_string_lossy().into_owned();
    let pk = "pkrec2";
    let long_reason = "Verified root cause, added regression test, cleaned leaked child process, and confirmed clean guarded rerun.";
    let now = Utc::now();
    let neg_path = state.join(format!("TestRunGuard-result-{pk}-neg2.json"));
    let rec_path = state.join(format!("TestRunGuard-result-{pk}-rec2.json"));
    let negative = json!({
        "runId": "neg2", "commandFingerprint": "cmd", "projectFingerprint":"prior",
        "workingDirectory": root, "overall": "terminated", "terminated": true,
        "exitCode":124, "terminateReason": "timeout", "leakedProcessIds": [],
        "startedUtc": (now - Duration::from_mins(10)).to_rfc3339(),
        "endedUtc": (now - Duration::from_mins(5)).to_rfc3339()
    });
    let rec = json!({
        "runId": "rec2", "commandFingerprint":"cmd", "projectFingerprint":"after",
        "workingDirectory": root, "overall":"ok", "terminated":false, "exitCode":0,
        "leakedProcessIds": [],
        "startedUtc": (now - Duration::from_mins(4)).to_rfc3339(),
        "endedUtc": (now - Duration::from_mins(3)).to_rfc3339()
    });
    let key = get_result_incident_key(&negative, neg_path.to_str().unwrap());
    fs::write(&neg_path, negative.to_string()).unwrap();
    let mut early = rec.clone();
    early["startedUtc"] = json!((now - Duration::from_mins(8)).to_rfc3339());
    fs::write(&rec_path, early.to_string()).unwrap();
    let mut ledger = CompletionLedger::load(&state, &root, pk, 12);
    assert!(
        set_verified_incident_recovery(&mut ledger, &key, "rec2", long_reason)
            .unwrap_err()
            .contains("strictly after ALL")
    );

    fs::write(&rec_path, rec.to_string()).unwrap();
    let unknown_act = state.join(format!("TestRunGuard-active-{pk}-unknown.json"));
    fs::write(&unknown_act, json!({"workingDirectory":root, "ownerPid":99999999, "runId":"unknown", "markerCreatedUtc":now.to_rfc3339()}).to_string()).unwrap();
    assert!(
        set_verified_incident_recovery(&mut ledger, &key, "rec2", long_reason)
            .unwrap_err()
            .contains("unresolved ownership")
    );
    fs::remove_file(unknown_act).unwrap();

    let current_pid = std::process::id();
    for (leaks, identity_field, complete, expected) in [
        (json!(["not-a-pid"]), None, true, "cannot be validated"),
        (
            json!([current_pid]),
            Some(json!([])),
            true,
            "identities are inconsistent",
        ),
        (
            json!([current_pid]),
            None,
            false,
            "inventory was incomplete",
        ),
        (
            json!([current_pid]),
            None,
            true,
            "PID present/ownership uncertain",
        ),
    ] {
        let mut doc = negative.clone();
        doc["leakedProcessIds"] = leaks;
        doc["leakCheckComplete"] = json!(complete);
        if let Some(identities) = identity_field {
            doc["leakedProcessIdentities"] = identities;
        }
        fs::write(&neg_path, doc.to_string()).unwrap();
        let key = get_result_incident_key(&doc, neg_path.to_str().unwrap());
        let error =
            set_verified_incident_recovery(&mut ledger, &key, "rec2", long_reason).unwrap_err();
        assert!(error.contains(expected), "{error}");
        assert!(!ledger.test_incident_resolved(&key));
    }
    fs::write(&neg_path, negative.to_string()).unwrap();
    ledger
        .pending_notes
        .insert(key.clone(), json!({"reason":"","baseline":0}));
    assert!(
        set_verified_incident_recovery(&mut ledger, &key, "rec2", long_reason)
            .unwrap_err()
            .contains("Legacy origin UNKNOWN")
    );
    assert!(!ledger.test_incident_resolved(&key));
    ledger.pending_notes.remove(&key);
    set_verified_incident_recovery(&mut ledger, &key, "rec2", long_reason).unwrap();
    let association = ledger.recovery_associations.get_mut(&key).unwrap();
    association
        .as_object_mut()
        .unwrap()
        .remove("negativeReceipts");
    // An already verified legacy single-pin recovery is idempotent.
    set_verified_incident_recovery(&mut ledger, &key, "rec2", long_reason).unwrap();
    fs::write(&rec_path, format!("{}\n", rec)).unwrap();
    assert!(
        set_verified_incident_recovery(&mut ledger, &key, "rec2", long_reason)
            .unwrap_err()
            .contains("Different recovery already pinned")
    );
}
