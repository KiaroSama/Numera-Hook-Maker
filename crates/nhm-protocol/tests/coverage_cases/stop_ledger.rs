use super::*;

struct LedgerCleanup(Vec<PathBuf>);

impl Drop for LedgerCleanup {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = fs::remove_file(p);
            let _ = fs::remove_file(append_extension(p, ".lock"));
        }
    }
}

#[test]
fn state_labels_project_keys_budget_and_agent_keys_follow_contract() {
    assert_eq!(StopLedgerReadState::Absent.as_str(), "absent");
    assert_eq!(StopLedgerReadState::Valid.as_str(), "valid");
    assert_eq!(StopLedgerReadState::Corrupt.as_str(), "corrupt");
    assert_eq!(StopLedgerReadState::Unsupported.as_str(), "unsupported");

    assert_eq!(get_stop_project_key("   "), short_hash(""));
    #[cfg(windows)]
    {
        assert_eq!(
            get_stop_project_key("C:/Repo/Sub/"),
            get_stop_project_key("c:\\repo\\sub")
        );
        assert_eq!(get_stop_project_key("C:").len(), 10);
    }
    #[cfg(not(windows))]
    {
        assert_ne!(
            get_stop_project_key("/Repo/Sub"),
            get_stop_project_key("/repo/sub")
        );
        assert_ne!(
            get_stop_project_key("/repo/sub"),
            get_stop_project_key("/repo\\sub")
        );
        assert_eq!(
            get_stop_project_key("/Repo/Sub/"),
            get_stop_project_key("/Repo/./Sub")
        );
        assert!(get_stop_project_key("/Repo/Sub").starts_with("v2-"));
    }
    assert!(
        get_stop_ledger_path("c:/repo")
            .unwrap()
            .to_string_lossy()
            .contains("StopLedger-")
    );
    assert!((1..=50).contains(&get_stop_correction_budget()));

    let main_stop = json!({"hook_event_name": "Stop", "session_id": "s1"});
    assert_eq!(get_stop_agent_key(&main_stop), "main");
    let sub_anon = json!({"hook_event_name": "SubagentStop", "session_id": "s1"});
    assert_eq!(get_stop_agent_key(&sub_anon), "a:subagent-unidentified");
    let sub_id = json!({"hook_event_name": "SubagentStop", "agent_id": "Agent-1"});
    assert!(get_stop_agent_key(&sub_id).starts_with("a:"));
    let sub_tx = json!({"hook_event_name": "SubagentStop", "agent_transcript_path": "/tmp/a.jsonl", "agent_id": "x"});
    assert_ne!(get_stop_agent_key(&sub_tx), get_stop_agent_key(&sub_id));

    assert!(get_stop_event_id(&main_stop).starts_with("unknown:"));
    let keys = get_stop_ledger_keys(&main_stop, "Git-Sync Check!");
    assert!(keys.entry_key.ends_with("|GitSyncCheck"));
    assert!(get_stop_suppression_identity(&main_stop).contains("|s1|main|unknown:"));
}

#[test]
fn ledger_read_state_classifies_absent_valid_unsupported_and_corrupt_files() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.json");
    assert_eq!(
        get_stop_ledger_state(&missing).state,
        StopLedgerReadState::Absent
    );
    assert_eq!(read_stop_ledger(&missing), new_stop_ledger_document());

    assert_eq!(
        get_stop_ledger_state(dir.path()).state,
        StopLedgerReadState::Corrupt
    );
    assert!(!test_stop_ledger_writable(dir.path()));
    assert!(!test_stop_ledger_writable(Path::new("relative_only.json")));

    let nested = dir.path().join("deep").join("ledger.json");
    assert!(test_stop_ledger_writable(&nested));
    assert!(nested.parent().unwrap().is_dir());

    // Valid BOM-prefixed document with string version.
    let valid_path = dir.path().join("valid.json");
    let valid_doc = json!({
        "version": "1",
        "chains": {"c|s|main": {"id": "abc", "blocks": 2, "event": "unknown:1"}},
        "entries": {},
        "unresolved": {}
    });
    fs::write(&valid_path, format!("\u{FEFF}{valid_doc}")).unwrap();
    assert_eq!(
        get_stop_ledger_state(&valid_path).state,
        StopLedgerReadState::Valid
    );

    // Unsupported version.
    let unsup_path = dir.path().join("unsup.json");
    fs::write(
        &unsup_path,
        json!({"version": 2, "chains": {}, "entries": {}, "unresolved": {}}).to_string(),
    )
    .unwrap();
    assert_eq!(
        get_stop_ledger_state(&unsup_path).state,
        StopLedgerReadState::Unsupported
    );

    // Corrupt variants: bad JSON, non-object, missing map, bad chain blocks, empty chain id, non-int version, oversized.
    let corrupt_path = dir.path().join("corrupt.json");
    for content in [
        "{bad".to_owned(),
        "[]".to_owned(),
        json!({"version": 1, "chains": {}, "entries": {}}).to_string(),
        json!({"version": 1, "chains": {"k": {"id": "", "blocks": 0}}, "entries": {}, "unresolved": {}}).to_string(),
        json!({"version": 1, "chains": {"k": {"id": "x", "blocks": 99}}, "entries": {}, "unresolved": {}}).to_string(),
        json!({"version": "nope", "chains": {}, "entries": {}, "unresolved": {}}).to_string(),
    ] {
        fs::write(&corrupt_path, content).unwrap();
        assert_eq!(
            get_stop_ledger_state(&corrupt_path).state,
            StopLedgerReadState::Corrupt
        );
    }
    fs::write(
        &corrupt_path,
        vec![b' '; (STOP_LEDGER_MAX_BYTES + 1) as usize],
    )
    .unwrap();
    assert_eq!(
        get_stop_ledger_state(&corrupt_path).state,
        StopLedgerReadState::Corrupt
    );

    // Atomic publish success and failure.
    let tmp = dir.path().join("stage.tmp");
    let dst = dir.path().join("final.json");
    fs::write(&tmp, "{}").unwrap();
    assert!(publish_stop_ledger_file(&tmp, &dst).is_ok());
    assert!(dst.is_file());
    assert!(publish_stop_ledger_file(&dir.path().join("no-such.tmp"), &dst).is_err());
}

#[test]
fn remove_retired_stop_chains_and_resolve_stop_chain_preserve_active_sessions() {
    let mut non_obj = json!([]);
    assert!(remove_retired_stop_chains(&mut non_obj, "s-now").is_err());
    let mut no_chains = json!({});
    assert!(remove_retired_stop_chains(&mut no_chains, "s-now").is_err());
    assert!(resolve_stop_chain(&mut no_chains, "k", false, "t:1").is_err());

    let old_ts = (Utc::now() - Duration::from_hours(720)).to_rfc3339();
    let now_ts = Utc::now().to_rfc3339();
    let mut ledger = json!({
        "version": 1,
        "chains": {
            "c|s-old|main": {"id": "1", "blocks": 1, "event": "unknown:1", "eventUtc": old_ts},
            "c|s-now|main": {"id": "2", "blocks": 1, "event": "unknown:2", "eventUtc": old_ts},
            "c|s-fresh|main": {"id": "3", "blocks": 0, "event": "unknown:3", "eventUtc": now_ts},
            "c|s-nots|main": {"id": "4", "blocks": 0, "event": "unknown:4"}
        },
        "entries": {
            "c|s-old|main|H": {"blockedUtc": old_ts},
            "c|s-fresh|main|H": {"blockedUtc": now_ts}
        },
        "unresolved": {
            "c|s-old|main|H": {"session": "s-old", "lastUtc": old_ts},
            "c|s-now|main|H": {"session": "s-now", "lastUtc": old_ts}
        }
    });
    assert!(remove_retired_stop_chains(&mut ledger, "s-now").is_ok());
    let chains = ledger["chains"].as_object().unwrap();
    assert!(!chains.contains_key("c|s-old|main"));
    assert!(chains.contains_key("c|s-now|main"));
    assert!(chains.contains_key("c|s-fresh|main"));
    assert!(chains.contains_key("c|s-nots|main"));
    assert!(
        !ledger["entries"]
            .as_object()
            .unwrap()
            .contains_key("c|s-old|main|H")
    );
    assert!(
        !ledger["unresolved"]
            .as_object()
            .unwrap()
            .contains_key("c|s-old|main|H")
    );

    // Calling again when nothing is retired is a no-op.
    assert!(remove_retired_stop_chains(&mut ledger, "s-now").is_ok());

    // resolve_stop_chain creates, reuses matching/unknown event, and rotates on new t: event.
    let mut fresh_ledger = new_stop_ledger_document();
    let c1 = resolve_stop_chain(&mut fresh_ledger, "ck", false, "t:111").unwrap();
    let c2 = resolve_stop_chain(&mut fresh_ledger, "ck", true, "t:111").unwrap();
    assert_eq!(c1["id"], c2["id"]);
    let c3 = resolve_stop_chain(&mut fresh_ledger, "ck", true, "unknown:xyz").unwrap();
    assert_eq!(c1["id"], c3["id"]);
    let c4 = resolve_stop_chain(&mut fresh_ledger, "ck", false, "t:222").unwrap();
    assert_ne!(c1["id"], c4["id"]);
}

#[test]
fn admission_stand_down_history_and_corrupt_ledger_behavior() {
    use crate::client::ClientId;
    use crate::client_override::push_hook_client_override;

    let _guard = push_hook_client_override(Some(ClientId::OpenCode));
    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path().to_str().unwrap();
    let session = format!("s-adm-{}", Uuid::new_v4().simple());
    let ledger_path = get_stop_ledger_path(cwd).unwrap();
    let _cleanup = LedgerCleanup(vec![ledger_path.clone()]);

    let input = json!({
        "cwd": cwd,
        "session_id": session,
        "hook_event_name": "Stop",
    });

    assert!(get_stop_unresolved_history(cwd, &session).is_empty());
    assert!(get_stop_session_gate_history(cwd, "").is_empty());
    assert!(!test_stop_stand_down_ledger(
        &input,
        "Git-Sync-Check",
        false
    ));
    assert!(!test_stop_stand_down_ledger(&input, "Git-Sync-Check", true));

    // First block is admitted; duplicate finding fingerprint is already-claimed; distinct finding re-admits.
    let d1 = invoke_stop_admission(&input, "Git-Sync-Check", false, "fp-a");
    assert!(d1.admitted);
    assert_eq!(d1.reason, "admitted");
    assert!(!d1.degraded);
    assert!(test_stop_stand_down_ledger(&input, "Git-Sync-Check", true));

    let d2 = register_stop_block_ledger(&input, "Git-Sync-Check", true, "fp-a");
    assert!(!d2.admitted);
    assert_eq!(d2.reason, "already-claimed");

    let d3 = invoke_stop_admission(&input, "Git-Sync-Check", true, "fp-b");
    assert!(d3.admitted);
    assert_eq!(d3.reason, "admitted");

    // Exhaust the remaining budget and verify budget-spent.
    let budget = get_stop_correction_budget();
    for i in 2..budget {
        let di = invoke_stop_admission(&input, "Rules-Check", true, &format!("fp-{i}"));
        assert!(di.admitted, "block {i} should be admitted");
    }
    let spent = invoke_stop_admission(&input, "Docs-Freshness-Check", true, "fp-final");
    assert!(!spent.admitted);
    assert_eq!(spent.reason, "budget-spent");

    let gates = get_stop_session_gate_history(cwd, &session);
    assert_eq!(
        gates,
        vec![
            "Docs-Freshness-Check".to_owned(),
            "Git-Sync-Check".to_owned(),
            "Rules-Check".to_owned()
        ]
    );
    assert!(get_stop_unresolved_history(cwd, "other-session").is_empty());
    assert_eq!(get_stop_unresolved_history(cwd, "").len(), 3);

    // Corrupt ledger fails closed as degraded.
    fs::write(&ledger_path, "{corrupt").unwrap();
    let degraded = invoke_stop_admission(&input, "Git-Sync-Check", false, "fp-z");
    assert!(!degraded.admitted);
    assert!(degraded.degraded);
    assert_eq!(degraded.reason, "ledger-corrupt");
}
