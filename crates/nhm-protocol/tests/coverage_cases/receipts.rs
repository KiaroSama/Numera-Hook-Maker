use super::*;

#[test]
fn missing_receipt_input_has_no_scope() {
    assert!(get_stop_receipt_scope(None).is_none());
    assert!(get_stop_receipt_scope(Some(&serde_json::Value::Null)).is_none());
}

#[test]
fn receipt_digest_is_stable_and_uses_exact_input_bytes() {
    assert_eq!(
        get_stop_receipt_digest("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_ne!(
        get_stop_receipt_digest("abc"),
        get_stop_receipt_digest("abc\n")
    );
}

fn receipt_path(root: &Path, project: &str) -> PathBuf {
    root.join(format!(
        "GateReceipt-v2-{project}-{}-Git-Sync-Check.json",
        "a".repeat(64)
    ))
}

fn start_fixture(path: &Path, id: &str) {
    assert!(write_stop_gate_receipt_file(
        path,
        "Git-Sync-Check",
        "running",
        id
    ));
}

#[test]
fn receipt_attempts_preserve_terminal_verdicts_and_aggregate_parallel_work() {
    let dir = tempfile::tempdir().unwrap();
    let path = receipt_path(dir.path(), "abc");
    let since = Utc::now() - nhm_core::clock::Duration::from_secs(2);
    let first = "1".repeat(32);
    let second = "2".repeat(32);
    let third = "3".repeat(32);
    let summary = || read_stop_gate_receipt(&path, Some(since)).unwrap();
    let handle = |attempt_id: &str, crashed| StartedGateReceipt {
        path: path.to_str().unwrap().into(),
        gate: "Git-Sync-Check".into(),
        attempt_id: attempt_id.into(),
        crashed,
    };
    start_fixture(&path, &first);
    start_fixture(&path, &first);
    assert_eq!(summary().running_count, 1);
    assert!(!write_stop_gate_receipt_file(
        &path,
        "Git-Sync-Check",
        "pass",
        &second
    ));
    complete_stop_gate_receipt(Some(&handle(&first, false)), false);
    assert_eq!(summary().verdict, "pass");
    assert!(!write_stop_gate_receipt_file(
        &path,
        "Git-Sync-Check",
        "block",
        &first
    ));
    start_fixture(&path, &second);
    assert_eq!(summary().verdict, "running");
    complete_stop_gate_receipt(Some(&handle(&second, false)), true);
    assert_eq!(summary().verdict, "block");
    start_fixture(&path, &third);
    assert_eq!(summary().verdict, "block");
    assert_eq!(summary().running_count, 1);
    complete_stop_gate_receipt(Some(&handle(&third, true)), false);
    assert_eq!(summary().verdict, "error");
    assert_eq!(summary().running_count, 0);
    assert!(
        read_stop_gate_receipt(
            &path,
            Some(Utc::now() + nhm_core::clock::Duration::from_secs(1))
        )
        .is_none()
    );
}

#[test]
fn hourly_pruning_removes_stale_terminal_files_but_keeps_live_and_other_project_files() {
    use std::{fs::FileTimes, time::SystemTime};

    let dir = tempfile::tempdir().unwrap();
    let path = receipt_path(dir.path(), "abc");
    let other = receipt_path(dir.path(), "def");
    let live = path.with_file_name(
        path.file_name()
            .unwrap()
            .to_string_lossy()
            .replace("Git-Sync-Check", "Rules-Check"),
    );
    let id = "1".repeat(32);
    start_fixture(&path, &id);
    start_fixture(&other, &id);
    assert!(write_stop_gate_receipt_file(
        &live,
        "Rules-Check",
        "running",
        &id
    ));
    let old = Utc::now() - nhm_core::clock::Duration::from_hours(96);
    let stamp = old.to_rfc3339();
    for (p, terminal) in [(&path, true), (&other, false), (&live, false)] {
        let (scope, gate) = parse_receipt_filename(p).unwrap();
        fs::write(
            p,
            serde_json::json!({
                "schema":2, "scope":scope, "gate":gate,
                "attempts":[{"id":id, "verdict":if terminal {"pass"} else {"running"},
                    "started": stamp, "at":stamp}]
            })
            .to_string(),
        )
        .unwrap();
        fs::OpenOptions::new()
            .write(true)
            .open(p)
            .unwrap()
            .set_times(FileTimes::new().set_modified(SystemTime::from(old)))
            .unwrap();
    }
    assert!(test_receipt_prune_due(&path));
    assert!(!test_receipt_prune_due(&path));
    assert!(test_receipt_prune_due(&other));
    remove_stale_stop_gate_receipts(&path);
    assert!(!path.exists());
    assert!(live.exists());
    assert!(other.exists());
}

#[test]
fn receipt_matchers_apply_by_event_and_agent_type() {
    use serde_json::json;

    let group = json!({"matcher":"build|docs|test"});
    for (event, agent, expected) in [
        ("Stop", "", Ok(true)),
        ("SubagentStop", "docs", Ok(true)),
        ("SubagentStop", "doc", Ok(false)),
        ("SubagentStop", "", Err("agent type unavailable".into())),
    ] {
        let input = json!({"hook_event_name":event, "agent_type":agent});
        assert_eq!(
            test_stop_receipt_matcher(Some(&group), Some(&input)),
            expected
        );
    }
    let input = json!({"hook_event_name":"SubagentStop", "agent_type":"docs"});
    assert_eq!(test_stop_receipt_matcher(None, Some(&input)), Ok(true));
    assert_eq!(
        test_stop_receipt_matcher(Some(&json!({"matcher":17})), Some(&input)),
        Err("matcher type".into())
    );
}

struct StateCleanup(Vec<PathBuf>);

impl Drop for StateCleanup {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = fs::remove_file(p);
            let _ = fs::remove_file(append_extension(p, ".lock"));
        }
    }
}

fn write_config(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
}

fn valid_opencode_settings(extra_hooks: &str) -> String {
    format!(
        r#"{{"hooks":{{"Stop":[{{"hooks":[
            {{"type":"command","command":"numera-hook-maker hook Session-Summary-Check --client opencode"}},
            {{"type":"command","command":"numera-hook-maker hook Git-Sync-Check --client opencode"}}
            {extra_hooks}
        ]}}]}}}}"#
    )
}

#[test]
fn receipt_scope_and_path_validate_required_fields_and_event_contracts() {
    use crate::client_override::push_hook_client_override;
    use serde_json::json;

    let _guard = push_hook_client_override(Some(ClientId::OpenCode));
    let dir = tempfile::tempdir().unwrap();
    let settings = dir.path().join(".claude").join("settings.local.json");
    write_config(&settings, &valid_opencode_settings(""));
    let cwd = dir.path().to_str().unwrap();

    // Missing session_id / cwd / invalid event / SubagentStop without agent_id / missing turn_id.
    for bad in [
        json!({"cwd": cwd, "hook_event_name": "Stop", "turn_id": "t1", "last_assistant_message": "ok"}),
        json!({"session_id": "s1", "hook_event_name": "Stop", "turn_id": "t1", "last_assistant_message": "ok"}),
        json!({"session_id": "s1", "cwd": cwd, "hook_event_name": "PreToolUse", "turn_id": "t1", "last_assistant_message": "ok"}),
        json!({"session_id": "s1", "cwd": cwd, "hook_event_name": "SubagentStop", "turn_id": "t1", "last_assistant_message": "ok"}),
        json!({"session_id": "s1", "cwd": cwd, "hook_event_name": "Stop", "last_assistant_message": "ok"}),
        json!({"session_id": "s1", "cwd": cwd, "hook_event_name": "Stop", "turn_id": "t1"}),
    ] {
        assert!(
            get_stop_receipt_scope(Some(&bad)).is_none(),
            "expected None for {bad}"
        );
    }

    let valid = json!({
        "session_id": format!("s-scope-{}", Uuid::new_v4().simple()),
        "cwd": cwd,
        "hook_event_name": "Stop",
        "turn_id": "t1",
        "last_assistant_message": "done"
    });
    let scope = get_stop_receipt_scope(Some(&valid)).unwrap();
    assert_eq!(scope.id.len(), 64);
    assert_eq!(scope.project, get_stop_project_key(cwd));

    // Invalid gate names are rejected while valid gate names resolve to GateReceipt-v2-*.json.
    assert!(get_stop_gate_receipt_path(&valid, "bad/gate").is_empty());
    assert!(get_stop_gate_receipt_path(&valid, "").is_empty());
    let path_str = get_stop_gate_receipt_path(&valid, "Git-Sync-Check");
    assert!(path_str.ends_with(&format!(
        "GateReceipt-v2-{}-{}-Git-Sync-Check.json",
        scope.project, scope.id
    )));
}

#[test]
fn convert_and_write_receipt_document_reject_malformed_and_boundary_inputs() {
    use serde_json::json;

    let dir = tempfile::tempdir().unwrap();
    let scope = "a".repeat(64);
    let path = receipt_path(dir.path(), "abc");
    let id1 = "1".repeat(32);
    let id2 = "2".repeat(32);
    let now = Utc::now().to_rfc3339();

    assert!(parse_receipt_filename(Path::new("not-a-receipt.json")).is_none());
    assert_eq!(
        parse_receipt_filename(&path),
        Some((scope.clone(), "Git-Sync-Check".into()))
    );

    // Invalid attempt id, invalid verdict, gate mismatch.
    assert!(!write_stop_gate_receipt_file(
        &path,
        "Git-Sync-Check",
        "running",
        "short"
    ));
    assert!(!write_stop_gate_receipt_file(
        &path,
        "Git-Sync-Check",
        "unknown",
        &id1
    ));
    assert!(!write_stop_gate_receipt_file(
        &path,
        "Rules-Check",
        "running",
        &id1
    ));

    // BOM-prefixed valid document succeeds.
    let valid_doc = json!({
        "schema": 2,
        "scope": scope,
        "gate": "Git-Sync-Check",
        "attempts": [{"id": id1, "verdict": "pass", "started": now, "at": now}]
    });
    fs::write(&path, format!("\u{FEFF}{valid_doc}")).unwrap();
    assert!(convert_from_stop_receipt_document(&path, &scope, "Git-Sync-Check").is_some());
    // Terminal verdict overwrite matches same verdict, rejects different verdict.
    assert!(write_stop_gate_receipt_file(
        &path,
        "Git-Sync-Check",
        "pass",
        &id1
    ));
    assert!(!write_stop_gate_receipt_file(
        &path,
        "Git-Sync-Check",
        "error",
        &id1
    ));

    // Schema mismatch, scope mismatch, gate mismatch, empty attempts, invalid verdict, duplicate id, invalid hex, future time, at < started.
    let future = (Utc::now() + nhm_core::clock::Duration::from_secs(60)).to_rfc3339();
    let earlier = (Utc::now() - nhm_core::clock::Duration::from_secs(60)).to_rfc3339();
    for bad_doc in [
        json!({"schema": 1, "scope": scope, "gate": "Git-Sync-Check", "attempts": [{"id": id1, "verdict": "pass", "started": now, "at": now}]}),
        json!({"schema": 2, "scope": "wrong", "gate": "Git-Sync-Check", "attempts": [{"id": id1, "verdict": "pass", "started": now, "at": now}]}),
        json!({"schema": 2, "scope": scope, "gate": "Other", "attempts": [{"id": id1, "verdict": "pass", "started": now, "at": now}]}),
        json!({"schema": 2, "scope": scope, "gate": "Git-Sync-Check", "attempts": []}),
        json!({"schema": 2, "scope": scope, "gate": "Git-Sync-Check", "attempts": [{"id": "bad", "verdict": "pass", "started": now, "at": now}]}),
        json!({"schema": 2, "scope": scope, "gate": "Git-Sync-Check", "attempts": [{"id": id1, "verdict": "pass", "started": now, "at": now}, {"id": id1, "verdict": "pass", "started": now, "at": now}]}),
        json!({"schema": 2, "scope": scope, "gate": "Git-Sync-Check", "attempts": [{"id": id1, "verdict": "bogus", "started": now, "at": now}]}),
        json!({"schema": 2, "scope": scope, "gate": "Git-Sync-Check", "attempts": [{"id": id1, "verdict": "pass", "started": future, "at": future}]}),
        json!({"schema": 2, "scope": scope, "gate": "Git-Sync-Check", "attempts": [{"id": id1, "verdict": "pass", "started": now, "at": earlier}]}),
    ] {
        fs::write(&path, bad_doc.to_string()).unwrap();
        assert!(convert_from_stop_receipt_document(&path, &scope, "Git-Sync-Check").is_none());
    }

    // Oversized file rejected.
    fs::write(&path, vec![b' '; (RECEIPT_MAX_BYTES + 1) as usize]).unwrap();
    assert!(convert_from_stop_receipt_document(&path, &scope, "Git-Sync-Check").is_none());
    assert!(!write_stop_gate_receipt_file(
        &path,
        "Git-Sync-Check",
        "running",
        &id2
    ));

    // Max attempts cap (64).
    let attempts: Vec<serde_json::Value> = (0..RECEIPT_MAX_ATTEMPTS)
        .map(|i| json!({"id": format!("{i:032x}"), "verdict": "pass", "started": now, "at": now}))
        .collect();
    fs::write(
        &path,
        json!({"schema": 2, "scope": scope, "gate": "Git-Sync-Check", "attempts": attempts})
            .to_string(),
    )
    .unwrap();
    assert!(!write_stop_gate_receipt_file(
        &path,
        "Git-Sync-Check",
        "running",
        &"f".repeat(32)
    ));
}

#[test]
fn matchers_handle_codex_and_invalid_patterns_and_missing_matchers() {
    use crate::client_override::push_hook_client_override;
    use serde_json::json;

    {
        let _guard = push_hook_client_override(Some(ClientId::Codex));
        assert_eq!(
            test_stop_receipt_matcher(
                Some(&json!({"matcher": "build|docs"})),
                Some(&json!({"hook_event_name": "SubagentStop", "agent_type": "my-docs-agent"}))
            ),
            Ok(true)
        );
        assert_eq!(
            test_stop_receipt_matcher(
                Some(&json!({"matcher": "build.*"})),
                Some(&json!({"hook_event_name": "SubagentStop", "agent_type": "build"}))
            ),
            Err("matcher needs client resolution".into())
        );
        assert_eq!(
            test_stop_receipt_matcher(
                Some(&json!({"matcher": "*"})),
                Some(&json!({"hook_event_name": "SubagentStop", "agent_type": "any"}))
            ),
            Ok(true)
        );
    }
    {
        let _guard = push_hook_client_override(Some(ClientId::OpenCode));
        assert_eq!(
            test_stop_receipt_matcher(
                Some(&json!({"matcher": ""})),
                Some(&json!({"hook_event_name": "SubagentStop"}))
            ),
            Ok(true)
        );
        assert_eq!(
            test_stop_receipt_matcher(
                Some(&json!({"matcher": "build[a-z]"})),
                Some(&json!({"hook_event_name": "SubagentStop", "agent_type": "buildx"}))
            ),
            Err("matcher needs client version/resolution".into())
        );
        assert_eq!(
            test_stop_receipt_matcher(
                Some(&json!({"matcher": "alpha, beta"})),
                Some(&json!({"hook_event_name": "SubagentStop", "agent_type": "beta"}))
            ),
            Ok(true)
        );
    }
}

#[test]
fn native_receipt_hook_and_registration_discovery_enforce_contract() {
    use crate::client_override::push_hook_client_override;
    use serde_json::json;

    assert_eq!(
        native_receipt_hook("numera-hook-maker hook Git-Sync-Check --client opencode"),
        Some("Git-Sync-Check".into())
    );
    assert_eq!(
        native_receipt_hook(
            "\"Numera Hook Maker.exe\" hook Rules-Check --client claude --profile work"
        ),
        Some("Rules-Check".into())
    );
    assert!(native_receipt_hook("numera-hook-maker hook Rules-Check --client unknown").is_none());
    assert!(
        native_receipt_hook("echo numera-hook-maker hook Rules-Check --client claude").is_none()
    );

    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path().to_str().unwrap();
    let input = json!({
        "session_id": format!("s-reg-{}", Uuid::new_v4().simple()),
        "cwd": cwd,
        "hook_event_name": "Stop",
    });

    // Codex registration with commandWindows + .ps1 matching/non-matching + non-command handler.
    {
        let _guard = push_hook_client_override(Some(ClientId::Codex));
        let hooks = dir.path().join(".codex").join("hooks.json");
        write_config(
            &hooks,
            r#"{"hooks":{"Stop":[{"hooks":[
                {"type":"prompt","prompt":"ignored"},
                {"type":"command","command":"ignored","commandWindows":"numera-hook-maker hook Session-Summary-Check --client codex"},
                {"type":"command","command":"pwsh -File C:\\Numera-Hook-Maker\\Rules-Check\\Rules-Check.ps1"},
                {"type":"command","command":"numera-hook-maker hook Custom-Not-Gate --client codex"},
                {"type":"command","command":"echo unrelated"}
            ]}]}}"#,
        );
        let cfg = get_required_stop_gates(&input);
        assert!(cfg.known);
        assert_eq!(cfg.observer, cfg!(windows));
        assert!(cfg.gates.contains(&"Rules-Check".to_owned()));
        assert!(!cfg.gates.contains(&"Custom-Not-Gate".to_owned()));
        assert_eq!(test_stop_observer_registered(&input), cfg!(windows));

        // Async handler and `if` condition invalidate discovery.
        write_config(
            &hooks,
            r#"{"hooks":{"Stop":[{"hooks":[
                {"type":"command","command":"numera-hook-maker hook Git-Sync-Check --client codex","async":true}
            ]}]}}"#,
        );
        assert!(!get_required_stop_gates(&input).known);

        write_config(
            &hooks,
            r#"{"hooks":{"Stop":[{"hooks":[
                {"type":"command","command":"numera-hook-maker hook Git-Sync-Check --client codex","if":"true"}
            ]}]}}"#,
        );
        assert!(!get_required_stop_gates(&input).known);

        // Conflicting duplicate commands for same gate fail closed; non-string args fail closed.
        write_config(
            &hooks,
            r#"{"hooks":{"Stop":[{"hooks":[
                {"type":"command","command":"numera-hook-maker hook Git-Sync-Check --client codex"},
                {"type":"command","command":"numera-hook-maker hook Git-Sync-Check --client codex --profile p1"}
            ]}]}}"#,
        );
        assert!(!get_required_stop_gates(&input).known);

        write_config(
            &hooks,
            r#"{"hooks":{"Stop":[{"hooks":[
                {"type":"command","command":"echo","args":[123]}
            ]}]}}"#,
        );
        assert!(!get_required_stop_gates(&input).known);

        // Invalid JSON fails closed.
        write_config(&hooks, "{not-json");
        assert!(!get_required_stop_gates(&input).known);
        assert!(!test_stop_observer_registered(&input));

        // Empty event returns unknown.
        let empty = json!({"cwd": "", "hook_event_name": "PreToolUse"});
        assert!(!get_required_stop_gates(&empty).known);
        let _ = fs::remove_file(&hooks);
    }

    // OpenCode reads .claude/settings.local.json and rejects mismatched .ps1 dir/file name.
    {
        let _guard = push_hook_client_override(Some(ClientId::OpenCode));
        let settings = dir.path().join(".claude").join("settings.local.json");
        write_config(
            &settings,
            r#"{"hooks":{"Stop":[{"hooks":[
                {"type":"command","command":"pwsh","args":["/Numera-Hook-Maker/Rules-Check/Other.ps1"]}
            ]}]}}"#,
        );
        assert!(!get_required_stop_gates(&input).known);
    }
}

#[test]
fn start_complete_and_wait_receipts_round_trip_and_detect_config_changes() {
    use crate::client_override::push_hook_client_override;
    use serde_json::json;

    let _guard = push_hook_client_override(Some(ClientId::OpenCode));
    let dir = tempfile::tempdir().unwrap();
    let settings = dir.path().join(".claude").join("settings.local.json");
    write_config(&settings, &valid_opencode_settings(""));
    let cwd = dir.path().to_str().unwrap();

    let non_stop = json!({"hook_event_name": "PreToolUse", "cwd": cwd});
    assert!(start_stop_gate_receipt(&non_stop, "Git-Sync-Check").is_none());
    complete_stop_gate_receipt(None, false);

    let input = json!({
        "session_id": format!("s-wait-{}", Uuid::new_v4().simple()),
        "cwd": cwd,
        "hook_event_name": "Stop",
        "turn_id": "turn-1",
        "last_assistant_message": "DONE: ok\nREMAINING: none - clean"
    });
    let mut cleanup = StateCleanup(Vec::new());
    let since = Utc::now() - nhm_core::clock::Duration::from_secs(2);

    let started = start_stop_gate_receipt(&input, "Git-Sync-Check").unwrap();
    let receipt_file = PathBuf::from(&started.path);
    cleanup.0.push(receipt_file.clone());
    let project = get_stop_project_key(cwd);
    if let Some(parent) = receipt_file.parent() {
        cleanup
            .0
            .push(parent.join(format!("GateReceiptPrune-{project}.stamp")));
    }

    // While running, wait returns no-receipt after short timeout.
    let pending = wait_stop_gate_receipts(&input, &["Git-Sync-Check".into()], since, 10, "");
    assert_eq!(
        pending.get("Git-Sync-Check").map(String::as_str),
        Some("no-receipt")
    );

    complete_stop_gate_receipt(Some(&started), false);
    let done = wait_stop_gate_receipts(&input, &["Git-Sync-Check".into()], since, 200, "");
    assert_eq!(done.get("Git-Sync-Check").map(String::as_str), Some("pass"));

    // Registration fingerprint mismatch reports registration-changed.
    let changed =
        wait_stop_gate_receipts(&input, &["Git-Sync-Check".into()], since, 10, "deadbeef");
    assert_eq!(
        changed.get("Git-Sync-Check").map(String::as_str),
        Some("registration-changed")
    );
}

#[test]
fn prune_preserves_stable_locks_and_ignores_invalid_paths() {
    use std::{fs::FileTimes, time::SystemTime};

    let dir = tempfile::tempdir().unwrap();
    let bogus = dir.path().join("other.json");
    assert!(!test_receipt_prune_due(&bogus));
    remove_stale_stop_gate_receipts(&bogus);
    remove_stale_stop_gate_receipts(Path::new(""));

    let path = receipt_path(dir.path(), "abc");
    let orphan_lock = append_extension(&path, ".lock");
    let live_json = path.with_file_name(
        path.file_name()
            .unwrap()
            .to_string_lossy()
            .replace("Git-Sync-Check", "Rules-Check"),
    );
    let live_lock = append_extension(&live_json, ".lock");
    fs::write(&orphan_lock, "").unwrap();
    fs::write(&live_json, "{}").unwrap();
    fs::write(&live_lock, "").unwrap();
    let old = SystemTime::from(Utc::now() - nhm_core::clock::Duration::from_hours(120));
    for p in [&orphan_lock, &live_lock] {
        fs::OpenOptions::new()
            .write(true)
            .open(p)
            .unwrap()
            .set_times(FileTimes::new().set_modified(old))
            .unwrap();
    }
    remove_stale_stop_gate_receipts(&path);
    assert!(orphan_lock.exists());
    assert!(live_lock.exists());
}
