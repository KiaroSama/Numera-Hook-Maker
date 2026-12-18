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
    let since = Utc::now() - chrono::Duration::seconds(2);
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
        read_stop_gate_receipt(&path, Some(Utc::now() + chrono::Duration::seconds(1))).is_none()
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
    let old = Utc::now() - chrono::Duration::days(4);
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
