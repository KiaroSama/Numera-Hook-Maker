use super::wait_state::{WaitAction, get_ci_wait_path, save_ci_state, update_ci_wait_receipt};
use nhm_core::clock::{Duration, Utc};
use serde_json::{Value, json};
use std::fs;

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

#[test]
fn wait_receipt_continues_once_and_preserves_a_terminal_decision() {
    let dir = tempfile::tempdir().unwrap();
    let path = get_ci_wait_path(dir.path(), "Example/Project", SHA);
    assert_eq!(path, get_ci_wait_path(dir.path(), "example/project", SHA));
    assert_ne!(path, get_ci_wait_path(dir.path(), "example/other", SHA));
    let missing = update_ci_wait_receipt(&path, SHA, WaitAction::Observe);
    assert!(missing.ok && !missing.admitted && missing.receipt.is_none());
    assert!(!path.exists());

    let disabled = update_ci_wait_receipt(
        &path,
        SHA,
        WaitAction::Continue {
            no_continuation: true,
        },
    );
    assert!(disabled.ok && !disabled.admitted);
    assert!(!disabled.receipt.unwrap().continued);
    let continuation = WaitAction::Continue {
        no_continuation: false,
    };
    let admitted = update_ci_wait_receipt(&path, SHA, continuation);
    assert!(admitted.ok && admitted.admitted);
    assert!(admitted.receipt.unwrap().continued);
    let snapshot = fs::read(&path).unwrap();
    let repeated = update_ci_wait_receipt(
        &path,
        SHA,
        WaitAction::Continue {
            no_continuation: false,
        },
    );
    assert!(repeated.ok && !repeated.admitted);
    assert_eq!(fs::read(&path).unwrap(), snapshot);

    let closed = update_ci_wait_receipt(
        &path,
        SHA,
        WaitAction::Close {
            owner_pid: 0,
            owner_started: None,
            outcome: "failed",
        },
    );
    assert!(closed.ok && closed.admitted);
    let terminal = closed.receipt.unwrap();
    assert_eq!(terminal.outcome, "failed");
    assert!(!terminal.reporter.is_empty());
    let saved = fs::read(&path).unwrap();
    let reopened = update_ci_wait_receipt(&path, SHA, WaitAction::Observe);
    assert!(reopened.ok && !reopened.admitted);
    assert_eq!(reopened.receipt.unwrap().reporter, terminal.reporter);
    assert_eq!(fs::read(&path).unwrap(), saved);
}

#[test]
fn wait_receipt_expires_once_and_never_rewrites_invalid_receipts() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("wait.json");
    let first = Utc::now() - Duration::from_hours(2);
    let due = first + Duration::from_mins(30);
    let pending = json!({
        "schema": 1, "sha": SHA, "firstUtc": first.to_rfc3339(),
        "deadlineUtc": due.to_rfc3339(), "outcome": "pending", "ownerPid": 0,
        "ownerStartedUtc": "", "heartbeatUtc": "", "continued": false, "reporter": ""
    });
    let mut invalid = Vec::new();
    for (field, value) in [
        ("schema", json!(2)),
        ("sha", json!("other")),
        ("ownerPid", json!(-1)),
        ("outcome", json!("unknown")),
        ("firstUtc", json!("not a timestamp")),
        ("deadlineUtc", json!(first.to_rfc3339())),
    ] {
        let mut bad = pending.clone();
        bad[field] = value;
        invalid.push(serde_json::to_vec(&bad).unwrap());
    }
    invalid.extend([b"{".to_vec(), vec![b' '; 4097]]);
    for invalid_bytes in invalid {
        fs::write(&path, &invalid_bytes).unwrap();
        let reply = update_ci_wait_receipt(&path, SHA, WaitAction::Observe);
        assert!(!reply.ok && !reply.admitted);
        assert_eq!(fs::read(&path).unwrap(), invalid_bytes);
    }

    fs::write(&path, format!("\u{feff}{pending}")).unwrap();
    let expired = update_ci_wait_receipt(&path, SHA, WaitAction::Observe);
    assert!(expired.ok && expired.admitted);
    assert_eq!(expired.receipt.unwrap().outcome, "deadline");
    let persisted: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(persisted["outcome"], "deadline");
    assert!(!update_ci_wait_receipt(&path, SHA, WaitAction::Observe).admitted);
}

#[test]
fn wait_state_advisory_is_written_but_green_without_evidence_is_not() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("status.txt");
    assert!(save_ci_state(
        &path,
        SHA,
        "example/project",
        "failed",
        "ci-failure",
        None
    ));
    let original = fs::read_to_string(&path).unwrap();
    let lines: Vec<_> = original.lines().collect();
    assert_eq!(lines.len(), 4);
    assert_eq!(&lines[..2], &[SHA, "failed"]);
    assert_eq!(lines[3], "ci-failure");
    assert!(!save_ci_state(
        &path,
        SHA,
        "example/project",
        "success",
        "ci-green",
        None
    ));
    assert_eq!(fs::read_to_string(&path).unwrap(), original);
}
