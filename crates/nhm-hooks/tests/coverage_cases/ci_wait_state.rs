use std::collections::HashMap;
use std::fs;

use nhm_core::clock::{Duration, Utc};
use serde_json::json;
use tempfile::TempDir;

use super::{
    PendingWatchTarget, WaitAction, WaitReceipt, WaitTerminalTarget, build_pending_watch_block,
    format_ci_wait_report, get_ci_wait_outcome, save_ci_state, test_ci_wait_owner,
    try_resolve_wait_terminal, update_ci_wait_receipt, write_ci_state_atomic,
};
use crate::ci_status_check::api::CiRuntimeCtx;
use crate::ci_status_check::workload_eval::CiRunSnapshot;
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};

const REPO: &str = "Acme/Fixture";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

fn make_ctx(dir: &TempDir) -> CiRuntimeCtx {
    let input = HookInput::from_value(json!({"session_id": "sess-wait"})).unwrap();
    let mut c = CiRuntimeCtx::new(30, &dir.path().to_string_lossy(), "repo", REPO, &input);
    c.api_cache.insert(
        format!("repos/{REPO}"),
        json!({"full_name": REPO, "private": false, "visibility": "public"}),
    );
    c
}

fn snap() -> CiRunSnapshot {
    CiRunSnapshot {
        runs: Vec::new(),
        auxiliary_runs: Vec::new(),
        pending_runs: Vec::new(),
        approval_runs: Vec::new(),
        failed_runs: Vec::new(),
        infra_runs: Vec::new(),
        billing_runs: Vec::new(),
        fingerprint: "fp".to_owned(),
        all_success: false,
        provenance: None,
        checks_complete: false,
        commit_checks_safe: false,
        workload_reason: String::new(),
        private_dual_proof: false,
    }
}

#[test]
fn wait_owner_claim_heartbeat_close_and_owner_lost_transitions() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wait.json");
    let zero = WaitReceipt {
        schema: 1,
        sha: SHA.to_owned(),
        first_utc: Utc::now().to_rfc3339(),
        deadline_utc: (Utc::now() + Duration::from_mins(30)).to_rfc3339(),
        outcome: "pending".to_owned(),
        owner_pid: 0,
        owner_started_utc: String::new(),
        heartbeat_utc: String::new(),
        continued: false,
        reporter: String::new(),
    };
    assert!(!test_ci_wait_owner(&zero));

    let pid_u32 = std::process::id();
    let pid = i64::from(pid_u32);
    let started = nhm_core::process_tree::get_process_snapshot(5)
        .and_then(|snap| {
            snap.into_iter()
                .find(|e| e.process_id == pid_u32)
                .and_then(|e| e.creation_date)
        })
        .unwrap_or_else(Utc::now);
    let claimed = update_ci_wait_receipt(
        &path,
        SHA,
        WaitAction::Claim {
            owner_pid: pid,
            owner_started: started,
        },
    );
    assert!(claimed.ok && claimed.admitted);

    let duplicate_claim = update_ci_wait_receipt(
        &path,
        SHA,
        WaitAction::Claim {
            owner_pid: pid + 1,
            owner_started: started,
        },
    );
    assert!(duplicate_claim.ok && !duplicate_claim.admitted);

    let bad_hb = update_ci_wait_receipt(
        &path,
        SHA,
        WaitAction::Heartbeat {
            owner_pid: pid + 1,
            owner_started: started,
        },
    );
    assert!(bad_hb.ok && !bad_hb.admitted);

    let good_hb = update_ci_wait_receipt(
        &path,
        SHA,
        WaitAction::Heartbeat {
            owner_pid: pid,
            owner_started: started,
        },
    );
    assert!(good_hb.ok && good_hb.admitted);

    let bad_close = update_ci_wait_receipt(
        &path,
        SHA,
        WaitAction::Close {
            owner_pid: pid + 1,
            owner_started: Some(started),
            outcome: "failed",
        },
    );
    assert!(bad_close.ok && !bad_close.admitted);

    let good_close = update_ci_wait_receipt(
        &path,
        SHA,
        WaitAction::Close {
            owner_pid: pid,
            owner_started: Some(started),
            outcome: "success",
        },
    );
    assert!(good_close.ok && good_close.admitted);
    assert_eq!(good_close.receipt.unwrap().outcome, "success");

    // Stale heartbeat transitions pending receipt to owner-lost
    let stale_path = dir.path().join("stale.json");
    let first = Utc::now() - Duration::from_mins(5);
    let due = first + Duration::from_mins(30);
    let old_hb = (Utc::now() - Duration::from_mins(3)).to_rfc3339();
    fs::write(
        &stale_path,
        json!({
            "schema": 1, "sha": SHA, "firstUtc": first.to_rfc3339(), "deadlineUtc": due.to_rfc3339(),
            "outcome": "pending", "ownerPid": pid, "ownerStartedUtc": started.to_rfc3339(),
            "heartbeatUtc": old_hb, "continued": false, "reporter": ""
        })
        .to_string(),
    )
    .unwrap();
    let lost = update_ci_wait_receipt(&stale_path, SHA, WaitAction::Observe);
    assert!(lost.ok && lost.admitted);
    assert_eq!(lost.receipt.unwrap().outcome, "owner-lost");
}

#[test]
fn wait_outcome_and_report_cover_every_branch() {
    let dir = TempDir::new().unwrap();
    let mut c = make_ctx(&dir);
    assert_eq!(get_ci_wait_outcome(None, true), "tip-moved");
    assert_eq!(get_ci_wait_outcome(None, false), "unverified");

    let mut s = snap();
    s.approval_runs.push("r1".to_owned());
    assert_eq!(get_ci_wait_outcome(Some(&s), false), "approval-required");
    s.approval_runs.clear();
    s.pending_runs.push("r2".to_owned());
    assert_eq!(get_ci_wait_outcome(Some(&s), false), "pending");
    s.pending_runs.clear();
    s.all_success = true;
    assert_eq!(get_ci_wait_outcome(Some(&s), false), "success");
    s.all_success = false;
    s.infra_runs.push("r3".to_owned());
    assert_eq!(get_ci_wait_outcome(Some(&s), false), "failed");
    s.infra_runs.clear();
    s.billing_runs.push("r4".to_owned());
    assert_eq!(get_ci_wait_outcome(Some(&s), false), "billing");
    s.billing_runs.clear();
    s.workload_reason = "missing".to_owned();
    assert_eq!(get_ci_wait_outcome(Some(&s), false), "unverified");
    s.workload_reason.clear();
    s.checks_complete = true;
    assert_eq!(get_ci_wait_outcome(Some(&s), false), "pending");
    s.checks_complete = false;
    assert_eq!(get_ci_wait_outcome(Some(&s), false), "unverified");

    s.failed_runs.push("run 9".to_owned());
    s.infra_runs.push("run 10".to_owned());
    s.approval_runs.push("run 11".to_owned());
    s.workload_reason = "partial".to_owned();
    for (outcome, needle) in [
        ("success", "CI execution verified"),
        ("failed", "FAILED: run 9; run 10"),
        ("approval-required", "approval required (run 11)"),
        ("billing", "GitHub billing stopped"),
        ("tip-moved", "remote tip moved"),
        ("deadline", "wait deadline expired"),
        ("owner-lost", "watcher lost"),
        ("unverified", "partial"),
    ] {
        let msg = format_ci_wait_report(&mut c, outcome, SHA, REPO, Some(&s));
        assert!(msg.contains(needle), "{outcome}: {msg}");
    }
}

#[test]
fn atomic_state_terminal_resolution_and_pending_watch_block_work_together() {
    let dir = TempDir::new().unwrap();
    let state = dir.path().join("state.txt");
    let wait = dir.path().join("wait.json");
    let mut c = make_ctx(&dir);
    assert!(!write_ci_state_atomic(&state, &["only-one".to_owned()]));

    let mut bad_green = snap();
    assert!(!save_ci_state(
        &state,
        SHA,
        REPO,
        "verified",
        "ci-green",
        Some(&bad_green)
    ));
    bad_green.all_success = true;
    assert!(!save_ci_state(
        &state,
        SHA,
        REPO,
        "verified",
        "ci-green",
        Some(&bad_green)
    ));

    let input = HookInput::from_value(json!({"session_id": "sess-wait"})).unwrap();
    let cfg = HashMap::new();
    let pending_target = PendingWatchTarget {
        wait_path: &wait,
        sha: SHA,
        repo_slug: REPO,
        config: &cfg,
        event_name: "Stop",
        client: Some(ClientId::Claude),
    };
    let watch = build_pending_watch_block(&input, &mut c, &pending_target);
    assert_eq!(watch.kind, HookResultKind::Advisory);
    assert!(watch.message.contains("--wait-for-ci"));

    let repeat = build_pending_watch_block(&input, &mut c, &pending_target);
    assert_eq!(repeat.kind, HookResultKind::Silent);

    let wt_fail = WaitTerminalTarget {
        wait_path: &wait,
        state_path: &state,
        cwd: "repo",
        sha: SHA,
        repo_slug: REPO,
        remote_branch: "main",
        outcome: "failed",
        snapshot: None,
    };
    let resolved =
        try_resolve_wait_terminal(&mut c, &wt_fail, "Stop", Some(ClientId::Claude)).unwrap();
    assert_eq!(resolved.kind, HookResultKind::Advisory);

    // Already terminal with different outcome ("failed" vs "success") -> returns None
    let wt_success = WaitTerminalTarget {
        wait_path: &wait,
        state_path: &state,
        cwd: "repo",
        sha: SHA,
        repo_slug: REPO,
        remote_branch: "main",
        outcome: "success",
        snapshot: None,
    };
    assert!(
        try_resolve_wait_terminal(&mut c, &wt_success, "Stop", Some(ClientId::Claude)).is_none()
    );

    // Matching terminal outcome -> Silent
    let dup = try_resolve_wait_terminal(&mut c, &wt_fail, "Stop", Some(ClientId::Claude)).unwrap();
    assert_eq!(dup.kind, HookResultKind::Silent);
}

#[test]
fn regression_ci165_wait_terminal_claim() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("deadline.json");
    let first = Utc::now() - Duration::from_mins(30);
    let original = WaitReceipt {
        schema: 1,
        sha: SHA.to_owned(),
        first_utc: first.to_rfc3339(),
        deadline_utc: (first + Duration::from_mins(30)).to_rfc3339(),
        outcome: "pending".to_owned(),
        owner_pid: 0,
        owner_started_utc: String::new(),
        heartbeat_utc: String::new(),
        continued: false,
        reporter: String::new(),
    };
    fs::write(&path, serde_json::to_string(&original).unwrap()).unwrap();
    let terminal = update_ci_wait_receipt(
        &path,
        SHA,
        WaitAction::Heartbeat {
            owner_pid: 1,
            owner_started: first,
        },
    );
    assert!(terminal.ok && terminal.admitted);
    assert_eq!(terminal.receipt.unwrap().outcome, "deadline");
    let retry = update_ci_wait_receipt(&path, SHA, WaitAction::Observe);
    assert!(retry.ok && !retry.admitted);
    assert_eq!(retry.receipt.unwrap().outcome, "deadline");
}
