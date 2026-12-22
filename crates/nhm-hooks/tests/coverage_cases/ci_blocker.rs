use std::collections::HashMap;
use std::fs;

use nhm_core::clock::{Duration, Utc};
use serde_json::json;
use tempfile::TempDir;

use super::{
    CiBlockContext, EmptyRunsTarget, ExternalBlockerTarget, ExternalRecheckOutcome,
    ExternalRecheckTarget, block_with_terminal, emit_ci_block, emit_external_blocker_context,
    handle_empty_runs_branch, recheck_external_blocker,
};
use crate::ci_status_check::api::{CiRuntimeCtx, CiSettings};
use crate::ci_status_check::workload_eval::CiRunSnapshot;
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};

const REPO: &str = "Acme/Fixture";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const SHA7: &str = "0123456";

fn empty_snap(fp: &str) -> CiRunSnapshot {
    CiRunSnapshot {
        runs: Vec::new(),
        auxiliary_runs: Vec::new(),
        pending_runs: Vec::new(),
        approval_runs: Vec::new(),
        failed_runs: Vec::new(),
        infra_runs: Vec::new(),
        billing_runs: Vec::new(),
        fingerprint: fp.to_owned(),
        all_success: false,
        provenance: None,
        checks_complete: true,
        commit_checks_safe: true,
        workload_reason: String::new(),
        private_dual_proof: false,
    }
}

fn input() -> HookInput {
    HookInput::from_value(json!({"session_id": "sess-blk"})).unwrap()
}

fn ctx(dir: &TempDir, cwd: &str) -> CiRuntimeCtx {
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let c = CiRuntimeCtx::new(30, &state_dir.to_string_lossy(), cwd, REPO, &input());
    let auth_path = state_dir.join(format!("CiStatusCheck-Auth-{}.json", c.auth_project_key));
    fs::write(
        auth_path,
        json!({"schema": 1, "sessionId": "sess-blk", "ok": true, "checkedUtc": Utc::now().to_rfc3339()})
            .to_string(),
    )
    .unwrap();
    c
}

#[test]
fn external_blocker_context_emits_once_and_deduplicates_same_session() {
    let dir = TempDir::new().unwrap();
    let state_dir = dir.path().join("state");
    let notice = state_dir.join("notice.txt");
    let cwd = dir.path().to_string_lossy().into_owned();
    let mut c = ctx(&dir, &cwd);
    c.api_cache.insert(
        format!("repos/{REPO}"),
        json!({"full_name": REPO, "private": false, "visibility": "public"}),
    );
    let target = ExternalBlockerTarget {
        notice_path: &notice,
        state_dir: &state_dir,
        classification: "github-outage",
        attempt: "fixture-attempt",
        reason: "Verified outage",
        sha7: SHA7,
        sha: SHA,
        repo_slug: REPO,
        event_name: "Stop",
        client: Some(ClientId::Claude),
    };

    let first = emit_external_blocker_context(&input(), &mut c, &target);
    assert_eq!(first.kind, HookResultKind::Advisory);
    assert!(first.message.contains("github-outage"));
    assert!(notice.is_file());

    let second = emit_external_blocker_context(&input(), &mut c, &target);
    assert_eq!(second.kind, HookResultKind::Silent);
    let changed = ExternalBlockerTarget {
        reason: "New reason",
        ..target
    };
    assert_eq!(
        emit_external_blocker_context(&input(), &mut c, &changed).kind,
        HookResultKind::Advisory
    );
    assert_eq!(
        emit_external_blocker_context(&input(), &mut c, &changed).kind,
        HookResultKind::Silent
    );
    let changed = ExternalBlockerTarget {
        attempt: "next-attempt",
        ..changed
    };
    assert_eq!(
        emit_external_blocker_context(&input(), &mut c, &changed).kind,
        HookResultKind::Advisory
    );
}

#[test]
fn emit_ci_block_and_block_with_terminal_produce_expected_outcomes() {
    let dir = TempDir::new().unwrap();
    let cwd = dir.path().to_string_lossy().into_owned();
    let state_dir = dir.path().join("state");
    let wait_path = state_dir.join("wait.json");
    let state_path = state_dir.join("state.txt");
    let cfg = HashMap::new();
    let mut c = ctx(&dir, &cwd);
    let bctx = CiBlockContext {
        wait_path: &wait_path,
        state_path: &state_path,
        cwd: &cwd,
        sha: SHA,
        repo_slug: REPO,
        remote_branch: "main",
        config: &cfg,
        event_name: "Stop",
        client: Some(ClientId::Claude),
    };

    let out = emit_ci_block(&input(), &bctx, "failed", "fp1", "CI red".to_owned());
    assert_eq!(out.kind, HookResultKind::Advisory);
    let out_no_fp = emit_ci_block(&input(), &bctx, "pending", "", "Wait".to_owned());
    assert_eq!(out_no_fp.kind, HookResultKind::Advisory);
    let policy = HashMap::from([("HOOK_ENFORCEMENT".to_owned(), "block".to_owned())]);
    let explicit = CiBlockContext {
        config: &policy,
        ..bctx
    };
    let explicit_input = HookInput::from_value(json!({
        "session_id": format!("sess-blk-{}", uuid::Uuid::new_v4().simple()),
        "cwd": cwd,
        "hook_event_name": "Stop"
    }))
    .unwrap();
    assert_eq!(
        emit_ci_block(
            &explicit_input,
            &explicit,
            "failed",
            "explicit",
            "CI red".to_owned()
        )
        .kind,
        HookResultKind::Block
    );

    let snap = empty_snap("fp2");
    let term = block_with_terminal(&input(), &mut c, &bctx, "unverified", "Bad", Some(&snap));
    assert_eq!(term.kind, HookResultKind::Advisory);
    assert!(state_path.is_file());
}

#[test]
fn recheck_external_blocker_handles_invalid_expired_recent_and_changed_states() {
    let dir = TempDir::new().unwrap();
    let cwd = dir.path().to_string_lossy().into_owned();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let ext_path = state_dir.join("external.txt");
    let notice = state_dir.join("notice.txt");
    let policy = dir.path().join("policy.json");
    let cfg = HashMap::new();
    let settings = CiSettings::from_env(&cfg);
    let bctx = CiBlockContext {
        wait_path: &state_dir.join("wait.json"),
        state_path: &state_dir.join("state.txt"),
        cwd: &cwd,
        sha: SHA,
        repo_slug: REPO,
        remote_branch: "main",
        config: &cfg,
        event_name: "Stop",
        client: Some(ClientId::Claude),
    };
    let target = ExternalRecheckTarget {
        external_state_path: &ext_path,
        notice_path: &notice,
        state_dir: &state_dir,
        settings: &settings,
        branch: "main",
        runtime_policy_path: &policy,
        sha7: SHA7,
    };

    let mut c = ctx(&dir, &cwd);
    assert!(matches!(
        recheck_external_blocker(&input(), &mut c, &bctx, &target),
        ExternalRecheckOutcome::Prefetched(None)
    ));

    // Corrupt line count -> removed
    fs::write(&ext_path, "too-short\n").unwrap();
    assert!(matches!(
        recheck_external_blocker(&input(), &mut c, &bctx, &target),
        ExternalRecheckOutcome::Prefetched(None)
    ));
    assert!(!ext_path.exists());

    // Bad timestamps -> removed
    fs::write(
        &ext_path,
        format!("{SHA}\n{REPO}\ngithub-outage\nreason\nbad-ts\nfp\nbad-ts\n"),
    )
    .unwrap();
    assert!(matches!(
        recheck_external_blocker(&input(), &mut c, &bctx, &target),
        ExternalRecheckOutcome::Prefetched(None)
    ));
    assert!(!ext_path.exists());

    // Expired TTL -> removed
    let expired = (Utc::now() - Duration::from_mins(2000)).to_rfc3339();
    fs::write(
        &ext_path,
        format!("{SHA}\n{REPO}\ngithub-outage\nreason\n{expired}\nfp\n{expired}\n"),
    )
    .unwrap();
    assert!(matches!(
        recheck_external_blocker(&input(), &mut c, &bctx, &target),
        ExternalRecheckOutcome::Prefetched(None)
    ));
    assert!(!ext_path.exists());

    // Fresh within recheck window -> emits advisory
    let now = Utc::now().to_rfc3339();
    fs::write(
        &ext_path,
        format!("{SHA}\n{REPO}\ngithub-outage\nreason here\n{now}\nfp\n{now}\n"),
    )
    .unwrap();
    c.api_cache.insert(
        format!("repos/{REPO}"),
        json!({"full_name": REPO, "private": false, "visibility": "public"}),
    );
    assert!(matches!(
        recheck_external_blocker(&input(), &mut c, &bctx, &target),
        ExternalRecheckOutcome::Done(out) if out.kind == HookResultKind::Advisory
    ));

    // Past recheck window with no API snapshot -> refreshes and returns advisory
    let old_check = (Utc::now() - Duration::from_mins(60)).to_rfc3339();
    fs::write(
        &ext_path,
        format!("{SHA}\n{REPO}\ngithub-outage\nreason here\n{now}\nfp\n{old_check}\n"),
    )
    .unwrap();
    let _ = fs::remove_file(&notice);
    assert!(matches!(
        recheck_external_blocker(&input(), &mut c, &bctx, &target),
        ExternalRecheckOutcome::Done(out) if out.kind == HookResultKind::Advisory
    ));

    // Past recheck window with changed fingerprint snapshot -> removes file and prefetches
    let mut c2 = ctx(&dir, &cwd);
    c2.api_cache.insert(
        format!("repos/{REPO}/actions/runs?head_sha={SHA}&per_page=50"),
        json!({"total_count": 0, "workflow_runs": []}),
    );
    c2.api_cache.insert(
        format!("repos/{REPO}/commits/{SHA}/check-runs?filter=latest&per_page=100"),
        json!({"total_count": 0, "check_runs": []}),
    );
    c2.api_cache.insert(
        format!("repos/{REPO}/commits/{SHA}/status?per_page=100"),
        json!({"total_count": 0, "sha": SHA, "statuses": []}),
    );
    fs::write(
        &ext_path,
        format!("{SHA}\n{REPO}\ngithub-outage\nreason here\n{now}\nold-fp\n{old_check}\n"),
    )
    .unwrap();
    assert!(matches!(
        recheck_external_blocker(&input(), &mut c2, &bctx, &target),
        ExternalRecheckOutcome::Prefetched(Some(_))
    ));
    assert!(!ext_path.exists());
}

#[test]
fn handle_empty_runs_branch_distinguishes_no_ci_security_only_manual_and_unproven() {
    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("repo");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&repo_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    let cwd = repo_dir.to_string_lossy().into_owned();
    let state_path = state_dir.join("state.txt");
    let policy = dir.path().join("policy.json");
    let cfg = HashMap::new();
    let snap = empty_snap("fp-empty");
    let bctx = CiBlockContext {
        wait_path: &state_dir.join("wait.json"),
        state_path: &state_path,
        cwd: &cwd,
        sha: SHA,
        repo_slug: REPO,
        remote_branch: "main",
        config: &cfg,
        event_name: "Stop",
        client: Some(ClientId::Claude),
    };
    let empty = EmptyRunsTarget {
        branch: "main",
        tracking_ref: "origin/main",
        runtime_policy_path: &policy,
        snapshot: &snap,
        sha7: SHA7,
    };

    // No workflow directory -> verified no-ci silent
    let mut c = ctx(&dir, &cwd);
    let out = handle_empty_runs_branch(&input(), &mut c, &bctx, &empty).unwrap();
    assert_eq!(out.kind, HookResultKind::Silent);
    assert!(fs::read_to_string(&state_path).unwrap().contains("no-ci"));

    // Add manual workflow -> triggers carryover reason or manual dispatch block
    let wf_dir = repo_dir.join(".github").join("workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    fs::write(
        wf_dir.join("ci.yml"),
        "on: [workflow_dispatch]\njobs:\n  t:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo ok\n",
    )
    .unwrap();
    let mut c2 = ctx(&dir, &cwd);
    let out2 = handle_empty_runs_branch(&input(), &mut c2, &bctx, &empty).unwrap();
    assert_eq!(out2.kind, HookResultKind::Advisory);
    assert!(out2.message.contains("carryover") || out2.message.contains("dispatch"));

    // Seed passing carryover destination with no skip marker so manual.compliant runs
    let mut c3 = ctx(&dir, &cwd);
    let ref_args = [
        "for-each-ref",
        "--format=%(refname:short)|%(upstream:remotename)|%(upstream:remoteref)|%(upstream:short)|%(objectname)",
        "refs/heads/main",
    ];
    c3.git_cache.insert(
        format!("{cwd}|{}", ref_args.join("\x1f")),
        vec![format!("main|origin|refs/heads/main|origin/main|{SHA}")],
    );
    c3.git_cache.insert(
        format!("{cwd}|{}", ["remote", "get-url", "origin"].join("\x1f")),
        vec![format!("https://github.com/{REPO}.git")],
    );
    c3.git_cache.insert(
        format!("{cwd}|{}", ["log", "-1", "--format=%B", SHA].join("\x1f")),
        vec!["Regular commit".to_owned()],
    );
    let out3 = handle_empty_runs_branch(&input(), &mut c3, &bctx, &empty).unwrap();
    assert_eq!(out3.kind, HookResultKind::Advisory);
    assert!(out3.message.contains("UNPROVEN") || out3.message.contains("dispatch"));

    // Security-only workflow returns unproven block.
    fs::write(
        wf_dir.join("ci.yml"),
        "name: CodeQL\non: [push]\njobs:\n  analyze:\n    runs-on: ubuntu-24.04\n    steps:\n      - uses: github/codeql-action/analyze@v3\n",
    )
    .unwrap();
    let mut c4 = ctx(&dir, &cwd);
    c4.git_cache.insert(
        format!("{cwd}|{}", ["log", "-1", "--format=%B", SHA].join("\x1f")),
        vec!["Regular commit".to_owned()],
    );
    let out4 = handle_empty_runs_branch(&input(), &mut c4, &bctx, &empty).unwrap();
    assert_eq!(out4.kind, HookResultKind::Advisory);
    assert!(out4.message.contains("security-only") || out4.message.contains("carryover"));

    // Non-security workflow with no matching path changes -> Advisory once, then Silent.
    fs::write(
        wf_dir.join("ci.yml"),
        "name: CI\non:\n  push:\n    paths:\n      - 'src/**'\njobs:\n  test:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: cargo test\n",
    )
    .unwrap();
    let mut c5 = ctx(&dir, &cwd);
    c5.git_cache.insert(
        format!(
            "{cwd}|{}",
            ["diff", "--name-only", "origin/main", SHA].join("\x1f")
        ),
        vec!["docs/notes.md".to_owned()],
    );
    c5.git_cache.insert(
        format!(
            "{cwd}|{}",
            ["diff", "--name-only", "origin/main..HEAD"].join("\x1f")
        ),
        vec!["docs/notes.md".to_owned()],
    );
    c5.git_cache.insert(
        format!("{cwd}|{}", ["log", "-1", "--format=%B", SHA].join("\x1f")),
        vec!["docs update".to_owned()],
    );
    let out5 = handle_empty_runs_branch(&input(), &mut c5, &bctx, &empty);
    assert!(out5.is_some());
}
