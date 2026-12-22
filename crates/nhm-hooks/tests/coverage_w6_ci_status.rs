use std::collections::HashMap;
use std::fs;
use std::path::Path;

use nhm_core::clock::{Duration, Utc};
use nhm_hooks::ci_status_check::api::{CiRuntimeCtx, CiSettings, repo_identity_hash};
use nhm_hooks::ci_status_check::blocker::{
    CiBlockContext, EmptyRunsTarget, ExternalBlockerTarget, ExternalRecheckOutcome,
    ExternalRecheckTarget, emit_external_blocker_context, handle_empty_runs_branch,
    recheck_external_blocker,
};
use nhm_hooks::ci_status_check::reviewed::convert_from_ci_reviewed_policy;
use nhm_hooks::ci_status_check::wait_state::{
    PendingWatchTarget, WaitAction, WaitTerminalTarget, build_pending_watch_block,
    format_ci_wait_report, try_resolve_wait_terminal, update_ci_wait_receipt,
    write_ci_state_atomic,
};
use nhm_hooks::ci_status_check::workload::get_ci_run_snapshot;
use nhm_hooks::ci_status_check::workload_eval::CiRunSnapshot;
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use serde_json::{Value, json};
use tempfile::tempdir;

const REPO: &str = "Acme/Fixture";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const PARENT_SHA: &str = "abcdef0123456789abcdef0123456789abcdef01";
const SHA7: &str = "0123456";
const TREE: &str = "1111111111111111111111111111111111111111";
const WF_BLOB: &str = "fedcba9876543210fedcba9876543210fedcba98";
const DOC_BLOB: &str = "2222222222222222222222222222222222222222";
const WF: &str = ".github/workflows/ci.yml";
const DOC: &str = "docs/guide.md";

fn write_json(path: &Path, val: &Value) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, val.to_string()).unwrap();
}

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

fn ci_ctx(state_dir: &Path, cwd: &str, sid: &str) -> CiRuntimeCtx {
    fs::create_dir_all(state_dir).unwrap();
    let input = HookInput::from_value(json!({"session_id": sid})).unwrap();
    let c = CiRuntimeCtx::new(30, &state_dir.to_string_lossy(), cwd, REPO, &input);
    let auth = state_dir.join(format!("CiStatusCheck-Auth-{}.json", c.auth_project_key));
    let ts = Utc::now().to_rfc3339();
    write_json(
        &auth,
        &json!({"schema": 1, "sessionId": sid, "ok": true, "checkedUtc": ts}),
    );
    c
}

fn cache_git(ctx: &mut CiRuntimeCtx, cwd: &str, args: &[&str], lines: &[&str]) {
    let key = format!("{cwd}|{}", args.join("\x1f"));
    ctx.git_cache
        .insert(key, lines.iter().map(|s| (*s).to_owned()).collect());
}

#[test]
fn w6_ci_wait_state_carryover_green_dual_proof_and_expired_watch() {
    let dir = tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let state_path = state_dir.join("ci-state.txt");
    let wait_path = state_dir.join("wait.json");
    let cwd = dir.path().to_string_lossy().into_owned();
    let mut ctx = ci_ctx(&state_dir, &cwd, "w6-wait");
    ctx.api_cache.insert(
        format!("repos/{REPO}"),
        json!({"full_name": REPO, "private": true, "visibility": "private"}),
    );
    ctx.api_cache.insert(
        format!("repos/{REPO}/actions/runners?per_page=100"),
        json!({"total_count": 0, "runners": []}),
    );

    let missing_obs = update_ci_wait_receipt(&wait_path, SHA, WaitAction::Observe);
    assert!(missing_obs.ok && !missing_obs.admitted && missing_obs.receipt.is_none());

    let obs = (Utc::now() - Duration::from_secs(5)).to_rfc3339();
    let fp = "c".repeat(64);
    let co_lines = |sfp: &str| {
        let doc = json!({
            "schema": 1, "sha": SHA, "parent": PARENT_SHA, "outcome": "docs-only-carryover",
            "repository": REPO, "sourceFingerprint": sfp, "observedUtc": obs,
        });
        let s = |v: &str| v.to_owned();
        vec![
            s(SHA),
            s("verified"),
            obs.clone(),
            s("docs-only-carryover"),
            s(PARENT_SHA),
            doc.to_string(),
        ]
    };
    assert!(write_ci_state_atomic(&state_path, &co_lines(&fp)));
    assert!(!write_ci_state_atomic(
        &state_path,
        &[SHA.to_owned(), "pending".to_owned()]
    ));
    assert!(!write_ci_state_atomic(&state_path, &co_lines(&fp)));
    assert!(write_ci_state_atomic(
        &state_path,
        &co_lines(&"d".repeat(64))
    ));

    let completed = (Utc::now() - Duration::from_secs(20)).to_rfc3339();
    let mut green = empty_snap("fp-green");
    green.all_success = true;
    green.private_dual_proof = true;
    green.provenance = Some(json!({
        "schema": 1, "repository": REPO, "sha": SHA, "outcome": "ci-green",
        "workloadFingerprint": fp, "sourceFingerprint": fp, "observedUtc": completed,
        "completedUtc": completed,
        "runs": [{
            "id": "101", "attempt": "1", "workflowId": "17", "path": WF,
            "event": "push", "branch": "main", "completedUtc": completed
        }]
    }));
    let green_state = state_dir.join("green-state.txt");
    let green_wait = state_dir.join("green-wait.json");
    let opened = update_ci_wait_receipt(
        &green_wait,
        SHA,
        WaitAction::Continue {
            no_continuation: false,
        },
    );
    assert!(opened.ok && opened.admitted);
    let wt = WaitTerminalTarget {
        wait_path: &green_wait,
        state_path: &green_state,
        cwd: &cwd,
        sha: SHA,
        repo_slug: REPO,
        remote_branch: "main",
        outcome: "success",
        snapshot: Some(&green),
    };
    let out = try_resolve_wait_terminal(&mut ctx, &wt, "Stop", Some(ClientId::Claude)).unwrap();
    assert_eq!(out.kind, HookResultKind::Advisory);
    assert!(out.message.contains("CI execution verified"));
    assert!(
        fs::read_to_string(&green_state)
            .unwrap()
            .contains("ci-green")
    );

    let expired_wait = state_dir.join("expired-wait.json");
    let old_first_dt = Utc::now() - Duration::from_mins(40);
    let old_first = old_first_dt.to_rfc3339();
    let old_due = (old_first_dt + Duration::from_mins(30)).to_rfc3339();
    write_json(
        &expired_wait,
        &json!({
            "schema": 1, "sha": SHA, "firstUtc": old_first, "deadlineUtc": old_due,
            "outcome": "pending", "ownerPid": 0, "ownerStartedUtc": "", "heartbeatUtc": "",
            "continued": false, "reporter": ""
        }),
    );
    let input = HookInput::from_value(json!({"session_id": "w6-wait"})).unwrap();
    let cfg = HashMap::new();
    let target = PendingWatchTarget {
        wait_path: &expired_wait,
        sha: SHA,
        repo_slug: REPO,
        config: &cfg,
        event_name: "Stop",
        client: Some(ClientId::Claude),
    };
    let watch = build_pending_watch_block(&input, &mut ctx, &target);
    assert_eq!(watch.kind, HookResultKind::Advisory);
    assert!(watch.message.contains("wait deadline expired"));
    assert!(format_ci_wait_report(&mut ctx, "billing", SHA, REPO, None).contains("sengi.run"));
}

#[test]
fn w6_ci_blocker_same_fp_recheck_and_no_ci_for_ref() {
    let dir = tempdir().unwrap();
    let (repo_dir, state_dir) = (dir.path().join("repo"), dir.path().join("state"));
    fs::create_dir_all(&repo_dir).unwrap();
    let cwd = repo_dir.to_string_lossy().into_owned();
    let state_path = state_dir.join("state.txt");
    let (ext_path, notice_path) = (state_dir.join("external.txt"), state_dir.join("notice.txt"));
    let policy = dir.path().join("policy.json");
    let cfg = HashMap::new();
    let settings = CiSettings::from_env(&cfg);
    let input = HookInput::from_value(json!({"session_id": "w6-blk"})).unwrap();

    let mut ctx = ci_ctx(&state_dir, &cwd, "w6-blk");
    let pub_repo = json!({"full_name": REPO, "private": false, "visibility": "public"});
    ctx.api_cache.insert(format!("repos/{REPO}"), pub_repo);
    ctx.api_cache.insert(
        format!("repos/{REPO}/actions/runs?head_sha={SHA}&per_page=50"),
        json!({"total_count": 0, "workflow_runs": []}),
    );
    ctx.api_cache.insert(
        format!("repos/{REPO}/commits/{SHA}/check-runs?filter=latest&per_page=100"),
        json!({"total_count": 0, "check_runs": []}),
    );
    ctx.api_cache.insert(
        format!("repos/{REPO}/commits/{SHA}/status?per_page=100"),
        json!({"total_count": 0, "sha": SHA, "statuses": []}),
    );

    let ext_target = ExternalBlockerTarget {
        notice_path: &notice_path,
        state_dir: &state_dir,
        classification: "github-outage",
        attempt: "fixture-attempt",
        reason: "Upstream outage",
        sha7: SHA7,
        sha: SHA,
        repo_slug: REPO,
        event_name: "Stop",
        client: Some(ClientId::Claude),
    };
    let out1 = emit_external_blocker_context(&input, &mut ctx, &ext_target);
    let out2 = emit_external_blocker_context(&input, &mut ctx, &ext_target);
    assert_eq!(out1.kind, HookResultKind::Advisory);
    assert_eq!(out2.kind, HookResultKind::Silent);

    let snap = get_ci_run_snapshot(&mut ctx, REPO, SHA, &cwd, "main", "main", &policy).unwrap();
    let now = Utc::now().to_rfc3339();
    let old_check = (Utc::now() - Duration::from_mins(60)).to_rfc3339();
    let ext_body = format!(
        "{SHA}\n{REPO}\ngithub-outage\nUpstream outage\n{now}\n{}\n{old_check}\n",
        snap.fingerprint
    );
    fs::write(&ext_path, ext_body).unwrap();
    let _ = fs::remove_file(&notice_path);
    let wait_path = state_dir.join("wait.json");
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
    let rtarget = ExternalRecheckTarget {
        external_state_path: &ext_path,
        notice_path: &notice_path,
        state_dir: &state_dir,
        settings: &settings,
        branch: "main",
        runtime_policy_path: &policy,
        sha7: SHA7,
    };
    assert!(matches!(
        recheck_external_blocker(&input, &mut ctx, &bctx, &rtarget),
        ExternalRecheckOutcome::Done(out) if out.kind == HookResultKind::Advisory
    ));
    assert!(ext_path.is_file());

    let wf_dir = repo_dir.join(".github").join("workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    fs::write(
        wf_dir.join("ci.yml"),
        "name: CI\non:\n  push:\n    paths:\n      - 'src/**'\njobs:\n  test:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: cargo test\n",
    )
    .unwrap();
    let mut ctx2 = ci_ctx(&state_dir, &cwd, "w6-blk");
    cache_git(
        &mut ctx2,
        &cwd,
        &[
            "for-each-ref",
            "--format=%(refname:short)|%(upstream:remotename)|%(upstream:remoteref)|%(upstream:short)|%(objectname)",
            "refs/heads/main",
        ],
        &[&format!("main|origin|refs/heads/main|origin/main|{SHA}")],
    );
    let origin_url = format!("https://github.com/{REPO}.git");
    cache_git(
        &mut ctx2,
        &cwd,
        &["remote", "get-url", "origin"],
        &[&origin_url],
    );
    cache_git(
        &mut ctx2,
        &cwd,
        &["log", "-1", "--format=%B", SHA],
        &["Regular commit"],
    );
    let prev_args = ["rev-parse", "--verify", "--quiet", "origin/main@{1}"];
    cache_git(&mut ctx2, &cwd, &prev_args, &[PARENT_SHA]);
    cache_git(
        &mut ctx2,
        &cwd,
        &[
            "-c",
            "core.quotePath=false",
            "diff",
            "--name-only",
            "--no-renames",
            PARENT_SHA,
            SHA,
        ],
        &["docs/notes.md"],
    );
    let empty = EmptyRunsTarget {
        branch: "main",
        tracking_ref: "origin/main",
        runtime_policy_path: &policy,
        snapshot: &snap,
        sha7: SHA7,
    };
    let first = handle_empty_runs_branch(&input, &mut ctx2, &bctx, &empty).unwrap();
    assert_eq!(first.kind, HookResultKind::Advisory);
    assert!(first.message.contains("no workflow is configured"));
    assert!(
        fs::read_to_string(&state_path)
            .unwrap()
            .contains("no-ci-for-ref")
    );
    let second = handle_empty_runs_branch(&input, &mut ctx2, &bctx, &empty).unwrap();
    assert_eq!(second.kind, HookResultKind::Silent);
}

#[test]
fn w6_ci_reviewed_schema2_closure_branch_equiv_skipped_and_schema3() {
    let dir = tempdir().unwrap();
    let cwd = dir.path().to_string_lossy().into_owned();
    let mut ctx = ci_ctx(&dir.path().join("state"), &cwd, "w6-rev");
    let inv_sha = repo_identity_hash(&format!("100644|{WF_BLOB}|120|{WF}"));
    let wf_lit = format!(":(literal){WF}");
    let doc_lit = format!(":(literal){DOC}");
    let wf_row = format!("100644 blob {WF_BLOB}\t{WF}");
    let doc_row = format!("100644 blob {DOC_BLOB}\t{DOC}");
    let doc_row_42 = format!("100644 blob {DOC_BLOB}      42\t{DOC}");
    let doc_row_50 = format!("100644 blob {DOC_BLOB}      50\t{DOC}");
    let wf_l = format!("100644 blob {WF_BLOB}     120\t{WF}");
    let wf_exec = format!("100755 blob {WF_BLOB}\t{WF}");
    let sha_tree = format!("{SHA}^{{tree}}");
    let par_tree = format!("{PARENT_SHA}^{{tree}}");
    let par_doc = format!("{PARENT_SHA}:{DOC}");
    let sha_doc = format!("{SHA}:{DOC}");
    let ls_args = [
        "ls-tree",
        "-r",
        SHA,
        "--",
        wf_lit.as_str(),
        doc_lit.as_str(),
    ];
    cache_git(&mut ctx, &cwd, &ls_args, &[&wf_row, &doc_row]);
    let wf_names = [
        "ls-tree",
        "-r",
        "--name-only",
        SHA,
        "--",
        ".github/workflows",
    ];
    cache_git(&mut ctx, &cwd, &wf_names, &[WF]);
    cache_git(&mut ctx, &cwd, &["rev-parse", &par_tree], &[TREE]);
    cache_git(
        &mut ctx,
        &cwd,
        &["ls-tree", "-r", "-l", PARENT_SHA],
        &[&wf_l, &doc_row_42],
    );
    cache_git(
        &mut ctx,
        &cwd,
        &["ls-tree", "-r", "-l", SHA],
        &[&wf_l, &doc_row_50],
    );
    cache_git(&mut ctx, &cwd, &["show", &par_doc], &["Plain guide text."]);
    cache_git(
        &mut ctx,
        &cwd,
        &["show", &sha_doc],
        &["Updated plain guide text."],
    );

    cache_git(
        &mut ctx,
        &cwd,
        &[
            "grep",
            "--threads=1",
            "-I",
            "-l",
            "-i",
            "-F",
            "-e",
            DOC,
            "-e",
            "guide.md",
            SHA,
            "--",
        ],
        &[],
    );
    cache_git(
        &mut ctx,
        &cwd,
        &[
            "grep",
            "--threads=1",
            "-I",
            "-l",
            "-i",
            "-E",
            "-e",
            r"readFile|read_text|read_bytes|ReadAllText|Get-Content|open[[:space:]]*\(|fopen|ifstream|File\.read|File\.Read|rglob[[:space:]]*\(|glob[[:space:]]*\(|include_str!|include_bytes!|read_dir|walkdir|os\.walk|readdir|ls-files|ls-tree|doctest|remark-extract|mdx|markdown-loader|md-loader|long_description|readme[[:space:]]*=|sphinx|mkdocs|docusaurus|mdbook|markdown|docs[/\\]|['\x22]docs['\x22]",
            SHA,
            "--",
        ],
        &[],
    );
    let s2 = json!({
        "schema": 2, "repository": REPO, "rationale": "Docs closure reviewed",
        "sources": [{"path": WF, "blob": WF_BLOB}, {"path": DOC, "blob": DOC_BLOB}],
        "closure": {
            "schema": 2, "repository": REPO, "verdict": "non-semantic", "rationale": "Prose only",
            "baseline": {"sha": PARENT_SHA, "tree": TREE}, "ancestor": {"sha": PARENT_SHA, "tree": TREE},
            "sourceBranches": ["dev"], "destinationBranches": ["main"],
            "documents": [DOC], "candidates": [], "inventory": {"sha256": inv_sha, "count": 1}
        },
        "workflows": [{
            "path": WF, "id": "17", "event": "push", "branch": "dev",
            "branchEquivalent": true, "branchRationale": "Same workflow", "equivalentTo": ["main"],
            "jobs": [
                {"name": "Lint", "disposition": "skipped", "rationale": "Docs only", "steps": []},
                {"name": "Tests", "steps": ["Run tests"]}
            ]
        }]
    });
    let exp2 =
        convert_from_ci_reviewed_policy(&mut ctx, &s2.to_string(), &cwd, REPO, SHA, "main", false)
            .unwrap();
    assert_eq!(exp2.workflows.len(), 1);
    assert_eq!(exp2.source_fingerprint.len(), 64);

    let mut bad_cl = s2;
    bad_cl["closure"]["inventory"]["count"] = json!(2);
    assert!(
        convert_from_ci_reviewed_policy(
            &mut ctx,
            &bad_cl.to_string(),
            &cwd,
            REPO,
            SHA,
            "main",
            false
        )
        .is_none()
    );

    cache_git(
        &mut ctx,
        &cwd,
        &["rev-parse", "--show-object-format=storage"],
        &["sha1"],
    );
    cache_git(
        &mut ctx,
        &cwd,
        &["rev-parse", "--verify", "--end-of-options", &sha_tree],
        &[TREE],
    );
    cache_git(
        &mut ctx,
        &cwd,
        &["ls-tree", "-r", SHA, "--", &wf_lit],
        &[&wf_exec],
    );
    let s3 = json!({
        "schema": 3, "repository": REPO, "rationale": "Runtime context review",
        "objectFormat": "sha1", "tree": TREE,
        "sources": [{"path": WF, "blob": WF_BLOB, "mode": "100755"}],
        "contextReview": {
            "conditions": "ok", "checkout": "ok", "scripts": "ok", "envInputs": "ok",
            "permissionsSecrets": "ok", "artifactsCache": "ok", "concurrency": "ok", "dependencies": "ok"
        },
        "workflows": [{
            "path": WF, "id": "17", "event": "push", "branch": "main",
            "jobs": [{"name": "Tests", "steps": ["Run tests"]}]
        }]
    });
    let s3_raw = s3.to_string();
    assert!(
        convert_from_ci_reviewed_policy(&mut ctx, &s3_raw, &cwd, REPO, SHA, "main", false)
            .is_none()
    );
    assert!(
        convert_from_ci_reviewed_policy(&mut ctx, &s3_raw, &cwd, REPO, SHA, "main", true).is_some()
    );
}
