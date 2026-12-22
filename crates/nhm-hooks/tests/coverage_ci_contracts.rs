use std::fs;

use nhm_core::clock::{Duration, Utc};
use nhm_hooks::ci_status_check::{
    api::{CiRuntimeCtx, repo_identity_hash},
    docs_carryover::{get_ci_carryover_destination, test_no_required_status_checks},
    gitleaks_aux::test_ci_literal_job_steps,
    reviewed::{convert_from_ci_reviewed_policy, get_ci_reviewed_expectation},
    runner_alive::{
        normalize_windows_runner_path, test_ci_runner_local_config, test_ci_runner_physical_path,
    },
    wait_state::{WaitAction, format_ci_wait_report, get_ci_wait_outcome, update_ci_wait_receipt},
    workload_eval::CiRunSnapshot,
};
use nhm_protocol::client::HookInput;
use serde_json::{Value, json};

const REPO: &str = "Acme/Fixture";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const BLOB: &str = "fedcba9876543210fedcba9876543210fedcba98";
const WORKFLOW: &str = ".github/workflows/test.yml";

fn context() -> CiRuntimeCtx {
    let input = HookInput::from_value(json!({"session_id":"fixture"})).unwrap();
    CiRuntimeCtx::new(30, "", ".", REPO, &input)
}

fn cache_git(ctx: &mut CiRuntimeCtx, args: &[&str], lines: &[&str]) {
    ctx.git_cache.insert(
        format!(".|{}", args.join("\x1f")),
        lines.iter().map(|line| (*line).to_owned()).collect(),
    );
}

fn expectation() -> (CiRuntimeCtx, Value) {
    let mut ctx = context();
    let tree = format!("100644 blob {BLOB}\t{WORKFLOW}");
    cache_git(&mut ctx, &["ls-tree", "-r", SHA], &[&tree]);
    cache_git(
        &mut ctx,
        &[
            "ls-tree",
            "-r",
            "--name-only",
            SHA,
            "--",
            ".github/workflows",
        ],
        &[WORKFLOW],
    );
    let policy = json!({
        "schema": 1,
        "repository": REPO,
        "rationale": "Review test workflow",
        "sources": [{"path":WORKFLOW,"blob":BLOB}],
        "treeFingerprint": repo_identity_hash(&tree),
        "workflows":[{
            "path":WORKFLOW,"id":"17","event":"push","branch":"main",
            "jobs":[{"name":"Tests","steps":["Run tests"]},
                    {"name":"Release","disposition":"skipped","rationale":"Not a release","steps":[]}]
        }]
    });
    (ctx, policy)
}

#[test]
fn reviewed_policy_is_bound_to_commit_sources_and_requires_unambiguous_jobs() {
    let (mut ctx, policy) = expectation();
    let verify = |ctx: &mut CiRuntimeCtx, p: &Value| {
        convert_from_ci_reviewed_policy(ctx, &p.to_string(), ".", REPO, SHA, "main", false)
    };
    let approved = verify(&mut ctx, &policy).unwrap();
    assert_eq!(
        approved.workflows,
        policy["workflows"].as_array().unwrap().clone()
    );
    assert_eq!(approved.source_fingerprint.len(), 64);
    assert!(approved.private_workload.is_none());

    for (field, invalid) in [
        ("/schema", json!(5)),
        ("/repository", json!("Acme/Other")),
        ("/rationale", json!(" ")),
        ("/treeFingerprint", json!("0".repeat(64))),
        ("/sources/0/blob", json!(SHA)),
        ("/workflows/0/id", json!("0")),
        ("/workflows/0/event", json!("schedule")),
        ("/workflows/0/branch", json!("release")),
        (
            "/workflows/0/jobs/0/steps",
            json!(["Run tests", "Run tests"]),
        ),
        ("/workflows/0/jobs/1/name", json!("Tests")),
        ("/workflows/0/jobs/1/steps", json!(["Unexpected step"])),
    ] {
        let mut bad = policy.clone();
        *bad.pointer_mut(field).unwrap() = invalid;
        assert!(verify(&mut ctx, &bad).is_none(), "{field}");
    }
    let mut outside = policy;
    outside["workflows"][0]["branch"] = json!("release");
    outside["workflows"][0]["branchEquivalent"] = json!(true);
    outside["workflows"][0]["branchRationale"] = json!("Same reviewed workflow");
    outside["workflows"][0]["equivalentTo"] = json!(["main"]);
    assert!(verify(&mut ctx, &outside).is_some());
    outside["workflows"][0]["equivalentTo"] = json!(["main", "main"]);
    assert!(verify(&mut ctx, &outside).is_none());
}

#[test]
fn invalid_local_review_is_visible_but_never_treated_as_approval() {
    let (mut ctx, policy) = expectation();
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("policy.json");
    fs::create_dir(&path).unwrap();
    let mut present = false;
    assert!(
        get_ci_reviewed_expectation(&mut ctx, ".", REPO, SHA, "main", &mut present, &path)
            .is_none()
    );
    assert!(present);
    fs::remove_dir(&path).unwrap();
    fs::write(&path, "x".repeat(65_537)).unwrap();
    assert!(
        get_ci_reviewed_expectation(&mut ctx, ".", REPO, SHA, "main", &mut present, &path)
            .is_none()
    );
    fs::write(&path, policy.to_string()).unwrap();
    assert!(
        get_ci_reviewed_expectation(&mut ctx, ".", REPO, SHA, "main", &mut present, &path)
            .is_some()
    );
}

#[test]
fn carryover_requires_the_identified_destination_and_no_required_checks() {
    let mut ctx = context();
    let format = "--format=%(refname:short)|%(upstream:remotename)|%(upstream:remoteref)|%(upstream:short)|%(objectname)";
    let args = ["for-each-ref", format, "refs/heads/main"];
    let remote = ["remote", "get-url", "origin"];
    cache_git(
        &mut ctx,
        &args,
        &[&format!("main|origin|refs/heads/main|origin/main|{SHA}")],
    );
    cache_git(&mut ctx, &remote, &["https://github.com/Acme/Fixture.git"]);
    assert_eq!(
        get_ci_carryover_destination(&mut ctx, ".", REPO, SHA, "main"),
        "main"
    );
    cache_git(&mut ctx, &remote, &["https://github.com/Acme/Other.git"]);
    assert!(get_ci_carryover_destination(&mut ctx, ".", REPO, SHA, "main").is_empty());
    cache_git(
        &mut ctx,
        &args,
        &[&format!("main|origin|refs/heads/next|origin/next|{SHA}")],
    );
    assert!(get_ci_carryover_destination(&mut ctx, ".", REPO, SHA, "main").is_empty());

    let branch = format!("repos/{REPO}/branches/main");
    let rules = format!("repos/{REPO}/rules/branches/main?per_page=100");
    ctx.api_cache
        .insert(branch.clone(), json!({"name":"main","protected":false}));
    ctx.api_cache.insert(rules.clone(), json!([]));
    assert!(test_no_required_status_checks(&mut ctx, REPO, "main"));
    for document in [
        json!({"name":"other","protected":false}),
        json!({"name":"main","protected":true}),
        json!({"name":"main","protected":true,"protection":{"required_status_checks":{"enforcement_level":"off","contexts":["tests"]}}}),
    ] {
        ctx.api_cache.insert(branch.clone(), document);
        assert!(!test_no_required_status_checks(&mut ctx, REPO, "main"));
    }
    ctx.api_cache.insert(
        branch,
        json!({"name":"main","protected":true,"protection":{"required_status_checks":null}}),
    );
    assert!(test_no_required_status_checks(&mut ctx, REPO, "main"));
    for document in [
        json!([{"type":"workflows"}]),
        json!([{}]),
        json!({"unexpected":[]}),
    ] {
        ctx.api_cache.insert(rules.clone(), document);
        assert!(!test_no_required_status_checks(&mut ctx, REPO, "main"));
    }
}

#[test]
fn executed_ci_steps_match_the_expected_workload_and_cleanup_order() {
    let expected = json!({"MainSteps":[
        {"Name":"Checkout","Required":true,"Uses":"actions/checkout"},
        {"Name":"Tests","Required":true},{"Name":"Other OS","Required":false}
    ]});
    let step = |n, name, conclusion| json!({"number":n,"name":name,"status":"completed","conclusion":conclusion});
    let rows = vec![
        step(1, "Set up job", "success"),
        step(2, "Checkout", "success"),
        step(3, "Tests", "success"),
        step(4, "Other OS", "skipped"),
        step(5, "Post Checkout", "success"),
        step(6, "Complete job", "success"),
    ];
    let verify = |rows: &[Value]| test_ci_literal_job_steps(&expected, &json!({"steps":rows}));
    assert!(verify(&rows));
    assert!(verify(&rows.iter().rev().cloned().collect::<Vec<_>>()));
    assert!(!verify(&rows[..3]));
    for (i, altered) in [
        (0, step(1, "Set up job", "failure")),
        (2, step(3, "Tests", "skipped")),
        (3, step(4, "Other OS", "success")),
        (4, step(5, "Unreviewed action", "success")),
        (5, step(6, "Post Checkout", "success")),
    ] {
        let mut bad = rows.clone();
        bad[i] = altered;
        assert!(!verify(&bad));
    }
}

#[test]
fn runner_metadata_matches_only_the_expected_repository_and_service() {
    let good = json!({"agentName":"test-runner","agentId":12,"gitHubUrl":"https://github.com/Acme/Fixture","workFolder":"_work"});
    let service = "actions.runner.Acme-Fixture.test-runner";
    assert!(test_ci_runner_local_config(&good, REPO, service));
    for (field, bad) in [
        ("agentId", json!(0)),
        ("agentName", json!("")),
        ("gitHubUrl", json!("https://github.com/Acme/Other")),
        ("workFolder", json!("different")),
    ] {
        let mut cfg = good.clone();
        cfg[field] = bad;
        assert!(!test_ci_runner_local_config(&cfg, REPO, service), "{field}");
    }
    assert!(!test_ci_runner_local_config(
        &good,
        REPO,
        "unrelated.service"
    ));
    assert_eq!(
        normalize_windows_runner_path("  \"C:\\work\\runner.exe\"  "),
        "C:/work/runner.exe"
    );
    let dir = tempfile::tempdir().unwrap();
    // Use the physical temp root because systems can alias the default temp directory.
    let root = fs::canonicalize(dir.path()).unwrap();
    let file = root.join("runner");
    fs::write(&file, "").unwrap();
    assert!(test_ci_runner_physical_path(&file, true));
    assert!(test_ci_runner_physical_path(&root, false));
    assert!(!test_ci_runner_physical_path(&root, true));
    assert!(!test_ci_runner_physical_path(&file, false));
    assert!(!test_ci_runner_physical_path(
        root.join("missing").as_path(),
        true
    ));
}

#[test]
fn expired_wait_receipt_transitions_once_without_starting_another_watch() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("watch.json");
    let now = Utc::now();
    for (outcome, first, due) in [
        (
            "pending",
            now - Duration::from_mins(31),
            now - Duration::from_mins(1),
        ),
        (
            "pending",
            now - Duration::from_mins(31),
            now - Duration::from_mins(2),
        ),
    ] {
        fs::write(&path,json!({
            "schema":1,"sha":SHA,"firstUtc":first.to_rfc3339(),"deadlineUtc":due.to_rfc3339(),
            "outcome":outcome,"ownerPid":0,"ownerStartedUtc":"","heartbeatUtc":"","continued":false,"reporter":""
        }).to_string()).unwrap();
        let report = update_ci_wait_receipt(&path, SHA, WaitAction::Observe);
        if due - first == Duration::from_mins(30) {
            assert!(report.ok && report.admitted);
            let receipt = report.receipt.unwrap();
            assert_eq!(receipt.outcome, "deadline");
            assert!(!receipt.reporter.is_empty());
            let replay = update_ci_wait_receipt(
                &path,
                SHA,
                WaitAction::Continue {
                    no_continuation: false,
                },
            );
            assert!(replay.ok && !replay.admitted);
            assert_eq!(replay.receipt.unwrap().reporter, receipt.reporter);
        } else {
            assert!(!report.ok);
        }
    }
}

#[test]
fn wait_messages_distinguish_approval_pending_failure_and_changed_head() {
    let mut ctx = context();
    let mut snapshot = CiRunSnapshot {
        runs: vec![],
        auxiliary_runs: vec![],
        pending_runs: vec![],
        approval_runs: vec![],
        failed_runs: vec![],
        infra_runs: vec![],
        billing_runs: vec![],
        fingerprint: String::new(),
        all_success: false,
        provenance: None,
        checks_complete: true,
        commit_checks_safe: true,
        workload_reason: String::new(),
        private_dual_proof: false,
    };
    assert_eq!(get_ci_wait_outcome(None, false), "unverified");
    assert_eq!(get_ci_wait_outcome(Some(&snapshot), true), "tip-moved");
    assert_eq!(get_ci_wait_outcome(Some(&snapshot), false), "pending");
    snapshot.failed_runs.push("run 1".into());
    snapshot.infra_runs.push("run 2".into());
    assert_eq!(get_ci_wait_outcome(Some(&snapshot), false), "failed");
    assert!(
        format_ci_wait_report(&mut ctx, "failed", SHA, REPO, Some(&snapshot))
            .contains("run 1; run 2")
    );
    snapshot.approval_runs.push("run 3".into());
    snapshot.pending_runs.push("run 4".into());
    assert_eq!(
        get_ci_wait_outcome(Some(&snapshot), false),
        "approval-required"
    );
    assert!(
        format_ci_wait_report(&mut ctx, "approval-required", SHA, REPO, Some(&snapshot))
            .contains("run 3")
    );
    assert!(
        format_ci_wait_report(&mut ctx, "tip-moved", SHA, REPO, None).contains("remote tip moved")
    );
    assert!(
        format_ci_wait_report(&mut ctx, "owner-lost", SHA, REPO, None).contains("watcher lost")
    );
}

#[test]
fn visibility_recovery_uses_consistent_repository_metadata() {
    use nhm_hooks::ci_status_check::private_infra::{
        get_ci_cloud_recovery, get_ci_repository_visibility,
    };
    let mut ctx = context();
    let endpoint = format!("repos/{REPO}");
    for (doc, want, wording) in [
        (
            json!({"full_name":REPO,"private":false,"visibility":"public"}),
            "public",
            "GitHub-hosted",
        ),
        (
            json!({"full_name":REPO,"private":true,"visibility":"private"}),
            "private",
            "Operator setup",
        ),
        (
            json!({"full_name":REPO,"private":true,"visibility":"public"}),
            "unknown",
            "Confirm repo visibility",
        ),
        (
            json!({"full_name":"Acme/Different","private":false,"visibility":"public"}),
            "unknown",
            "Confirm repo visibility",
        ),
    ] {
        ctx.api_cache.insert(endpoint.clone(), doc);
        assert_eq!(get_ci_repository_visibility(&mut ctx, REPO), want);
        assert!(get_ci_cloud_recovery(&mut ctx, REPO).contains(wording));
    }
}

#[test]
fn workflow_path_skip_reason_requires_every_push_workflow_to_exclude_the_change() {
    use nhm_hooks::ci_status_check::paths_filter::test_no_workflow_for_changed_paths;
    let mut ctx = context();
    let repo = tempfile::tempdir().unwrap();
    let root = repo.path().to_str().unwrap();
    let cache = |ctx: &mut CiRuntimeCtx, args: &[&str], lines: &[&str]| {
        ctx.git_cache.insert(
            format!("{root}|{}", args.join("\x1f")),
            lines.iter().map(|line| (*line).to_owned()).collect(),
        );
    };
    cache(
        &mut ctx,
        &["rev-parse", "--verify", "--quiet", "origin/main@{1}"],
        &[BLOB],
    );
    let diff = [
        "-c",
        "core.quotePath=false",
        "diff",
        "--name-only",
        "--no-renames",
        BLOB,
        SHA,
    ];
    cache(&mut ctx, &diff, &["docs/advanced/guide.md"]);
    let workflows = repo.path().join(".github/workflows");
    fs::create_dir_all(&workflows).unwrap();
    let path = workflows.join("test.yml");
    let ignored = "on:\n  push:\n    branches:\n      - main\n    paths-ignore:\n      - 'docs/**' # prose only\n";
    fs::write(&path, ignored).unwrap();
    assert!(test_no_workflow_for_changed_paths(
        &mut ctx,
        root,
        "main",
        "origin/main",
        SHA
    ));
    assert!(!test_no_workflow_for_changed_paths(
        &mut ctx, root, "main", "", SHA
    ));
    assert!(!test_no_workflow_for_changed_paths(
        &mut ctx,
        root,
        "release",
        "origin/main",
        SHA
    ));
    cache(&mut ctx, &diff, &["docs/advanced/guide.md", "src/lib.rs"]);
    assert!(!test_no_workflow_for_changed_paths(
        &mut ctx,
        root,
        "main",
        "origin/main",
        SHA
    ));
    cache(&mut ctx, &diff, &["docs/advanced/guide.md"]);
    for bad in [
        ignored.replace("paths-ignore", "paths"),
        ignored.replace("docs/**", "docs/[a-z]/**"),
        ignored.replace("push", "pull_request"),
        "on: [push]\n".to_owned(),
    ] {
        fs::write(&path, bad).unwrap();
        assert!(!test_no_workflow_for_changed_paths(
            &mut ctx,
            root,
            "main",
            "origin/main",
            SHA
        ));
    }
    fs::write(&path, ignored).unwrap();
    fs::write(workflows.join("manual.yml"), "on: [workflow_dispatch]\n").unwrap();
    assert!(test_no_workflow_for_changed_paths(
        &mut ctx,
        root,
        "main",
        "origin/main",
        SHA
    ));
    fs::write(workflows.join("another.yml"), "on: [push]\n").unwrap();
    assert!(!test_no_workflow_for_changed_paths(
        &mut ctx,
        root,
        "main",
        "origin/main",
        SHA
    ));
}
