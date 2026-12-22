use std::fs;

use nhm_core::clock::{Duration, Utc};
use serde_json::{Value, json};
use tempfile::TempDir;

use super::get_ci_run_snapshot;
use crate::ci_status_check::api::{CiRuntimeCtx, repo_identity_hash};
use nhm_protocol::client::HookInput;

const REPO: &str = "Acme/Fixture";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const BLOB: &str = "fedcba9876543210fedcba9876543210fedcba98";
const WF_PATH: &str = ".github/workflows/ci.yml";
const GL_PATH: &str = ".github/workflows/gitleaks.yml";

const LITERAL_WF: &str = r#"name: CI
on: [workflow_dispatch]
permissions:
  contents: read
jobs:
  build:
    name: Build ${{ matrix.os }}
    runs-on: ${{ matrix.os }}
    timeout-minutes: 10
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-24.04]
    steps:
      - name: Checkout
        uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
        with:
          persist-credentials: false
      - name: Test
        run: cargo test
"#;

fn past_rfc3339(secs: i64) -> String {
    (Utc::now() - Duration::from_secs(secs)).to_rfc3339()
}

fn authed_ctx(dir: &TempDir, cwd: &str) -> CiRuntimeCtx {
    let input = HookInput::from_value(json!({"session_id": "sess-wl"})).unwrap();
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&state_dir).unwrap();
    let ctx = CiRuntimeCtx::new(30, &state_dir.to_string_lossy(), cwd, REPO, &input);
    let auth_path = state_dir.join(format!("CiStatusCheck-Auth-{}.json", ctx.auth_project_key));
    fs::write(
        auth_path,
        json!({
            "schema": 1,
            "sessionId": "sess-wl",
            "ok": true,
            "checkedUtc": past_rfc3339(5),
        })
        .to_string(),
    )
    .unwrap();
    ctx
}

fn cache_git(ctx: &mut CiRuntimeCtx, cwd: &str, args: &[&str], lines: &[&str]) {
    ctx.git_cache.insert(
        format!("{cwd}|{}", args.join("\x1f")),
        lines.iter().map(|s| (*s).to_owned()).collect(),
    );
}

fn cache_api(ctx: &mut CiRuntimeCtx, endpoint: &str, val: Value) {
    ctx.api_cache.insert(endpoint.to_owned(), val);
}

fn make_run(id: i64, wf_id: i64, path: &str, event: &str, status: &str, concl: &str) -> Value {
    json!({
        "id": id,
        "workflow_id": wf_id,
        "check_suite_id": id + 1000,
        "run_attempt": 1,
        "head_sha": SHA,
        "head_branch": "main",
        "path": path,
        "event": event,
        "status": status,
        "conclusion": concl,
        "name": "CI",
        "repository": {"full_name": REPO},
        "head_repository": {"full_name": REPO}
    })
}

fn make_step(num: i64, name: &str, concl: &str, completed_at: &str) -> Value {
    json!({
        "number": num,
        "name": name,
        "status": "completed",
        "conclusion": concl,
        "completed_at": completed_at
    })
}

fn make_job(
    id: i64,
    run_id: i64,
    name: &str,
    check_id: i64,
    labels: Value,
    steps: Value,
    completed_at: &str,
) -> Value {
    json!({
        "id": id,
        "run_id": run_id,
        "run_attempt": 1,
        "head_sha": SHA,
        "name": name,
        "status": "completed",
        "conclusion": "success",
        "labels": labels,
        "runner_group_name": "Default",
        "check_run_url": format!("https://api.github.com/repos/{REPO}/check-runs/{check_id}"),
        "completed_at": completed_at,
        "steps": steps
    })
}

fn make_check(id: i64, name: &str, app_id: i64, completed_at: &str) -> Value {
    json!({
        "id": id,
        "name": name,
        "head_sha": SHA,
        "status": "completed",
        "conclusion": "success",
        "completed_at": completed_at,
        "app": {"id": app_id, "slug": "github-actions", "owner": {"login": "github"}},
        "url": format!("https://api.github.com/repos/{REPO}/check-runs/{id}"),
        "check_suite": {"id": 900}
    })
}

#[test]
fn run_snapshot_rejects_invalid_run_records_and_empty_checks() {
    let dir = TempDir::new().unwrap();
    let cwd = dir.path().to_string_lossy().into_owned();
    let policy = dir.path().join("_ci-policy.json");
    let runs_ep = format!("repos/{REPO}/actions/runs?head_sha={SHA}&per_page=50");

    let mut ctx = authed_ctx(&dir, &cwd);
    cache_api(
        &mut ctx,
        &runs_ep,
        json!({"total_count": 2, "workflow_runs": [make_run(1, 10, WF_PATH, "push", "completed", "success")]}),
    );
    assert!(get_ci_run_snapshot(&mut ctx, REPO, SHA, &cwd, "main", "main", &policy).is_none());

    let bad_runs = [
        Value::Null,
        make_run(0, 10, WF_PATH, "push", "completed", "success"),
        json!({"id": 1, "workflow_id": 10, "run_attempt": 1, "head_sha": "wrong", "head_branch": "main", "path": WF_PATH, "event": "push", "repository": {"full_name": REPO}, "head_repository": {"full_name": REPO}}),
        json!({"id": 1, "workflow_id": 10, "run_attempt": 1, "head_sha": SHA, "head_branch": "main", "path": WF_PATH, "event": "push", "repository": {"full_name": "other/repo"}, "head_repository": {"full_name": REPO}}),
    ];
    for bad in bad_runs {
        let mut c = authed_ctx(&dir, &cwd);
        cache_api(
            &mut c,
            &runs_ep,
            json!({"total_count": 1, "workflow_runs": [bad]}),
        );
        assert!(get_ci_run_snapshot(&mut c, REPO, SHA, &cwd, "main", "main", &policy).is_none());
    }

    let mut dup_ctx = authed_ctx(&dir, &cwd);
    let r1 = make_run(1, 10, WF_PATH, "push", "completed", "success");
    cache_api(
        &mut dup_ctx,
        &runs_ep,
        json!({"total_count": 2, "workflow_runs": [r1.clone(), r1]}),
    );
    assert!(get_ci_run_snapshot(&mut dup_ctx, REPO, SHA, &cwd, "main", "main", &policy).is_none());
}

#[test]
fn run_snapshot_proves_public_literal_workflow_and_checks_visibility() {
    let dir = TempDir::new().unwrap();
    let cwd = dir.path().to_string_lossy().into_owned();
    let policy = dir.path().join("_ci-policy.json");
    let runs_ep = format!("repos/{REPO}/actions/runs?head_sha={SHA}&per_page=50");
    let jobs_ep = format!("repos/{REPO}/actions/runs/101/attempts/1/jobs?per_page=100");
    let checks_ep = format!("repos/{REPO}/commits/{SHA}/check-runs?filter=latest&per_page=100");
    let status_ep = format!("repos/{REPO}/commits/{SHA}/status?per_page=100");
    let repo_ep = format!("repos/{REPO}");
    let done = past_rfc3339(60);
    let step_done = past_rfc3339(70);

    let wf_lines: Vec<&str> = LITERAL_WF.lines().collect();
    let setup_ctx = |vis: &str, is_private: bool, scan: bool| {
        let mut ctx = authed_ctx(&dir, &cwd);
        cache_git(
            &mut ctx,
            &cwd,
            &[
                "ls-tree",
                "-r",
                "--name-only",
                SHA,
                "--",
                ".github/workflows",
            ],
            if scan {
                &[WF_PATH, GL_PATH]
            } else {
                &[WF_PATH]
            },
        );
        let spec = format!("{SHA}:{WF_PATH}");
        cache_git(&mut ctx, &cwd, &["show", &spec], &wf_lines);
        cache_api(
            &mut ctx,
            &runs_ep,
            json!({"total_count": 1, "workflow_runs": [make_run(101, 10, WF_PATH, "workflow_dispatch", "completed", "success")]}),
        );
        let steps = json!([
            make_step(1, "Set up job", "success", &step_done),
            make_step(2, "Checkout", "success", &step_done),
            make_step(3, "Test", "success", &step_done),
            make_step(4, "Post Checkout", "success", &step_done),
            make_step(5, "Complete job", "success", &step_done)
        ]);
        cache_api(
            &mut ctx,
            &jobs_ep,
            json!({"total_count": 1, "jobs": [make_job(501, 101, "Build ubuntu-24.04", 701, json!(["ubuntu-24.04"]), steps, &done)]}),
        );
        cache_api(
            &mut ctx,
            &checks_ep,
            json!({"total_count": 1, "check_runs": [make_check(701, "Build ubuntu-24.04", 15368, &done)]}),
        );
        cache_api(
            &mut ctx,
            &status_ep,
            json!({"total_count": 0, "sha": SHA, "statuses": []}),
        );
        cache_api(
            &mut ctx,
            &repo_ep,
            json!({"full_name": REPO, "private": is_private, "visibility": vis}),
        );
        if scan {
            let scan_wf = "name: Gitleaks\non: [push]\njobs:\n  scan:\n    name: Gitleaks secret scan\n    runs-on: ubuntu-24.04\n    steps:\n      - name: Scan\n        run: echo ok\n";
            let spec = format!("{SHA}:{GL_PATH}");
            cache_git(
                &mut ctx,
                &cwd,
                &["show", &spec],
                &scan_wf.lines().collect::<Vec<_>>(),
            );
            ctx.api_cache.get_mut(&runs_ep).unwrap()["total_count"] = json!(2);
            ctx.api_cache.get_mut(&runs_ep).unwrap()["workflow_runs"]
                .as_array_mut()
                .unwrap()
                .push(make_run(102, 20, GL_PATH, "push", "completed", "success"));
            cache_api(
                &mut ctx,
                &format!("repos/{REPO}/actions/runs/102/attempts/1/jobs?per_page=100"),
                json!({"total_count":1,"jobs":[make_job(502, 102, "Gitleaks secret scan", 702, json!(["ubuntu-24.04"]), json!([make_step(1,"Scan","success",&step_done)]),&done)]}),
            );
            ctx.api_cache.get_mut(&checks_ep).unwrap()["total_count"] = json!(2);
            ctx.api_cache.get_mut(&checks_ep).unwrap()["check_runs"]
                .as_array_mut()
                .unwrap()
                .push(make_check(702, "Gitleaks secret scan", 15368, &done));
        }
        ctx
    };
    let mut no_scan = setup_ctx("public", false, false);
    let missing_scan =
        get_ci_run_snapshot(&mut no_scan, REPO, SHA, &cwd, "main", "main", &policy).unwrap();
    assert!(!missing_scan.all_success);
    assert!(missing_scan.workload_reason.contains("Gitleaks"));

    let mut pub_ctx = setup_ctx("public", false, true);
    let snap = get_ci_run_snapshot(&mut pub_ctx, REPO, SHA, &cwd, "main", "main", &policy).unwrap();
    assert!(snap.all_success);
    assert!(!snap.private_dual_proof);
    assert!(snap.provenance.is_some());
    assert!(snap.checks_complete && snap.commit_checks_safe);

    let mut priv_ctx = setup_ctx("private", true, true);
    let priv_snap =
        get_ci_run_snapshot(&mut priv_ctx, REPO, SHA, &cwd, "main", "main", &policy).unwrap();
    assert!(!priv_snap.all_success);
    assert!(priv_snap.workload_reason.contains("Sengi Linux"));

    let mut unk_ctx = setup_ctx("internal", true, true);
    let unk_snap =
        get_ci_run_snapshot(&mut unk_ctx, REPO, SHA, &cwd, "main", "main", &policy).unwrap();
    assert!(!unk_snap.all_success);
    assert!(unk_snap.workload_reason.contains("visibility"));
}

#[test]
fn run_snapshot_classifies_pending_approval_gitleaks_infra_and_billing() {
    let dir = TempDir::new().unwrap();
    let cwd = dir.path().to_string_lossy().into_owned();
    let policy = dir.path().join("_ci-policy.json");
    let runs_ep = format!("repos/{REPO}/actions/runs?head_sha={SHA}&per_page=50");
    let checks_ep = format!("repos/{REPO}/commits/{SHA}/check-runs?filter=latest&per_page=100");
    let status_ep = format!("repos/{REPO}/commits/{SHA}/status?per_page=100");
    let bill_ep = format!("repos/{REPO}/commits/{SHA}/check-runs?per_page=100&page=1");
    let ann_ep = format!("repos/{REPO}/check-runs/888/annotations?per_page=100&page=1");

    let mut ctx = authed_ctx(&dir, &cwd);
    let gl_skip = json!({
        "id": 12, "workflow_id": 20, "run_attempt": 1, "head_sha": SHA, "head_branch": "main",
        "path": GL_PATH, "event": "push", "status": "completed", "conclusion": "skipped",
        "name": "Gitleaks", "repository": {"full_name": REPO}, "head_repository": {"full_name": REPO}
    });
    cache_api(
        &mut ctx,
        &runs_ep,
        json!({
            "total_count": 6,
            "workflow_runs": [
                make_run(11, 10, WF_PATH, "push", "waiting", ""),
                gl_skip,
                make_run(13, 10, WF_PATH, "push", "completed", "failure"),
                make_run(14, 10, WF_PATH, "push", "completed", "cancelled"),
                make_run(15, 10, "dynamic/github-code-scanning/codeql", "dynamic", "completed", "success"),
                make_run(16, 10, WF_PATH, "push", "in_progress", "")
            ]
        }),
    );
    cache_api(
        &mut ctx,
        &checks_ep,
        json!({"total_count": 0, "check_runs": []}),
    );
    cache_api(
        &mut ctx,
        &status_ep,
        json!({"total_count": 0, "sha": SHA, "statuses": []}),
    );
    cache_api(
        &mut ctx,
        &bill_ep,
        json!({"total_count": 1, "check_runs": [{"id": 888, "head_sha": SHA, "check_suite":{"id":1013}, "output":{"annotations_count":1}, "conclusion": "failure"}]}),
    );
    cache_api(
        &mut ctx,
        &ann_ep,
        json!([{"annotation_level": "failure", "message": "Your payments have failed."}]),
    );

    let snap = get_ci_run_snapshot(&mut ctx, REPO, SHA, &cwd, "main", "main", &policy).unwrap();
    assert!(!snap.all_success);
    assert_eq!(snap.auxiliary_runs.len(), 1);
    assert_eq!(snap.approval_runs, vec!["run 11"]);
    assert!(snap.pending_runs.contains(&"run 11".to_owned()));
    assert!(snap.pending_runs.contains(&"run 16".to_owned()));
    assert_eq!(snap.billing_runs, vec!["run 13"]);
    assert!(snap.failed_runs.iter().any(|f| f.contains("Gitleaks")));
    assert_eq!(snap.infra_runs, vec!["run 14 [cancelled]"]);
}

#[test]
fn run_snapshot_handles_reviewed_policy_with_skipped_job_and_job_defects() {
    let dir = TempDir::new().unwrap();
    let cwd = dir.path().to_string_lossy().into_owned();
    let policy_path = dir.path().join("_ci-policy.json");
    let tree_line = format!("100644 blob {BLOB}\t{WF_PATH}");
    let gl_line = format!("100644 blob {BLOB}\t{GL_PATH}");
    let policy = json!({
        "schema": 1,
        "repository": REPO,
        "rationale": "Reviewed workflow with skipped release leg",
        "sources": [{"path": WF_PATH, "blob": BLOB},{"path": GL_PATH, "blob": BLOB}],
        "treeFingerprint": repo_identity_hash(&format!("{tree_line}\n{gl_line}")),
        "workflows": [{
            "path": WF_PATH, "id": "17", "event": "push", "branch": "main",
            "jobs": [
                {"name": "Tests", "steps": ["Run tests"]},
                {"name": "Release", "disposition": "skipped", "rationale": "Non-tag", "steps": []}
            ]
        }, {"path": GL_PATH,"id":"18","event":"push","branch":"main","jobs":[{"name":"Gitleaks secret scan","steps":["Scan"]}]}]
    });
    fs::write(&policy_path, policy.to_string()).unwrap();

    let done = past_rfc3339(60);
    let runs_ep = format!("repos/{REPO}/actions/runs?head_sha={SHA}&per_page=50");
    let jobs_ep = format!("repos/{REPO}/actions/runs/202/attempts/1/jobs?per_page=100");
    let checks_ep = format!("repos/{REPO}/commits/{SHA}/check-runs?filter=latest&per_page=100");
    let status_ep = format!("repos/{REPO}/commits/{SHA}/status?per_page=100");
    let repo_ep = format!("repos/{REPO}");

    let mut ctx = authed_ctx(&dir, &cwd);
    cache_git(
        &mut ctx,
        &cwd,
        &["ls-tree", "-r", SHA],
        &[&tree_line, &gl_line],
    );
    cache_git(
        &mut ctx,
        &cwd,
        &[
            "ls-tree",
            "-r",
            "--name-only",
            SHA,
            "--",
            ".github/workflows",
        ],
        &[WF_PATH, GL_PATH],
    );
    cache_api(
        &mut ctx,
        &runs_ep,
        json!({"total_count": 3, "workflow_runs": [
            make_run(201, 17, WF_PATH, "push", "completed", "success"),
            make_run(202, 17, WF_PATH, "push", "completed", "success"), make_run(203, 18, GL_PATH, "push", "completed", "success")
        ]}),
    );
    cache_api(
        &mut ctx,
        &format!("repos/{REPO}/actions/runs/201/attempts/1/jobs?per_page=100"),
        json!({"total_count": 2, "jobs": [
            make_job(601, 201, "Tests", 801, json!(["ubuntu-24.04"]), json!([make_step(1, "Run tests", "success", &done)]), &done),
            json!({"id": 602, "run_id": 201, "run_attempt": 1, "head_sha": SHA, "name": "Release", "status": "completed", "conclusion": "skipped", "check_run_url": format!("https://api.github.com/repos/{REPO}/check-runs/802"), "completed_at": done, "steps": []})
        ]}),
    );
    cache_api(
        &mut ctx,
        &jobs_ep,
        json!({"total_count": 2, "jobs": [
            make_job(603, 202, "Tests", 803, json!(["ubuntu-24.04"]), json!([make_step(1, "Run tests", "success", &done)]), &done),
            json!({"id": 604, "run_id": 202, "run_attempt": 1, "head_sha": SHA, "name": "Release", "status": "completed", "conclusion": "skipped", "check_run_url": format!("https://api.github.com/repos/{REPO}/check-runs/804"), "completed_at": done, "steps": []})
        ]}),
    );
    cache_api(
        &mut ctx,
        &format!("repos/{REPO}/actions/runs/203/attempts/1/jobs?per_page=100"),
        json!({"total_count":1,"jobs":[make_job(605,203,"Gitleaks secret scan",805,json!(["ubuntu-24.04"]),json!([make_step(1,"Scan","success",&done)]),&done)]}),
    );
    cache_api(
        &mut ctx,
        &checks_ep,
        json!({"total_count": 3, "check_runs": [
            make_check(803, "Tests", 15368, &done), make_check(805, "Gitleaks secret scan", 15368, &done),
            json!({"id": 804, "name": "Release", "head_sha": SHA, "status": "completed", "conclusion": "skipped", "completed_at": done, "app": {"id": 15368, "slug": "github-actions", "owner": {"login": "github"}}, "url": format!("https://api.github.com/repos/{REPO}/check-runs/804"), "check_suite": {"id": 901}})
        ]}),
    );
    cache_api(
        &mut ctx,
        &status_ep,
        json!({"total_count": 0, "sha": SHA, "statuses": []}),
    );
    cache_api(
        &mut ctx,
        &repo_ep,
        json!({"full_name": REPO, "private": false, "visibility": "public"}),
    );

    let snap =
        get_ci_run_snapshot(&mut ctx, REPO, SHA, &cwd, "main", "main", &policy_path).unwrap();
    assert!(snap.all_success);
    assert_eq!(
        snap.provenance.unwrap()["runs"].as_array().unwrap().len(),
        2
    );
    // Replay authentic provider-shaped results with independently corrupted fields.
    // Every incomplete or contradictory job must keep the revision unverified.
    for (field, value) in [
        ("run_id", json!(999)),
        ("run_attempt", json!(9)),
        ("head_sha", json!("e".repeat(40))),
        (
            "check_run_url",
            json!("https://api.github.com/repos/other/repo/check-runs/803"),
        ),
        (
            "check_run_url",
            json!(format!(
                "https://api.github.com/repos/{REPO}/check-runs/bad"
            )),
        ),
        (
            "check_run_url",
            json!(format!(
                "https://api.github.com/repos/{REPO}/check-runs/801"
            )),
        ),
        ("completed_at", json!(null)),
        (
            "completed_at",
            json!((Utc::now() + Duration::from_secs(3600)).to_rfc3339()),
        ),
        ("steps", json!(null)),
        ("steps", json!([])),
        (
            "steps",
            json!([make_step(1, "Unreviewed", "success", &done)]),
        ),
        (
            "steps",
            json!([make_step(1, "Run tests", "failure", &done)]),
        ),
        (
            "steps",
            json!([make_step(1, "Run tests", "success", "bad")]),
        ),
        (
            "steps",
            json!([make_step(
                1,
                "Run tests",
                "success",
                &(Utc::now() + Duration::from_secs(3600)).to_rfc3339()
            )]),
        ),
        (
            "steps",
            json!([
                make_step(1, "Run tests", "success", &done),
                make_step(1, "Extra", "success", &done)
            ]),
        ),
    ] {
        let mut replay = authed_ctx(&dir, &cwd);
        replay.git_cache = ctx.git_cache.clone();
        replay.api_cache = ctx.api_cache.clone();
        replay.api_cache.get_mut(&jobs_ep).unwrap()["jobs"][0][field] = value;
        let snapshot =
            get_ci_run_snapshot(&mut replay, REPO, SHA, &cwd, "main", "main", &policy_path)
                .unwrap();
        assert!(
            !snapshot.all_success && snapshot.provenance.is_none(),
            "invalid {field} promoted to CI green"
        );
    }
}

#[test]
fn run_snapshot_enforces_private_dual_proof_and_reports_circle_failure() {
    let dir = TempDir::new().unwrap();
    let cwd = dir.path().to_string_lossy().into_owned();
    let policy_path = dir.path().join("_ci-policy.json");
    let tree_line = format!("100644 blob {BLOB}\t{WF_PATH}");
    let gl_line = format!("100644 blob {BLOB}\t{GL_PATH}");
    let base_policy = json!({
        "schema": 1,
        "repository": REPO,
        "rationale": "Private dual proof",
        "sources": [
            {"path": WF_PATH, "blob": BLOB},
            {"path": GL_PATH, "blob": BLOB}
        ],
        "treeFingerprint": repo_identity_hash(&format!("{tree_line}\n{gl_line}")),
        "workflows": [
            {"path": WF_PATH, "id": "17", "event": "push", "branch": "main", "jobs": [{"name": "linux-test", "steps": ["Test"]}]},
            {"path": GL_PATH, "id": "18", "event": "push", "branch": "main", "jobs": [{"name": "Gitleaks secret scan", "steps": ["Scan"]}]}
        ],
        "privateWorkload": {
            "windowsContext": "ci/circleci: windows-test",
            "windowsAppId": "12345",
            "linuxWorkflow": WF_PATH,
            "linuxJob": "linux-test",
            "linuxRunnerGroup": "Default",
            "linuxLabels": ["self-hosted", "sengi-ubuntu-24.04"]
        }
    });
    fs::write(&policy_path, base_policy.to_string()).unwrap();

    // Without enrollment, reviewed policy rejects privateWorkload cleanly.
    let mut ctx = authed_ctx(&dir, &cwd);
    cache_git(
        &mut ctx,
        &cwd,
        &["ls-tree", "-r", SHA],
        &[&tree_line, &gl_line],
    );
    cache_git(
        &mut ctx,
        &cwd,
        &[
            "ls-tree",
            "-r",
            "--name-only",
            SHA,
            "--",
            ".github/workflows",
        ],
        &[WF_PATH, GL_PATH],
    );
    cache_api(
        &mut ctx,
        &format!("repos/{REPO}/actions/runs?head_sha={SHA}&per_page=50"),
        json!({"total_count": 1, "workflow_runs": [make_run(301, 17, WF_PATH, "push", "completed", "success")]}),
    );
    cache_api(
        &mut ctx,
        &format!("repos/{REPO}/commits/{SHA}/check-runs?filter=latest&per_page=100"),
        json!({"total_count": 0, "check_runs": []}),
    );
    cache_api(
        &mut ctx,
        &format!("repos/{REPO}/commits/{SHA}/status?per_page=100"),
        json!({"total_count": 0, "sha": SHA, "statuses": []}),
    );
    let snap =
        get_ci_run_snapshot(&mut ctx, REPO, SHA, &cwd, "main", "main", &policy_path).unwrap();
    assert!(!snap.all_success);
    assert!(snap.workload_reason.contains("UNPROVEN"));
}
