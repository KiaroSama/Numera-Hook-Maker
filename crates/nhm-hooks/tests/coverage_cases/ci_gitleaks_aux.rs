use std::collections::HashSet;
use std::fs;

use nhm_core::clock::{Duration, Utc};
use serde_json::json;
use tempfile::TempDir;

use super::{
    check_workflow_path_valid, get_ci_auxiliary_skipped_checks, get_gitleaks_workflow_skip_defects,
    hash_literal_sources, parse_tiny_literal_workflow, test_ci_literal_job_steps,
    test_is_gitleaks_check,
};
use crate::ci_status_check::api::CiRuntimeCtx;
use nhm_protocol::client::HookInput;

const REPO: &str = "Acme/Fixture";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

fn make_ctx(dir: &TempDir) -> CiRuntimeCtx {
    let input = HookInput::from_value(json!({"session_id": "sess-gl"})).unwrap();
    CiRuntimeCtx::new(30, &dir.path().to_string_lossy(), "repo", REPO, &input)
}

#[test]
fn gitleaks_check_name_and_workflow_skip_defects_are_detected() {
    assert!(test_is_gitleaks_check("Gitleaks secret scan"));
    assert!(!test_is_gitleaks_check("Unit tests"));

    let dir = TempDir::new().unwrap();
    assert!(get_gitleaks_workflow_skip_defects(&dir.path().to_string_lossy()).is_empty());

    let wf_dir = dir.path().join(".github").join("workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    fs::write(
        wf_dir.join("ci.yml"),
        "on: push\njobs:\n  t:\n    if: false\n",
    )
    .unwrap();
    fs::write(wf_dir.join("gitleaks.txt"), "if: false\n").unwrap();
    fs::write(
        wf_dir.join("gitleaks.yml"),
        "on:\n  push:\n    paths:\n      - src/**\njobs:\n  scan:\n    if: github.ref == 'refs/heads/main'\n    runs-on: ubuntu-24.04\n",
    )
    .unwrap();
    let defects = get_gitleaks_workflow_skip_defects(&dir.path().to_string_lossy());
    assert_eq!(defects.len(), 2);
    assert!(defects.iter().any(|d| d.contains("job-level if:")));
    assert!(defects.iter().any(|d| d.contains("paths:")));

    fs::write(
        wf_dir.join("gitleaks.yml"),
        "on:\n  push: { paths: ['a'] }\njobs:\n  scan:\n    runs-on: ubuntu-24.04\n",
    )
    .unwrap();
    assert_eq!(
        get_gitleaks_workflow_skip_defects(&dir.path().to_string_lossy()).len(),
        1
    );

    fs::write(
        wf_dir.join("gitleaks.yml"),
        "on: [push]\n# comment\njobs:\n  scan:\n    runs-on: ubuntu-24.04\n",
    )
    .unwrap();
    assert!(get_gitleaks_workflow_skip_defects(&dir.path().to_string_lossy()).is_empty());
}

#[test]
fn literal_job_steps_and_tiny_workflow_parser_validate_strict_contracts() {
    let expected = json!({
        "MainSteps": [
            {"Name": "Checkout", "Uses": "actions/checkout@sha", "Required": true},
            {"Name": "Optional", "Uses": "", "Required": false}
        ]
    });
    let good_job = json!({
        "steps": [
            {"number": 1, "name": "Set up job", "status": "completed", "conclusion": "success"},
            {"number": 2, "name": "Checkout", "status": "completed", "conclusion": "success"},
            {"number": 3, "name": "Optional", "status": "completed", "conclusion": "skipped"},
            {"number": 4, "name": "Post Checkout", "status": "completed", "conclusion": "success"},
            {"number": 5, "name": "Complete job", "status": "completed", "conclusion": "success"}
        ]
    });
    assert!(test_ci_literal_job_steps(&expected, &good_job));

    let bad_order = json!({
        "steps": [
            {"number": 1, "name": "Optional", "status": "completed", "conclusion": "skipped"},
            {"number": 2, "name": "Checkout", "status": "completed", "conclusion": "success"}
        ]
    });
    assert!(!test_ci_literal_job_steps(&expected, &bad_order));

    let wf = "on: [push]\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n      - name: Test\n        run: echo ok\n";
    let parsed = parse_tiny_literal_workflow(wf, ".github/workflows/ci.yml", "main").unwrap();
    assert_eq!(parsed["Event"], "push");
    assert_eq!(parsed["Jobs"][0]["Name"], "build");

    let dup_job = "on: [push]\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n      - name: A\n        run: echo a\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n      - name: B\n        run: echo b\n";
    assert!(parse_tiny_literal_workflow(dup_job, ".github/workflows/ci.yml", "main").is_none());

    let reserved_step = "on: [push]\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n      - name: Post Check\n        run: echo a\n";
    assert!(
        parse_tiny_literal_workflow(reserved_step, ".github/workflows/ci.yml", "main").is_none()
    );

    assert!(check_workflow_path_valid(".github/workflows/ci.yml"));
    assert!(check_workflow_path_valid(".github/workflows/ci.yaml"));
    assert!(!check_workflow_path_valid(
        "dynamic/github-code-scanning/codeql"
    ));
    assert_eq!(
        hash_literal_sources(&["a".to_owned(), "b".to_owned()]).len(),
        64
    );
}

#[test]
fn auxiliary_skipped_checks_accepts_valid_codeql_suite_and_rejects_tampering() {
    let dir = TempDir::new().unwrap();
    let now = Utc::now();
    let done = (now - Duration::from_secs(20)).to_rfc3339();
    let step_done = (now - Duration::from_secs(30)).to_rfc3339();
    let url_cfg = format!("https://api.github.com/repos/{REPO}/check-runs/401");
    let url_ana = format!("https://api.github.com/repos/{REPO}/check-runs/402");
    let run = json!({
        "id": 77,
        "run_attempt": 1,
        "check_suite_id": 900,
        "path": "dynamic/github-code-scanning/codeql",
        "event": "dynamic",
        "status": "completed",
        "conclusion": "success",
        "head_sha": SHA,
        "repository": {"full_name": REPO},
        "head_repository": {"full_name": REPO}
    });
    let checks = vec![
        json!({
            "id": 401, "url": url_cfg, "name": "Adjust Configuration", "head_sha": SHA,
            "status": "completed", "conclusion": "skipped", "check_suite": {"id": 900},
            "app": {"slug": "github-actions", "owner": {"login": "github"}}
        }),
        json!({
            "id": 402, "url": url_ana, "name": "Analyze (rust)", "head_sha": SHA,
            "status": "completed", "conclusion": "success", "check_suite": {"id": 900},
            "app": {"slug": "github-actions", "owner": {"login": "github"}}
        }),
    ];
    let jobs_ep = format!("repos/{REPO}/actions/runs/77/attempts/1/jobs?per_page=100");
    let valid_jobs = json!({
        "total_count": 2,
        "jobs": [
            {
                "id": 1, "run_id": 77, "run_attempt": 1, "head_sha": SHA,
                "name": "Adjust Configuration", "status": "completed", "conclusion": "skipped",
                "check_run_url": url_cfg, "started_at": step_done, "completed_at": done, "steps": []
            },
            {
                "id": 2, "run_id": 77, "run_attempt": 1, "head_sha": SHA,
                "name": "Analyze (rust)", "status": "completed", "conclusion": "success",
                "check_run_url": url_ana, "completed_at": done,
                "steps": [{"number": 1, "name": "Perform CodeQL Analysis", "status": "completed", "conclusion": "success", "completed_at": step_done}]
            }
        ]
    });

    let mut c = make_ctx(&dir);
    c.api_cache.insert(jobs_ep.clone(), valid_jobs);
    let mut validated = HashSet::new();
    let allowed = get_ci_auxiliary_skipped_checks(
        &mut c,
        std::slice::from_ref(&run),
        &checks,
        REPO,
        SHA,
        &mut validated,
    )
    .unwrap();
    assert_eq!(allowed, HashSet::from(["401".to_owned()]));
    assert!(validated.contains("401") && validated.contains("402"));

    // Reject duplicate suite
    let mut dup_ctx = make_ctx(&dir);
    let mut dup_val = HashSet::new();
    assert!(
        get_ci_auxiliary_skipped_checks(
            &mut dup_ctx,
            &[run.clone(), run.clone()],
            &checks,
            REPO,
            SHA,
            &mut dup_val
        )
        .is_none()
    );

    // Reject wrong analysis step name
    let mut bad_ctx = make_ctx(&dir);
    bad_ctx.api_cache.insert(
        jobs_ep,
        json!({
            "total_count": 2,
            "jobs": [
                {
                    "id": 1, "run_id": 77, "run_attempt": 1, "head_sha": SHA,
                    "name": "Adjust Configuration", "status": "completed", "conclusion": "skipped",
                    "check_run_url": url_cfg, "started_at": step_done, "completed_at": done, "steps": []
                },
                {
                    "id": 2, "run_id": 77, "run_attempt": 1, "head_sha": SHA,
                    "name": "Analyze (rust)", "status": "completed", "conclusion": "success",
                    "check_run_url": url_ana, "completed_at": done,
                    "steps": [{"number": 1, "name": "Other step", "status": "completed", "conclusion": "success", "completed_at": step_done}]
                }
            ]
        }),
    );
    let mut bad_val = HashSet::new();
    assert!(
        get_ci_auxiliary_skipped_checks(&mut bad_ctx, &[run], &checks, REPO, SHA, &mut bad_val)
            .is_none()
    );
}
