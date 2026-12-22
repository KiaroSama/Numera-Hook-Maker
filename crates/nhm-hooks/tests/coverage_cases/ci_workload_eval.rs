use std::collections::HashSet;
use std::fs;

use nhm_core::clock::{Duration, Utc};
use serde_json::{Value, json};
use tempfile::TempDir;

use super::{
    CommitCheckInputs, CommitCheckState, eval_commit_checks, get_ci_workload_expectation,
    strip_prefix_ignore_ascii_case, wf_prop, wf_prop_id,
};
use crate::ci_status_check::api::CiRuntimeCtx;
use crate::ci_status_check::private_infra::CircleState;
use nhm_protocol::client::HookInput;

const REPO: &str = "Acme/Fixture";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const WF_PATH: &str = ".github/workflows/ci.yml";
const TINY_WF: &str = "on: [push]\njobs:\n  build:\n    runs-on: ubuntu-24.04\n    steps:\n      - name: Test\n        run: echo ok\n";

fn ctx(dir: &TempDir) -> CiRuntimeCtx {
    let input = HookInput::from_value(json!({"session_id": "sess-eval"})).unwrap();
    CiRuntimeCtx::new(30, &dir.path().to_string_lossy(), "repo", REPO, &input)
}

fn cache_git(c: &mut CiRuntimeCtx, args: &[&str], lines: &[&str]) {
    c.git_cache.insert(
        format!("repo|{}", args.join("\x1f")),
        lines.iter().map(|s| (*s).to_owned()).collect(),
    );
}

fn empty_state() -> CommitCheckState {
    CommitCheckState {
        validated_check_ids: HashSet::new(),
        skipped_check_ids: HashSet::new(),
        proven: true,
        pending: Vec::new(),
        approval: Vec::new(),
        gitleaks_defects: Vec::new(),
        circle_proven: false,
        circle_state: CircleState::Pending,
        oldest: None,
        workload_reason: String::new(),
        checks_complete: false,
        commit_checks_safe: false,
        check_fingerprint: String::new(),
    }
}

#[test]
fn property_and_prefix_helpers_match_case_and_fallback_rules() {
    let v = json!({"Path": "p.yml", "path": "other.yml", "name": "job", "Id": 42, "id": "99", "alt": 7});
    assert_eq!(wf_prop(&v, "Path", "path"), "p.yml");
    assert_eq!(wf_prop(&v, "Name", "name"), "job");
    assert_eq!(wf_prop(&v, "Missing", "missing"), "");
    assert_eq!(wf_prop_id(&v, "Id", "id"), "42");
    assert_eq!(wf_prop_id(&v, "Alt", "alt"), "7");
    assert_eq!(
        strip_prefix_ignore_ascii_case("HTTPS://Example/123", "https://example/"),
        Some("123")
    );
    assert_eq!(strip_prefix_ignore_ascii_case("short", "longer"), None);
    assert_eq!(strip_prefix_ignore_ascii_case("abcdef", "xyz"), None);
}

#[test]
fn workload_expectation_accepts_tiny_literal_and_rejects_invalid_sources() {
    let dir = TempDir::new().unwrap();
    let policy = dir.path().join("missing-policy.json");
    let ls_args = [
        "ls-tree",
        "-r",
        "--name-only",
        SHA,
        "--",
        ".github/workflows",
    ];
    let spec = format!("{SHA}:{WF_PATH}");
    let wf_lines: Vec<&str> = TINY_WF.lines().collect();

    let mut c = ctx(&dir);
    cache_git(&mut c, &ls_args, &[WF_PATH]);
    cache_git(&mut c, &["show", &spec], &wf_lines);
    let (exp, reason) = get_ci_workload_expectation(&mut c, "repo", REPO, SHA, "main", &policy);
    assert!(exp.is_some() && reason.is_empty());
    assert_eq!(exp.unwrap().workflows.len(), 1);

    let mut bad_path = ctx(&dir);
    cache_git(&mut bad_path, &ls_args, &[".github/workflows/../bad.yml"]);
    let (exp, reason) =
        get_ci_workload_expectation(&mut bad_path, "repo", REPO, SHA, "main", &policy);
    assert!(exp.is_none() && reason.contains("UNPROVEN"));

    let mut empty = ctx(&dir);
    cache_git(&mut empty, &ls_args, &[]);
    let (exp, _) = get_ci_workload_expectation(&mut empty, "repo", REPO, SHA, "main", &policy);
    assert!(exp.is_none());

    let mut bad_yaml = ctx(&dir);
    cache_git(&mut bad_yaml, &ls_args, &[WF_PATH]);
    cache_git(&mut bad_yaml, &["show", &spec], &["on: [unknown]"]);
    let (exp, _) = get_ci_workload_expectation(&mut bad_yaml, "repo", REPO, SHA, "main", &policy);
    assert!(exp.is_none());

    let invalid_policy = dir.path().join("bad-policy.json");
    fs::write(&invalid_policy, "{}").unwrap();
    let mut blocked = ctx(&dir);
    let (exp, reason) =
        get_ci_workload_expectation(&mut blocked, "repo", REPO, SHA, "main", &invalid_policy);
    assert!(exp.is_none() && reason.contains("UNPROVEN"));
}

#[test]
fn eval_commit_checks_handles_missing_docs_incomplete_and_defects() {
    let dir = TempDir::new().unwrap();
    let checks_ep = format!("repos/{REPO}/commits/{SHA}/check-runs?filter=latest&per_page=100");
    let status_ep = format!("repos/{REPO}/commits/{SHA}/status?per_page=100");
    let req = HashSet::from(["100".to_owned()]);
    let inputs = CommitCheckInputs {
        repo_slug: REPO,
        sha: SHA,
        private_ready: false,
        private_wf: None,
        auxiliary: &[],
        required_check_ids: &req,
    };

    let mut c = ctx(&dir);
    let mut st = empty_state();
    eval_commit_checks(&mut c, &inputs, &mut st);
    assert!(!st.proven);

    let mut mismatch = ctx(&dir);
    mismatch.api_cache.insert(
        checks_ep.clone(),
        json!({"total_count": 0, "check_runs": []}),
    );
    mismatch.api_cache.insert(
        status_ep.clone(),
        json!({"total_count": 0, "sha": "other", "statuses": []}),
    );
    let mut st = empty_state();
    eval_commit_checks(&mut mismatch, &inputs, &mut st);
    assert!(!st.proven);

    let mut mixed = ctx(&dir);
    mixed.api_cache.insert(
        checks_ep,
        json!({
            "total_count": 4,
            "check_runs": [
                {"id": 100, "name": "Gitleaks secret scan", "head_sha": SHA, "status": "completed", "conclusion": "skipped"},
                {"id": 101, "name": "Wait", "head_sha": SHA, "status": "waiting", "conclusion": "action_required"},
                {"id": 102, "name": "Run", "head_sha": SHA, "status": "in_progress", "conclusion": ""},
                {"id": 103, "name": "Dup", "head_sha": "bad", "status": "completed", "conclusion": "success"}
            ]
        }),
    );
    mixed.api_cache.insert(
        status_ep,
        json!({
            "total_count": 3,
            "sha": SHA,
            "statuses": [
                {"context": "ci/a", "state": "pending"},
                {"context": "ci/b", "state": "failure"},
                {"context": "ci/c", "state": "success"}
            ]
        }),
    );
    let mut st = empty_state();
    eval_commit_checks(&mut mixed, &inputs, &mut st);
    assert!(!st.proven);
    assert!(!st.checks_complete);
    assert!(!st.commit_checks_safe);
    assert_eq!(st.gitleaks_defects.len(), 1);
    assert!(st.approval.contains(&"check 101".to_owned()));
    assert!(st.pending.contains(&"check 102".to_owned()));
    assert!(st.pending.contains(&"commit status".to_owned()));
    assert!(!st.check_fingerprint.is_empty());
}

#[test]
fn eval_commit_checks_tracks_circleci_states_and_missing_required_check() {
    let dir = TempDir::new().unwrap();
    let checks_ep = format!("repos/{REPO}/commits/{SHA}/check-runs?filter=latest&per_page=100");
    let status_ep = format!("repos/{REPO}/commits/{SHA}/status?per_page=100");
    let done = (Utc::now() - Duration::from_secs(30)).to_rfc3339();
    let pw = json!({
        "windowsContext": "ci/circleci: win",
        "windowsAppId": "555",
        "windowsCreatorId": "",
        "windowsTargetPrefix": ""
    });

    let run_case = |check: Value, req: HashSet<String>| {
        let mut c = ctx(&dir);
        c.api_cache.insert(
            checks_ep.clone(),
            json!({"total_count": 1, "check_runs": [check]}),
        );
        c.api_cache.insert(
            status_ep.clone(),
            json!({"total_count": 0, "sha": SHA, "statuses": []}),
        );
        let inputs = CommitCheckInputs {
            repo_slug: REPO,
            sha: SHA,
            private_ready: true,
            private_wf: Some(&pw),
            auxiliary: &[],
            required_check_ids: &req,
        };
        let mut st = empty_state();
        eval_commit_checks(&mut c, &inputs, &mut st);
        st
    };

    let ok = run_case(
        json!({"id": 200, "name": "ci/circleci: win", "head_sha": SHA, "status": "completed", "conclusion": "success", "completed_at": done, "app": {"id": 555}}),
        HashSet::from(["200".to_owned()]),
    );
    assert!(ok.proven && ok.circle_proven && ok.oldest.is_some());

    let missing_req = run_case(
        json!({"id": 200, "name": "ci/circleci: win", "head_sha": SHA, "status": "completed", "conclusion": "success", "completed_at": done, "app": {"id": 555}}),
        HashSet::from(["999".to_owned()]),
    );
    assert!(!missing_req.proven);

    let pending = run_case(
        json!({"id": 200, "name": "other", "head_sha": SHA, "status": "completed", "conclusion": "success", "completed_at": done, "app": {"id": 555}}),
        HashSet::new(),
    );
    assert!(!pending.proven);
    assert!(pending.pending.contains(&"CircleCI Windows".to_owned()));

    let bad_issuer = run_case(
        json!({"id": 200, "name": "ci/circleci: win", "head_sha": SHA, "status": "completed", "conclusion": "success", "completed_at": done, "app": {"id": 999}}),
        HashSet::new(),
    );
    assert!(!bad_issuer.proven);
    assert!(bad_issuer.workload_reason.contains("UNVERIFIED"));
}
