use std::collections::HashMap;
use std::fs;

use nhm_core::clock::Utc;
use serde_json::{Value, json};
use tempfile::TempDir;

use super::{
    CiRuntimeCtx, CiSettings, DEFAULT_GH_BUDGET_SECONDS, capture_command,
    dotnet_to_lower_invariant, is_pos_int, is_sha_hex, is_valid_ci_batch_endpoint, json_id_or_str,
    json_str, match_github_url_slug, parse_utc_time, read_ci_workload_collection,
    repo_identity_hash, run_command_bounded, run_command_raw, run_command_raw_text,
    test_ci_billing_blocked,
};
use nhm_protocol::client::HookInput;

const REPO: &str = "Acme/Fixture";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

fn make_ctx(state_dir: &str) -> CiRuntimeCtx {
    let input = HookInput::from_value(json!({"session_id": "sess-api"})).unwrap();
    CiRuntimeCtx::new(30, state_dir, "repo", REPO, &input)
}

#[test]
fn settings_from_env_clamps_ranges_and_uses_defaults() {
    let defaults = CiSettings::from_env(&HashMap::new());
    assert_eq!(defaults.failure_cooldown_minutes, 30);
    assert_eq!(defaults.external_blocker_ttl_minutes, 1440);
    assert_eq!(defaults.external_blocker_recheck_minutes, 15);
    assert_eq!(defaults.gh_budget_seconds, DEFAULT_GH_BUDGET_SECONDS);

    let mut env = HashMap::new();
    env.insert("FAILURE_COOLDOWN_MINUTES".to_owned(), " 45 ".to_owned());
    env.insert(
        "EXTERNAL_BLOCKER_TTL_MINUTES".to_owned(),
        "99999".to_owned(),
    );
    env.insert(
        "EXTERNAL_BLOCKER_RECHECK_MINUTES".to_owned(),
        "-1".to_owned(),
    );
    env.insert("GH_BUDGET_SECONDS".to_owned(), "90".to_owned());
    let custom = CiSettings::from_env(&env);
    assert_eq!(custom.failure_cooldown_minutes, 45);
    assert_eq!(custom.external_blocker_ttl_minutes, 1440);
    assert_eq!(custom.external_blocker_recheck_minutes, 15);
    assert_eq!(custom.gh_budget_seconds, 90);
}

#[test]
fn runtime_ctx_caches_git_api_and_auth_without_subprocesses() {
    let dir = TempDir::new().unwrap();
    let state = dir.path().to_string_lossy().into_owned();
    let mut c = make_ctx(&state);
    assert!(c.remaining_seconds() >= 1);

    c.git_cache
        .insert("repo|status".to_owned(), vec!["clean".to_owned()]);
    assert_eq!(
        c.run_git("repo", &["status"]),
        (true, 0, vec!["clean".to_owned()])
    );

    let ep = format!("repos/{REPO}/actions/runs?per_page=50");
    c.api_cache.insert(ep.clone(), json!({"total_count": 0}));
    assert_eq!(c.read_gh_api(&ep), Some(json!({"total_count": 0})));
    assert!(c.read_gh_api("invalid/endpoint").is_none());

    let auth_path = dir
        .path()
        .join(format!("CiStatusCheck-Auth-{}.json", c.auth_project_key));
    fs::write(
        auth_path,
        json!({"schema": 1, "sessionId": "sess-api", "ok": true, "checkedUtc": Utc::now().to_rfc3339()})
            .to_string(),
    )
    .unwrap();
    assert!(c.test_gh_authenticated());

    let missing = run_command_bounded("definitely-missing-nhm-bin", &[], None, 1, &[]);
    assert!(!missing.0 && missing.1 == 127 && missing.2.is_empty());
    let missing_raw = run_command_raw("definitely-missing-nhm-bin", &[], None, 1);
    assert!(!missing_raw.0 && missing_raw.1 == 1);
    let missing_txt = run_command_raw_text("definitely-missing-nhm-bin", &[], None, 1);
    assert!(!missing_txt.0 && missing_txt.1 == 1 && missing_txt.2.is_empty());
}

#[test]
fn endpoint_validator_allows_scoped_github_routes_and_blocks_traversal() {
    for good in [
        format!("repos/{REPO}"),
        format!("repos/{REPO}/actions/runs?head_sha={SHA}&per_page=50"),
        format!("repos/{REPO}/actions/runs/12/attempts/1/jobs?per_page=100"),
        format!("repos/{REPO}/commits/{SHA}/check-runs?filter=latest&per_page=100"),
        format!("repos/{REPO}/commits/{SHA}/status?per_page=100"),
        format!("repos/{REPO}/check-runs/42/annotations?per_page=100&page=1"),
        format!("repos/{REPO}/actions/runners?per_page=100"),
        format!("repos/{REPO}/branches/main"),
        format!("repos/{REPO}/rules/branches/main?per_page=100"),
    ] {
        assert!(is_valid_ci_batch_endpoint(&good), "should allow: {good}");
    }
    for bad in [
        "",
        "repos/a/b/../c",
        "repos/a/b/branches/main%2fdev",
        "repos/a/b?a=1?b=2",
        "repos/a/b?unknown=1",
        "repos/a/b?per_page=50&per_page=100",
        "users/acme/repos",
        &format!("repos/{REPO}/branches/{}", "a".repeat(2050)),
    ] {
        assert!(!is_valid_ci_batch_endpoint(bad), "should block: {bad}");
    }
}

#[test]
fn read_ci_workload_collection_merges_pages_and_rejects_drift() {
    let dir = TempDir::new().unwrap();
    let state = dir.path().to_string_lossy().into_owned();
    let ep = format!("repos/{REPO}/commits/{SHA}/check-runs?filter=latest&per_page=50");
    let mut page1_items = Vec::new();
    for i in 1..=50 {
        page1_items.push(json!({"id": i}));
    }
    let page2_items = vec![json!({"id": 51})];
    let mut c = make_ctx(&state);
    c.api_cache.insert(
        ep.clone(),
        json!({"total_count": 51, "check_runs": page1_items}),
    );
    c.api_cache.insert(
        format!("{ep}&page=2"),
        json!({"total_count": 51, "check_runs": page2_items}),
    );
    let merged = read_ci_workload_collection(&mut c, &ep, "check_runs", "id", "").unwrap();
    assert_eq!(merged["check_runs"].as_array().unwrap().len(), 51);

    assert!(
        read_ci_workload_collection(&mut c, &format!("{ep}&page=1"), "check_runs", "id", "")
            .is_none()
    );
    let bad_pp = format!("repos/{REPO}/commits/{SHA}/check-runs?per_page=20");
    assert!(read_ci_workload_collection(&mut c, &bad_pp, "check_runs", "id", "").is_none());

    let mut drift = make_ctx(&state);
    drift.api_cache.insert(
        ep.clone(),
        json!({"total_count": 51, "check_runs": vec![json!({"id": 1}); 50]}),
    );
    drift.api_cache.insert(
        format!("{ep}&page=2"),
        json!({"total_count": 52, "check_runs": [json!({"id": 51})]}),
    );
    assert!(read_ci_workload_collection(&mut drift, &ep, "check_runs", "id", "").is_none());

    let status_ep = format!("repos/{REPO}/commits/{SHA}/status?per_page=50");
    let mut sha_bad = make_ctx(&state);
    sha_bad.api_cache.insert(
        status_ep.clone(),
        json!({"total_count": 0, "sha": "wrong", "statuses": []}),
    );
    assert!(
        read_ci_workload_collection(&mut sha_bad, &status_ep, "statuses", "context", SHA).is_none()
    );
}

#[test]
fn billing_blocked_checks_annotations_and_fails_closed() {
    let dir = TempDir::new().unwrap();
    let state = dir.path().to_string_lossy().into_owned();
    let ep = format!("repos/{REPO}/commits/{SHA}/check-runs?per_page=100&page=1");
    let ann1 = format!("repos/{REPO}/check-runs/10/annotations?per_page=100&page=1");
    let ann2 = format!("repos/{REPO}/check-runs/10/annotations?per_page=100&page=2");

    let mut billed = make_ctx(&state);
    billed.api_cache.insert(
        ep.clone(),
        json!({"total_count": 1, "check_runs": [{"id": 10, "conclusion": "failure"}]}),
    );
    billed.api_cache.insert(
        ann1.clone(),
        json!([{"annotation_level": "failure", "message": "Spending limit reached."}]),
    );
    assert!(test_ci_billing_blocked(&mut billed, REPO, SHA));

    let mut other = make_ctx(&state);
    other.api_cache.insert(
        ep.clone(),
        json!({"total_count": 1, "check_runs": [{"id": 10, "conclusion": "startup_failure"}]}),
    );
    other.api_cache.insert(
        ann1.clone(),
        json!([{"annotation_level": "failure", "message": "Compile error."}]),
    );
    other.api_cache.insert(ann2, json!([]));
    assert!(!test_ci_billing_blocked(&mut other, REPO, SHA));

    let mut none_failed = make_ctx(&state);
    none_failed.api_cache.insert(
        ep,
        json!({"total_count": 1, "check_runs": [{"id": 10, "conclusion": "success"}]}),
    );
    assert!(!test_ci_billing_blocked(&mut none_failed, REPO, SHA));
}

#[test]
fn scalar_and_identity_helpers_preserve_exact_semantics() {
    assert_eq!(json_str(Some(&Value::Bool(true))), "True");
    assert_eq!(json_str(Some(&Value::Bool(false))), "False");
    assert_eq!(json_str(Some(&json!(42))), "42");
    assert_eq!(json_str(None), "");
    assert_eq!(json_id_or_str(Some(&json!(9))), "9");
    assert_eq!(json_id_or_str(Some(&json!("abc"))), "abc");
    assert_eq!(json_id_or_str(Some(&Value::Bool(true))), "");

    assert!(is_pos_int("1"));
    assert!(is_pos_int("12345"));
    assert!(!is_pos_int(""));
    assert!(!is_pos_int("0"));
    assert!(!is_pos_int("01"));
    assert!(!is_pos_int("1a"));

    assert_eq!(
        dotnet_to_lower_invariant("AbC\u{0130}\u{017F}"),
        "abc\u{0130}\u{017F}"
    );
    assert!(parse_utc_time(Some(&json!("2026-01-02T03:04:05Z"))).is_some());
    assert!(parse_utc_time(Some(&json!("nope"))).is_none());

    assert!(match_github_url_slug(
        "https://github.com/acme/fixture.git",
        REPO
    ));
    assert!(match_github_url_slug(
        "git@github.com:Acme/Fixture.git",
        REPO
    ));
    assert!(match_github_url_slug(
        "ssh://git@github.com/Acme/Fixture/",
        REPO
    ));
    assert!(!match_github_url_slug(
        "https://github.com/other/repo.git",
        REPO
    ));

    assert!(is_sha_hex(SHA));
    assert!(is_sha_hex(&"a".repeat(64)));
    assert!(!is_sha_hex("A".repeat(40).as_str()));
    assert!(!is_sha_hex("short"));
    assert_eq!(repo_identity_hash("abc").len(), 64);
}

#[test]
fn regression_ci165_pipe_drain() {
    fn fixture(text: &str) -> std::process::Command {
        let mut cmd = std::process::Command::new(if cfg!(windows) { "pwsh" } else { "sh" });
        if cfg!(windows) {
            cmd.args(["-NoProfile", "-NonInteractive", "-Command", text]);
        } else {
            cmd.args(["-c", text]);
        }
        cmd
    }
    let script = if cfg!(windows) {
        "[Console]::Out.Write('x' * 262144); [Console]::Error.Write('y' * 262144)"
    } else {
        r#"head -c 262144 /dev/zero | tr '\000' x; head -c 262144 /dev/zero | tr '\000' y >&2"#
    };
    let (ok, code, out) = capture_command(&mut fixture(script), 10, 1_048_576);
    assert!(ok, "capture code={code}");
    assert_eq!(out.len(), 262144);
    let (ok, code, text) = capture_command(&mut fixture(script), 10, 32);
    assert!(!ok);
    assert_eq!(code, 125);
    assert!(text.is_empty());
    let stalled = if cfg!(windows) {
        "Start-Sleep -Seconds 30"
    } else {
        "sleep 30"
    };
    let before = std::time::Instant::now();
    let (ok, code, _) = capture_command(&mut fixture(stalled), 1, 65536);
    assert!(!ok);
    assert_eq!(code, 124);
    assert!(before.elapsed() < std::time::Duration::from_secs(5));
}

#[test]
fn regression_ci165_billing_proof() {
    let mut ctx = make_ctx("unused");
    let endpoint = format!("repos/{REPO}/commits/{SHA}/check-runs?per_page=100&page=1");
    let failed = json!({"total_count":2,"check_runs":[{"id":10,"conclusion":"failure"},{"id":20,"conclusion":"failure"}]});
    ctx.api_cache.insert(endpoint.clone(), failed.clone());
    let first = format!("repos/{REPO}/check-runs/10/annotations?per_page=100&page=1");
    let second = format!("repos/{REPO}/check-runs/20/annotations?per_page=100&page=1");
    let billing = json!([{"annotation_level":"failure","message":"spending limit exceeded"}]);
    ctx.api_cache.insert(first.clone(), billing.clone());
    ctx.api_cache.insert(second.clone(), json!([]));
    assert!(!test_ci_billing_blocked(&mut ctx, REPO, SHA));
    ctx.api_cache.insert(second.clone(),json!([{"annotation_level":"failure","message":"payments have failed"},{"annotation_level":"failure","message":"compile error"}]));
    assert!(!test_ci_billing_blocked(&mut ctx, REPO, SHA));
    ctx.api_cache.insert(second, billing);
    assert!(test_ci_billing_blocked(&mut ctx, REPO, SHA));
    ctx.api_cache.insert(endpoint,json!({"total_count":2,"check_runs":[{"id":10,"conclusion":"failure"},{"id":10,"conclusion":"failure"}]}));
    assert!(!test_ci_billing_blocked(&mut ctx, REPO, SHA));
}

#[test]
fn regression_ci165_api_budget() {
    let mut ctx = make_ctx("unused");
    let endpoint = format!("repos/{REPO}/commits/{SHA}/check-runs?per_page=100");
    ctx.api_attempts = 32;
    let cached = json!({"total_count":0,"check_runs":[]});
    ctx.api_cache.insert(endpoint.clone(), cached.clone());
    assert_eq!(ctx.read_gh_api(&endpoint), Some(cached));
    assert_eq!(ctx.api_attempts, 32);
    assert!(ctx.read_gh_api(&format!("{endpoint}&page=2")).is_none());
    assert!(ctx.budget_exhausted);
    let mut short = CiRuntimeCtx::new(0, "unused", "repo", REPO, &HookInput::default());
    assert!(short.read_gh_api(&endpoint).is_none());
    assert_eq!(short.api_attempts, 0);
}
