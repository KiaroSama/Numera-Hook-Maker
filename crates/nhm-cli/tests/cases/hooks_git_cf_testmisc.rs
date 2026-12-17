use crate::common::{IsolatedEnv, git_commit_all, init_git_repo};
use serde_json::json;
use std::fs;

#[test]
fn docs_freshness_check_acknowledge_validates_and_persists_state() {
    let env = IsolatedEnv::new();
    init_git_repo(&env.project);
    fs::write(env.project.join("README.md"), "# Demo\n").expect("readme");
    git_commit_all(&env.project, "chore: initial readme");

    // Bad generic reason is rejected.
    let bad = env.run(
        &[
            "hook",
            "Docs-Freshness-Check",
            "--acknowledge",
            "--project-root",
            &env.project.to_string_lossy(),
            "--impact-fingerprint",
            "abc12345",
            "--result",
            "NoUpdate",
            "--reason",
            "ok",
        ],
        "",
        None,
    );
    assert_ne!(bad.code, 0);

    // Concrete reason succeeds.
    let ok = env.run(
        &[
            "hook",
            "Docs-Freshness-Check",
            "--acknowledge",
            "--project-root",
            &env.project.to_string_lossy(),
            "--impact-fingerprint",
            "abc12345",
            "--result",
            "Updated",
            "--files",
            "README.md",
            "--reason",
            "Updated README installation steps to match the new single-binary CLI flags.",
        ],
        "",
        None,
    );
    assert_eq!(ok.code, 0, "stderr: {}", ok.stderr);
    assert!(ok.stdout.contains("acknowledged"));
}

#[test]
fn cloudflare_deploy_acknowledge_requires_review_confirmed_and_evidence() {
    let env = IsolatedEnv::new();
    let unconfirmed = env.run(
        &[
            "hook",
            "Cloudflare-Deploy",
            "--acknowledge",
            "--project-root",
            &env.project.to_string_lossy(),
            "--client",
            "claude",
            "--commit",
            &"a".repeat(40),
            "--evidence-path",
            &env.root.join("missing.json").to_string_lossy(),
        ],
        "",
        None,
    );
    assert_ne!(unconfirmed.code, 0);

    let stop = json!({
        "session_id": "cf-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "Stop",
        "stop_hook_active": false
    })
    .to_string();
    assert_eq!(
        env.run(
            &["hook", "Cloudflare-Deploy", "--client", "claude"],
            &stop,
            None
        )
        .code,
        0
    );
}

#[test]
fn git_sync_github_baseline_test_plan_and_temp_cleanup_hooks_execute() {
    let env = IsolatedEnv::new();
    init_git_repo(&env.project);
    fs::write(env.project.join("README.md"), "# Demo\n").expect("readme");
    git_commit_all(&env.project, "chore: seed repo");

    let stop = json!({
        "session_id": "misc-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "Stop",
        "stop_hook_active": false
    })
    .to_string();

    for hook in [
        "Git-Sync-Check",
        "Github-Baseline-Check",
        "Test-Plan-Check",
        "Test-Temp-Cleanup",
    ] {
        let out = env.run(&["hook", hook, "--client", "claude"], &stop, None);
        assert_eq!(out.code, 0, "hook {hook} failed: {}", out.stderr);
    }
}
