use crate::common::{IsolatedEnv, git_commit_all, init_git_repo};
use nhm_hooks::ci_status_check::private_infra::{
    test_ci_circle_target, test_ci_private_workload_review,
};
use nhm_hooks::ci_status_check::runner_alive::normalize_windows_runner_path;
use serde_json::json;
use std::fs;

#[test]
fn installed_policy_cannot_be_rebound_by_input_client_or_cli_override() {
    let env = IsolatedEnv::new();
    let project = env.project.to_str().unwrap();
    let install = env.run(
        &[
            "install",
            "--tool-root",
            env.tool_root.to_str().unwrap(),
            "--hook",
            "Ci-Status-Check",
            "--target-project",
            project,
            "--clients",
            "claude",
        ],
        "",
        None,
    );
    assert_eq!(install.code, 0, "{}", install.stderr);
    let registry = nhm_manager::registry::storage::read_install_registry(&env.tool_root);
    let id = registry.installs[0].id();
    let invoke = |args: &[&str], cwd: &std::path::Path| {
        let input = json!({"cwd":cwd,"hook_event_name":"SessionStart","nhm_ci_record_id":"forged"});
        env.run(
            &[&["hook", "Ci-Status-Check"][..], args].concat(),
            &input.to_string(),
            Some(&env.tool_root),
        )
    };
    let binding = ["--record-id", id, "--client", "claude"];
    let ok = invoke(&binding, &env.project);
    assert_eq!(ok.code, 0, "{}", ok.stderr);
    for rejected in [
        invoke(&binding, &env.home_dir),
        invoke(&["--record-id", id, "--client", "codex"], &env.project),
    ] {
        assert_eq!(rejected.code, 1);
        assert!(
            rejected.stderr.contains("binding is invalid"),
            "{}",
            rejected.stderr
        );
    }
    for mode in ["--wait-for-ci", "--report-external-blocker"] {
        let reject = invoke(
            &[&binding[..], &[mode, "--policy-path", "unsafe.json"]].concat(),
            &env.project,
        );
        assert_eq!(reject.code, 1);
        assert!(
            reject.stderr.contains("cannot be overridden"),
            "{}",
            reject.stderr
        );
        let missing = invoke(
            &[mode, "--record-id", "missing", "--client", "claude"],
            &env.project,
        );
        assert_eq!(missing.code, 1);
        assert!(
            missing.stderr.contains("record missing"),
            "{}",
            missing.stderr
        );
    }
}

#[test]
fn hook_rejects_invalid_clients_and_missing_recovery_evidence() {
    let env = IsolatedEnv::new();
    for (flag, value, message) in [
        ("--client", "unknown", "Unknown hook client"),
        ("--bridge-client", "codex", "Invalid bridge source client"),
    ] {
        let result = env.run(&["hook", "Test-Completion-Check", flag, value], "", None);
        assert_eq!(result.code, 1);
        assert!(result.stderr.contains(message), "{}", result.stderr);
    }
    for flag in ["--audit-evidence", "--apply-disposition"] {
        let result = env.run(
            &[
                "hook",
                "Test-Completion-Check",
                flag,
                "missing.json",
                "--project-root",
                env.project.to_str().unwrap(),
            ],
            "",
            None,
        );
        assert_eq!(result.code, 1);
        assert!(!result.stderr.trim().is_empty());
        assert!(!env.project.join("missing.json").exists());
    }
}

#[test]
fn v106_windows_runner_path_normalization_uses_forward_slashes() {
    let raw = r"C:\actions-runner\_work\Numera\repo";
    assert_eq!(
        normalize_windows_runner_path(raw),
        "C:/actions-runner/_work/Numera/repo"
    );
    assert_eq!(
        normalize_windows_runner_path("C:\\Actions-Runner\\"),
        "C:/Actions-Runner/"
    );
}

#[test]
fn v106_private_dual_proof_and_circle_target_validation() {
    assert!(test_ci_circle_target(
        "https://app.circleci.com/pipelines/github/org/repo/123",
        "https://app.circleci.com/pipelines/github/org/repo/"
    ));
    assert!(!test_ci_circle_target(
        "https://app.circleci.com/pipelines/github/other/repo/123",
        "https://app.circleci.com/pipelines/github/org/repo/"
    ));

    let valid_binding = json!({
        "windowsContext": "ci/circleci: windows-test",
        "windowsAppId": "123456",
        "windowsCreatorId": "789012",
        "windowsTargetPrefix": "https://app.circleci.com/pipelines/github/org/repo/",
        "linuxWorkflow": ".github/workflows/ci.yml",
        "linuxJob": "linux-test",
        "linuxRunnerGroup": "sengi",
        "linuxLabels": ["sengi-ubuntu-24.04"]
    });
    let workflows = vec![
        json!({
            "id": 42,
            "path": ".github/workflows/ci.yml",
            "branch": "main",
            "event": "push",
            "jobs": [{ "name": "linux-test" }]
        }),
        json!({
            "id": 43,
            "path": ".github/workflows/gitleaks.yml",
            "branch": "main",
            "event": "push",
            "jobs": [{ "name": "Gitleaks secret scan" }]
        }),
    ];
    assert!(test_ci_private_workload_review(
        &valid_binding,
        &workflows,
        "main"
    ));
}

#[test]
fn ci_status_check_stop_in_unpushed_repo_and_cli_flags_work_safely() {
    let env = IsolatedEnv::new();
    init_git_repo(&env.project);
    fs::write(env.project.join("README.md"), "# CI test\n").expect("readme");
    git_commit_all(&env.project, "chore: seed");

    let stop = json!({
        "session_id": "ci-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "Stop",
        "stop_hook_active": false
    })
    .to_string();
    let out = env.run(
        &["hook", "Ci-Status-Check", "--client", "claude"],
        &stop,
        None,
    );
    assert_eq!(out.code, 0);

    // Wait CLI outside pushed repo fails closed with exit 1.
    let wait_bad = env.run(
        &[
            "hook",
            "Ci-Status-Check",
            "--wait-for-ci",
            "--project-root",
            &env.project.to_string_lossy(),
            "--expected-sha",
            &"a".repeat(40),
        ],
        "",
        None,
    );
    assert_eq!(wait_bad.code, 1);

    // External blocker rejects code/test failure classification.
    let blocker_bad = env.run(
        &[
            "hook",
            "Ci-Status-Check",
            "--report-external-blocker",
            "--project-root",
            &env.project.to_string_lossy(),
            "--classification",
            "test-failure",
            "--reason",
            "tests failed locally",
        ],
        "",
        None,
    );
    assert_ne!(blocker_bad.code, 0);
}
