use crate::common::{IsolatedEnv, git_commit_all, init_git_repo};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;

#[test]
fn test_completion_check_stop_and_cli_flags_validate_strictly() {
    let env = IsolatedEnv::new();
    init_git_repo(&env.project);
    fs::write(env.project.join("README.md"), "# Seed\n").expect("seed");
    git_commit_all(&env.project, "chore: seed");

    let stop = json!({
        "session_id": "tc-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "Stop",
        "stop_hook_active": false
    })
    .to_string();
    let out = env.run(
        &["hook", "Test-Completion-Check", "--client", "claude"],
        &stop,
        None,
    );
    assert_eq!(out.code, 0);

    // `--resolve-incident` enforces >= 80 byte reason and 10-hex incident key.
    let short_reason = env.run(
        &[
            "hook",
            "Test-Completion-Check",
            "--resolve-incident",
            "0123456789",
            "--recovery-run-id",
            "run-1",
            "--project-root",
            &env.project.to_string_lossy(),
            "--reason",
            "too short",
        ],
        "",
        None,
    );
    assert_ne!(short_reason.code, 0);

    let long_reason = "Verified exact suite run pass after fixing root cause and re-running integration suite cleanly.";
    let unseeded = env.run(
        &[
            "hook",
            "Test-Completion-Check",
            "--resolve-incident",
            "0123456789",
            "--recovery-run-id",
            "run-42",
            "--project-root",
            &env.project.to_string_lossy(),
            "--reason",
            long_reason,
        ],
        "",
        None,
    );
    assert_eq!(unseeded.code, 1);
    assert!(unseeded.stderr.contains("bounded original group"));

    let audit_out = env.root.join("completion-audit.json");
    let audit = env.run(
        &[
            "hook",
            "Test-Completion-Check",
            "--audit-evidence",
            &audit_out.to_string_lossy(),
            "--project-root",
            &env.project.to_string_lossy(),
        ],
        "",
        None,
    );
    assert_eq!(audit.code, 0, "audit stderr: {}", audit.stderr);
    assert!(audit_out.is_file());
}

#[test]
fn test_run_guard_catches_bare_cargo_clean_and_allows_workspace_clean() {
    let env = IsolatedEnv::new();
    let bare_clean = json!({
        "session_id": "trg-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "cargo clean" }
    })
    .to_string();

    let deny_out = env.run(
        &["hook", "Test-Run-Guard", "--client", "claude"],
        &bare_clean,
        None,
    );
    assert_eq!(deny_out.code, 0);
    let parsed = deny_out.stdout_json().expect("json");
    assert_eq!(
        parsed["hookSpecificOutput"]["permissionDecision"].as_str(),
        Some("deny")
    );

    // Scoped `cargo clean --workspace` is NOT denied as bare clean.
    let scoped_clean = json!({
        "session_id": "trg-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "cargo clean --workspace --dry-run" }
    })
    .to_string();
    let allow_out = env.run(
        &["hook", "Test-Run-Guard", "--client", "claude"],
        &scoped_clean,
        None,
    );
    assert_eq!(allow_out.code, 0);
    assert_ne!(
        allow_out
            .stdout_json()
            .and_then(|v| v["hookSpecificOutput"]["permissionDecision"]
                .as_str()
                .map(str::to_owned)),
        Some("deny".to_owned())
    );

    // Also verify PostToolUse works cleanly.
    fs::write(env.project.join("dummy.txt"), "ok\n").expect("dummy");
    let post = json!({
        "session_id": "trg-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "echo ok" },
        "tool_response": { "stdout": "ok" }
    })
    .to_string();
    assert_eq!(
        env.run_with_env(
            &["hook", "Test-Run-Guard"],
            &post,
            None,
            &BTreeMap::from([("NHM_CLIENT", "codex")]),
        )
        .code,
        0
    );
}
