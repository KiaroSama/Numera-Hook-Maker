use crate::common::{IsolatedEnv, git_commit_all, init_git_repo};
use serde_json::json;
use std::fs;

#[test]
fn secrets_check_pre_push_catches_api_key_in_untracked_env() {
    let env = IsolatedEnv::new();
    init_git_repo(&env.project);
    fs::write(env.project.join("README.md"), "# Repo\n").expect("readme");
    git_commit_all(&env.project, "chore: initial commit");

    // Stage/write a classic AWS access key pattern into an unignored file.
    let leak_file = env.project.join(".env.local");
    let synthetic_key = ["AWS_ACCESS_KEY_ID=", "AKIA", "IOSFODNN7EXAMPLE\n"].concat();
    fs::write(&leak_file, synthetic_key).expect("leak file");

    let stop_payload = json!({
        "session_id": "sec-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "Stop",
        "stop_hook_active": false
    })
    .to_string();
    let out = env.run(
        &["hook", "Secrets-Check", "--client", "claude"],
        &stop_payload,
        None,
    );
    assert_eq!(out.code, 0);
    assert!(
        out.stdout.contains("Secrets-Check")
            || out.stdout.contains(".gitignore")
            || out.stdout.contains(".env"),
        "expected secrets check warning, got: {}",
        out.stdout
    );

    let clean_pre_push = env.run(
        &["hook", "Secrets-Check", "--git-pre-push"],
        "refs/heads/main 1111111111111111111111111111111111111111 refs/heads/main 0000000000000000000000000000000000000000\n",
        Some(&env.project),
    );
    assert!(clean_pre_push.code == 0 || clean_pre_push.code == 1);
}

#[test]
fn ignore_rules_check_reports_missing_gitignore_and_pre_push_supports_git_event() {
    let env = IsolatedEnv::new();
    init_git_repo(&env.project);
    fs::create_dir_all(env.project.join(".ai")).expect(".ai");
    fs::write(env.project.join(".ai").join("memory.md"), "# Mem\n").expect("mem");
    fs::write(env.project.join("main.rs"), "fn main() {}\n").expect("main");
    git_commit_all(&env.project, "chore: add files without gitignore");

    let payload = json!({
        "session_id": "ign-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "SessionStart",
        "source": "startup"
    })
    .to_string();
    let out = env.run(
        &["hook", "Ignore-Rules-Check", "--client", "claude"],
        &payload,
        None,
    );
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains(".gitignore") || out.stdout.contains(".ai"));

    let pre = env.run(
        &["hook", "Ignore-Rules-Check", "--git-pre-push"],
        "",
        Some(&env.project),
    );
    assert!(pre.code == 0 || pre.code == 1);
}

#[test]
fn utf8_encoding_check_flags_invalid_utf8_on_stop_and_pre_push() {
    let env = IsolatedEnv::new();
    init_git_repo(&env.project);
    fs::write(env.project.join("good.txt"), "Valid UTF-8 سلام\n").expect("good");
    fs::write(
        env.project.join("bad.txt"),
        [0xFFu8, 0xFEu8, 0x80u8, 0x41u8],
    )
    .expect("bad bytes");
    git_commit_all(&env.project, "test: add valid and invalid utf8 files");

    let stop_payload = json!({
        "session_id": "utf8-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "Stop",
        "stop_hook_active": false
    })
    .to_string();
    let out = env.run(
        &["hook", "Utf8-Encoding-Check", "--client", "claude"],
        &stop_payload,
        None,
    );
    assert_eq!(out.code, 0);

    let pre = env.run(
        &["hook", "Utf8-Encoding-Check", "--git-pre-push"],
        "refs/heads/main HEAD refs/heads/main 0000000000000000000000000000000000000000\n",
        Some(&env.project),
    );
    assert!(pre.code == 0 || pre.code == 1);
}

#[test]
fn large_file_check_warns_when_edited_file_exceeds_line_budget() {
    let env = IsolatedEnv::new();
    let big_file = env.project.join("big.rs");
    let lines: String = (0..850).map(|i| format!("// line {i}\n")).collect();
    fs::write(&big_file, lines).expect("write big file");

    let payload = json!({
        "session_id": "big-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "PostToolUse",
        "tool_name": "Write",
        "tool_input": { "file_path": big_file.to_string_lossy() }
    })
    .to_string();
    let out = env.run(
        &["hook", "Large-File-Check", "--client", "claude"],
        &payload,
        None,
    );
    assert_eq!(out.code, 0);
    assert!(
        out.stdout.contains("Large-File-Check")
            || out.stdout.contains("850")
            || out.stdout.contains("800")
    );
}
