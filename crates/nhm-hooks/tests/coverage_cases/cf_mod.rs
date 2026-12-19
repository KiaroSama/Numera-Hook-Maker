use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::json;
use tempfile::TempDir;

use super::{execute, git_stdout, test_release_ready};
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};

fn git(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[test]
fn execute_is_silent_for_ineligible_events_clients_and_missing_wrangler() {
    let dir = TempDir::new().unwrap();
    let cwd = dir.path().to_string_lossy().into_owned();

    let non_stop = HookInput {
        hook_event_name: Some("PreToolUse".to_owned()),
        cwd: Some(cwd.clone()),
        ..Default::default()
    };
    assert_eq!(
        execute(&non_stop, Some(ClientId::Claude)).kind,
        HookResultKind::Silent
    );

    let no_client = HookInput {
        hook_event_name: Some("Stop".to_owned()),
        cwd: Some(cwd.clone()),
        ..Default::default()
    };
    assert_eq!(execute(&no_client, None).kind, HookResultKind::Silent);

    let no_dir = HookInput {
        hook_event_name: Some("Stop".to_owned()),
        cwd: Some(dir.path().join("missing").to_string_lossy().into_owned()),
        ..Default::default()
    };
    assert_eq!(
        execute(&no_dir, Some(ClientId::Claude)).kind,
        HookResultKind::Silent
    );

    let no_wrangler = HookInput {
        hook_event_name: Some("Stop".to_owned()),
        cwd: Some(cwd.clone()),
        ..Default::default()
    };
    assert_eq!(
        execute(&no_wrangler, Some(ClientId::Claude)).kind,
        HookResultKind::Silent
    );

    let stand_down = HookInput::from_value(json!({
        "hook_event_name": "Stop",
        "cwd": cwd,
        "stop_hook_active": true
    }))
    .unwrap();
    assert_eq!(
        execute(&stand_down, Some(ClientId::Claude)).kind,
        HookResultKind::Silent
    );

    // Wrangler present but not a git repo -> silent
    fs::write(dir.path().join("wrangler.toml"), "name = \"w\"\n").unwrap();
    assert_eq!(
        execute(&no_wrangler, Some(ClientId::Claude)).kind,
        HookResultKind::Silent
    );
}

#[test]
fn git_stdout_and_test_release_ready_enforce_clean_pushed_state() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().to_string_lossy().into_owned();
    assert!(git_stdout(&root, &["rev-parse", "HEAD"]).is_none());
    assert!(test_release_ready(&root, "sess").is_none());

    let origin = dir.path().join("origin.git");
    let work = dir.path().join("work");
    fs::create_dir_all(&origin).unwrap();
    fs::create_dir_all(&work).unwrap();
    git(&origin, &["init", "--bare", "-b", "main"]);
    git(&work, &["init", "-b", "main"]);
    git(
        &work,
        &["remote", "add", "origin", &origin.to_string_lossy()],
    );
    fs::write(work.join("wrangler.toml"), "name = \"worker\"\n").unwrap();
    git(&work, &["add", "wrangler.toml"]);
    git(
        &work,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-m",
            "init",
        ],
    );
    let work_str = work.to_string_lossy().into_owned();
    // No upstream yet -> None
    assert!(test_release_ready(&work_str, "sess").is_none());

    git(&work, &["push", "-u", "origin", "main"]);
    let sha = git(&work, &["rev-parse", "HEAD"]);
    assert_eq!(
        git_stdout(&work_str, &["rev-parse", "HEAD"])
            .unwrap()
            .trim(),
        sha
    );
    if !super::cleanup_evidence::test_cleanup_installed(&work_str) {
        assert_eq!(
            test_release_ready(&work_str, "sess").as_deref(),
            Some(sha.as_str())
        );
    } else {
        assert!(test_release_ready(&work_str, "sess").is_none());
    }

    // Dirty tree -> None
    fs::write(work.join("dirty.txt"), "x").unwrap();
    assert!(test_release_ready(&work_str, "sess").is_none());
    fs::remove_file(work.join("dirty.txt")).unwrap();

    // Local commit ahead of origin -> None
    fs::write(work.join("ahead.txt"), "y").unwrap();
    git(&work, &["add", "ahead.txt"]);
    git(
        &work,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-m",
            "ahead",
        ],
    );
    assert!(test_release_ready(&work_str, "sess").is_none());
}
