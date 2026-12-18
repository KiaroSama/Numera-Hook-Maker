use std::{fs, path::Path, process::Command};

use serde_json::json;

use crate::common::IsolatedEnv;

fn git(root: &Path, args: &[&str]) {
    let output = Command::new("git")
        .current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", root.join(".git/unused-global"))
        .args([
            "-c",
            "user.name=KiaroSama",
            "-c",
            "user.email=Kiaro.Sama.Dev@gmail.com",
            "-c",
            "commit.gpgsign=false",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn commit(root: &Path, path: &str, content: &str) {
    fs::write(root.join(path), content).unwrap();
    git(root, &["add", "--", path]);
    git(root, &["commit", "-m", path]);
}

fn local_repo(env: &IsolatedEnv) {
    let bare = env.root.join("fixture-remote.git");
    git(
        &env.root,
        &["init", "--bare", "-b", "main", bare.to_str().unwrap()],
    );
    git(&env.project, &["init", "-b", "main"]);
    commit(&env.project, "seed.txt", "seed\n");
    git(
        &env.project,
        &["remote", "add", "origin", bare.to_str().unwrap()],
    );
    git(&env.project, &["push", "-u", "origin", "main"]);
}

fn hook(env: &IsolatedEnv, event: &str, session: &str) -> String {
    let payload = json!({
        "session_id": session,
        "cwd": env.project,
        "hook_event_name": event,
        "stop_hook_active": false
    });
    let out = env.run(
        &["hook", "Git-Sync-Check", "--client", "claude"],
        &payload.to_string(),
        None,
    );
    assert_eq!(out.code, 0, "hook dispatch failed: {}", out.stderr);
    out.stdout
}

#[test]
fn git_sync_reports_local_divergence_and_keeps_remote_and_worktree_intact() {
    let env = IsolatedEnv::new();
    local_repo(&env);
    let sibling = env.root.join("remote-editor");
    let bare = env.root.join("fixture-remote.git");
    git(
        &env.root,
        &["clone", bare.to_str().unwrap(), sibling.to_str().unwrap()],
    );
    commit(&sibling, "remote.txt", "remote-only\n");
    git(&sibling, &["push", "origin", "main"]);
    commit(&env.project, "local.txt", "local-only\n");
    fs::write(env.project.join("draft.txt"), "untracked\n").unwrap();

    let status = hook(&env, "SessionStart", "status");
    for expected in [
        "1 uncommitted change(s)",
        "1 commit(s) BEHIND origin/main",
        "1 commit(s) AHEAD of origin/main",
    ] {
        assert!(status.contains(expected), "{expected}: {status}");
    }
    assert_eq!(
        fs::read_to_string(env.project.join("draft.txt")).unwrap(),
        "untracked\n"
    );
    assert!(!env.project.join("remote.txt").exists());
    assert!(!sibling.join("local.txt").exists());
}

#[test]
fn git_sync_stop_reports_new_worktree_changes_and_dedupes_within_session() {
    let env = IsolatedEnv::new();
    local_repo(&env);
    hook(&env, "SessionStart", "first");
    let side = env.root.join("task-worktree");
    git(
        &env.project,
        &["worktree", "add", "-b", "task", side.to_str().unwrap()],
    );
    commit(&side, "task.txt", "worktree-only\n");
    fs::write(side.join("draft.txt"), "in-progress\n").unwrap();

    let first = hook(&env, "Stop", "first");
    assert!(first.contains("Task-created worktree"), "{first}");
    assert!(first.contains("Task-created branch task"), "{first}");
    let duplicate = hook(&env, "Stop", "first");
    assert!(!duplicate.contains("Task-created worktree"), "{duplicate}");
    fs::write(env.project.join("local-draft.txt"), "new\n").unwrap();
    let changed = hook(&env, "Stop", "first");
    assert!(changed.contains("1 uncommitted change(s)"), "{changed}");
    assert!(changed.contains("Task-created worktree"), "{changed}");
    assert_eq!(
        fs::read_to_string(side.join("draft.txt")).unwrap(),
        "in-progress\n"
    );
}
