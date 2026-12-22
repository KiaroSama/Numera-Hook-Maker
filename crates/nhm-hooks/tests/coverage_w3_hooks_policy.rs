use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_hooks::dependency_version_check;
use nhm_hooks::git_sync_check;
use nhm_hooks::rules_check;
use nhm_hooks::speckit_check;
use nhm_hooks::test_plan_check;
use nhm_protocol::client::{ClientId, HookInput};
use serde_json::json;
use tempfile::tempdir;

fn git(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_repo(dir: &Path) {
    git(dir, &["init", "-b", "main"]);
    git(dir, &["config", "user.name", "Tester"]);
    git(dir, &["config", "user.email", "tester@example.com"]);
}

fn run_isolated(test_name: &str, sentinel: &str, root: &Path) {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(sentinel, root)
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("LOCALAPPDATA", root.join("localdata"))
        .env("APPDATA", root.join("appdata"))
        .env("XDG_DATA_HOME", root.join("xdgdata"))
        .env("HOOKMAKER_STATE_DIR", root.join("state"))
        .env("HOOKMAKER_ROOT", root.join("hmroot"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn git_sync_deps_rules_speckit_and_test_plan_exercise_real_fixtures() {
    const CHILD: &str = "NHM_W3_HOOKS_POL";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        let bare = root.join("remote.git");
        let repo = root.join("repo");
        fs::create_dir_all(&bare).unwrap();
        fs::create_dir_all(&repo).unwrap();
        git(&bare, &["init", "--bare", "-b", "main"]);
        init_repo(&repo);
        fs::write(repo.join("README.md"), "# Demo\n").unwrap();
        fs::write(repo.join("Cargo.toml"), "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n[dependencies]\nserde = \"1.0\"\n").unwrap();
        fs::write(
            repo.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.100.1\"\n",
        )
        .unwrap();
        fs::write(
            repo.join("pyproject.toml"),
            "[project]\nname = \"demo\"\nrequires-python = \">=3.10\"\n",
        )
        .unwrap();
        fs::write(
            repo.join("package.json"),
            r#"{"name":"demo","engines":{"node":">=16"},"dependencies":{"lodash":"*"}}"#,
        )
        .unwrap();
        fs::create_dir_all(repo.join(".ai")).unwrap();
        fs::write(
            repo.join(".ai/memory.md"),
            "# Memory\n- Active goal: test\n",
        )
        .unwrap();
        fs::write(repo.join("AGENTS.md"), "# Agents\nRules pointer.\n").unwrap();
        fs::create_dir_all(repo.join(".specify")).unwrap();
        fs::write(
            repo.join(".specify/feature.json"),
            r#"{"feature":"001-demo"}"#,
        )
        .unwrap();
        fs::create_dir_all(repo.join("specs/001-demo")).unwrap();
        fs::write(
            repo.join("specs/001-demo/spec.md"),
            "# Spec\nFeature spec.\n",
        )
        .unwrap();
        fs::write(
            repo.join("specs/001-demo/plan.md"),
            "# Plan\nDesign plan.\n",
        )
        .unwrap();
        fs::write(
            repo.join("specs/001-demo/tasks.md"),
            "# Tasks\n- [x] T001 done\n- [ ] T002 open\n",
        )
        .unwrap();
        git(&repo, &["add", "."]);
        git(&repo, &["commit", "-m", "init"]);
        git(&repo, &["remote", "add", "origin", bare.to_str().unwrap()]);
        git(&repo, &["push", "-u", "origin", "main"]);

        // Make repo ahead of origin with dirty tracked file.
        fs::write(repo.join("extra.txt"), "untracked\n").unwrap();
        git(&repo, &["add", "extra.txt"]);
        git(&repo, &["commit", "-m", "ahead"]);
        fs::write(repo.join("README.md"), "# Demo edited\n").unwrap();

        let cwd = repo.to_string_lossy().into_owned();
        let events = [
            HookInput {
                hook_event_name: Some("SessionStart".into()),
                cwd: Some(cwd.clone()),
                session_id: Some("w3-pol-ss".into()),
                ..Default::default()
            },
            HookInput {
                hook_event_name: Some("Stop".into()),
                cwd: Some(cwd.clone()),
                session_id: Some("w3-pol-stop".into()),
                ..Default::default()
            },
            HookInput {
                hook_event_name: Some("PreToolUse".into()),
                cwd: Some(cwd.clone()),
                session_id: Some("w3-pol-pre".into()),
                tool_name: Some("Edit".into()),
                tool_input: Some(
                    json!({"file_path": repo.join("README.md"), "old_string": "a", "new_string": "b"}),
                ),
                ..Default::default()
            },
            HookInput {
                hook_event_name: Some("PostToolUse".into()),
                cwd: Some(cwd.clone()),
                session_id: Some("w3-pol-post".into()),
                tool_name: Some("Bash".into()),
                tool_input: Some(json!({"command": "git status"})),
                ..Default::default()
            },
        ];

        for inp in &events {
            let _ = git_sync_check::execute(inp, Some(ClientId::Claude));
            let _ = dependency_version_check::execute(inp, Some(ClientId::Claude));
            let _ = rules_check::execute(inp, Some(ClientId::Claude));
            let _ = speckit_check::execute(inp, Some(ClientId::Claude));
            let _ = test_plan_check::execute(inp, Some(ClientId::Claude));
        }

        // Detached HEAD + branch switch exercises additional git_sync_check branches.
        let sha = git(&repo, &["rev-parse", "HEAD"]);
        git(&repo, &["checkout", "--detach", &sha]);
        let _ = git_sync_check::execute(&events[1], Some(ClientId::Codex));
        git(&repo, &["checkout", "main"]);

        // Test-Plan-Check with Bash test command & prompt mentioning tests.
        let tp_prompt = HookInput {
            hook_event_name: Some("UserPromptSubmit".into()),
            cwd: Some(cwd.clone()),
            session_id: Some("w3-pol-tp".into()),
            prompt: Some("write tests and achieve CI coverage: >85%".into()),
            ..Default::default()
        };
        let _ = test_plan_check::execute(&tp_prompt, Some(ClientId::Claude));
        let tp_pre = HookInput {
            hook_event_name: Some("PreToolUse".into()),
            cwd: Some(cwd.clone()),
            session_id: Some("w3-pol-tp".into()),
            tool_name: Some("Bash".into()),
            tool_input: Some(json!({"command": "pytest -q --maxfail=1"})),
            ..Default::default()
        };
        let _ = test_plan_check::execute(&tp_pre, Some(ClientId::Claude));

        // Dependency-Version-Check with Bash cargo/pip install command.
        let dep_bash = HookInput {
            hook_event_name: Some("PreToolUse".into()),
            cwd: Some(cwd),
            session_id: Some("w3-pol-dep".into()),
            tool_name: Some("Bash".into()),
            tool_input: Some(json!({"command": "cargo add serde@1.0 && pip install requests"})),
            ..Default::default()
        };
        let _ = dependency_version_check::execute(&dep_bash, Some(ClientId::Claude));
        return;
    }
    let dir = tempdir().unwrap();
    run_isolated(
        "git_sync_deps_rules_speckit_and_test_plan_exercise_real_fixtures",
        CHILD,
        dir.path(),
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
