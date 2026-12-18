use std::io::Write;
use std::process::{Command, Stdio};

#[test]
fn wizard_created_context_note_can_be_installed_and_run() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let project = root.join("project");
    std::fs::create_dir(&project).unwrap();
    let custom = root.join("state/custom-hooks");
    std::fs::create_dir_all(&custom).unwrap();
    std::fs::write(custom.join("my-note.json"), r#"{"schema":1,"name":"My Note","slug":"my-note","template":"Context note","recommendedEvents":["SessionStart","UserPromptSubmit"],"note":"Use Persian."}"#).unwrap();
    std::fs::create_dir(root.join("bin")).unwrap();
    let bin = root.join("bin").join(if cfg!(windows) {
        "Numera Hook Maker.exe"
    } else {
        "Numera Hook Maker"
    });
    std::fs::copy(env!("CARGO_BIN_EXE_numera-hook-maker"), &bin).unwrap();
    let status = Command::new(&bin)
        .args([
            "install",
            "--hook",
            "custom-my-note",
            "--clients",
            "claude",
            "--target-project",
        ])
        .arg(&project)
        .arg("--tool-root")
        .arg(root)
        .status()
        .unwrap();
    assert!(
        status.success(),
        "descriptor must install through the public command"
    );
    let settings = std::fs::read_to_string(project.join(".claude/settings.local.json")).unwrap();
    assert!(settings.contains("custom-my-note"));
    let mut child = Command::new(&bin)
        .current_dir(&project)
        .args(["hook", "custom-my-note", "--client", "claude"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(br#"{"hook_event_name":"SessionStart"}"#)
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    assert!(String::from_utf8_lossy(&out.stdout).contains("Use Persian."));
}

fn run_event(
    bin: &std::path::Path,
    root: &std::path::Path,
    name: &str,
    body: serde_json::Value,
) -> std::process::Output {
    let mut child = Command::new(bin)
        .current_dir(root)
        .args(["hook", name, "--client", "claude"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(body.to_string().as_bytes())
        .unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn declarative_templates_preserve_guard_log_and_silence_behavior() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let custom = root.join("state/custom-hooks");
    std::fs::create_dir_all(&custom).unwrap();
    let packaged = root.join("bin");
    std::fs::create_dir(&packaged).unwrap();
    let bin = packaged.join(if cfg!(windows) {
        "Numera Hook Maker.exe"
    } else {
        "Numera Hook Maker"
    });
    std::fs::copy(env!("CARGO_BIN_EXE_numera-hook-maker"), &bin).unwrap();
    for (slug, template, note) in [
        ("guard", "Prompt guard", "api key,a.b"),
        ("logger", "Tool logger", ""),
        ("skeleton", "Empty skeleton", ""),
    ] {
        std::fs::write(
            custom.join(format!("{slug}.json")),
            serde_json::json!({"schema":1,"slug":slug,"template":template,"note":note}).to_string(),
        )
        .unwrap();
    }
    let input =
        |prompt| serde_json::json!({"hook_event_name":"UserPromptSubmit","user_prompt":prompt});
    for _ in 0..2 {
        let out = run_event(&bin, root, "custom-guard", input("A.B"));
        let response: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(response["decision"], "block");
        assert_eq!(response["reason"], "Prompt contains a forbidden word: a.b");
    }
    assert!(
        run_event(&bin, root, "custom-guard", input("A0B"))
            .stdout
            .is_empty()
    );
    assert!(
        run_event(&bin, root, "custom-skeleton", input("A.B"))
            .stdout
            .is_empty()
    );
    let out = run_event(
        &bin,
        root,
        "custom-logger",
        serde_json::json!({"hook_event_name":"PreToolUse","tool_name":"read","cwd":"/repo","tool_input":{"pass":"secret-value"}}),
    );
    assert!(out.status.success());
    assert!(out.stdout.is_empty());
    let log = std::fs::read_to_string(custom.join("logger.log")).unwrap();
    assert!(log.contains("read"));
    assert!(log.contains("/repo"));
    assert!(!log.contains("secret-value"));
    assert!(
        !run_event(&bin, root, "custom-../outside", input("A.B"))
            .status
            .success()
    );
}

#[test]
fn config_install_uses_legacy_env_targets_clients_and_events() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let project = root.join("project with spaces");
    std::fs::create_dir(&project).unwrap();
    let source = root.join("hooks/Ai-Memory-Check");
    std::fs::create_dir_all(&source).unwrap();
    std::fs::write(
        source.join(".env"),
        format!(
            "EVENTS=SessionStart\nCLIENTS=Claude\nTARGET_PROJECTS=\"{}\"\n",
            project.display()
        ),
    )
    .unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_numera-hook-maker"))
        .args(["wizard", "--tool-root"])
        .arg(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"1\n3\n1\ny\n0\n")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let settings = std::fs::read_to_string(project.join(".claude/settings.local.json")).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&settings).unwrap();
    assert!(doc["hooks"]["SessionStart"].is_array());
    assert!(doc["hooks"]["Stop"].is_null());
    assert!(!project.join(".codex/hooks.json").exists());
}

#[test]
fn wizard_keeps_saved_custom_rows_after_fixed_management_numbers() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let project = root.join("custom target");
    let bin_folder = root.join("bin");
    std::fs::create_dir(&project).unwrap();
    std::fs::create_dir(&bin_folder).unwrap();
    let bin = bin_folder.join(if cfg!(windows) {
        "Numera Hook Maker.exe"
    } else {
        "Numera Hook Maker"
    });
    std::fs::copy(env!("CARGO_BIN_EXE_numera-hook-maker"), &bin).unwrap();
    let mut child = Command::new(&bin)
        .args(["wizard", "--tool-root"])
        .arg(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let input = format!(
        "1\n2\n1\nTeam note\nUse Persian.\nn\n1\n1\n38\n2\n{}\ndone\n0\n",
        project.display()
    );
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    assert!(root.join("state/custom-hooks/team-note.json").is_file());
    let settings = std::fs::read_to_string(project.join(".claude/settings.local.json")).unwrap();
    assert!(settings.contains("custom-team-note"));
}
