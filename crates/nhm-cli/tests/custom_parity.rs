use std::io::Write;
use std::process::{Command, Stdio};

fn packaged_fixture() -> (tempfile::TempDir, std::path::PathBuf) {
    let source = std::path::Path::new(env!("CARGO_BIN_EXE_numera-hook-maker"));
    // On Linux the packaged binary must resolve its own installation root while
    // running from another project. Hard-link it rather than briefly opening an
    // executable for writing: another concurrent fork can inherit the writable
    // descriptor before exec closes it, and trigger ETXTBSY in this fixture.
    #[cfg(target_os = "linux")]
    let dir = tempfile::tempdir_in(source.parent().unwrap()).unwrap();
    #[cfg(not(target_os = "linux"))]
    let dir = tempfile::tempdir().unwrap();
    let packaged = dir.path().join("bin");
    std::fs::create_dir(&packaged).unwrap();
    let bin = packaged.join(if cfg!(windows) {
        "Numera Hook Maker.exe"
    } else {
        "Numera Hook Maker"
    });
    #[cfg(target_os = "linux")]
    std::fs::hard_link(source, &bin).unwrap();
    #[cfg(not(target_os = "linux"))]
    std::fs::copy(source, &bin).unwrap();
    (dir, bin)
}

#[test]
fn wizard_created_context_note_can_be_installed_and_run() {
    let (dir, bin) = packaged_fixture();
    let root = dir.path();
    let project = root.join("project");
    std::fs::create_dir(&project).unwrap();
    let custom = root.join("state/custom-hooks");
    std::fs::create_dir_all(&custom).unwrap();
    std::fs::write(custom.join("my-note.json"), r#"{"schema":1,"name":"My Note","slug":"my-note","template":"Context note","recommendedEvents":["SessionStart","UserPromptSubmit"],"note":"Use Persian."}"#).unwrap();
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
    let (dir, bin) = packaged_fixture();
    let root = dir.path();
    let custom = root.join("state/custom-hooks");
    std::fs::create_dir_all(&custom).unwrap();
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
    let (dir, bin) = packaged_fixture();
    let root = dir.path();
    let project = root.join("custom target");
    std::fs::create_dir(&project).unwrap();
    let mut child = Command::new(&bin)
        .args(["wizard", "--tool-root"])
        .arg(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let input = format!(
        "1\n2\n1\nTeam note\nUse Persian.\nn\n1\n1\n38\n1\n2\n{}\ndone\ny\n0\n",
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

#[test]
fn batch_menu_restores_legacy_range_default_and_shared_confirmation_edit() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let first = root.join("first");
    let edited = root.join("edited");
    std::fs::create_dir(&first).unwrap();
    std::fs::create_dir(&edited).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_numera-hook-maker"))
        .args(["wizard", "--tool-root"])
        .arg(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let input = format!(
        "1\n1\n3-31\n0\n3,4\n\n2\n{}\ndone\n0\nundo\n{}\ndone\ny\n0\n",
        first.display(),
        edited.display()
    );
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let transcript = String::from_utf8(out.stdout).unwrap();
    let expected = concat!(
        "Configuring 29 hooks: Ai-Memory-Check, Ai-Memory-Load, Ci-Status-Check, ",
        "Dependabot-Check, Github-Baseline-Check, Git-Sync-Check, Feature-Request-Check, ",
        "Speckit-Check, Cbm-Read-Check, Cbm-Update-Check, Docs-Freshness-Check, ",
        "Graph-Read-Check, Graph-Update-Check, Large-File-Check, Mcp-Usage-Check, ",
        "Rules-Check, Skills-Check, Secrets-Check, Ignore-Rules-Check, ",
        "Dependency-Version-Check, Test-Temp-Cleanup, Test-Plan-Check, Test-Run-Guard, ",
        "Test-Completion-Check, Utf8-Encoding-Check, Synapse-Rules-Check, ",
        "Session-Summary-Check, Install-Location-Check, Writing-Voice-Check"
    );
    assert!(transcript.contains(expected));
    assert!(transcript.contains("Recommended events per hook / same client / projects"));
    assert!(transcript.contains("(one set of target answers)"));
    assert!(transcript.contains("Configure each hook separately"));
    assert!(transcript.contains("(ask per hook)"));
    assert_eq!(
        transcript.matches("How should they be configured?").count(),
        2
    );
    assert!(transcript.contains("back=0"));
    assert!(transcript.contains("quit=exit"));
    assert!(!first.join(".claude/settings.local.json").exists());
    assert!(!edited.join(".codex/hooks.json").exists());
    let settings: serde_json::Value =
        serde_json::from_slice(&std::fs::read(edited.join(".claude/settings.local.json")).unwrap())
            .unwrap();
    assert!(settings["hooks"]["Stop"].is_array());
    assert!(settings["hooks"]["SessionStart"].is_array());
    assert!(settings["hooks"]["UserPromptSubmit"].is_array());
}

#[test]
fn batch_menu_cancel_and_exit_leave_registrations_untouched() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let project = root.join("project");
    std::fs::create_dir(&project).unwrap();
    for input in [
        format!("1\n1\n3-31\n\n2\n{}\ndone\nn\n0\n", project.display()),
        "1\n1\n3-31\nexit\n".to_owned(),
    ] {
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
            .write_all(input.as_bytes())
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success());
        assert!(!project.join(".claude").exists());
        assert!(!project.join(".codex").exists());
        assert!(!project.join(".agents").exists());
        assert!(!project.join(".opencode").exists());
    }
}

#[test]
fn interactive_batch_supports_per_hook_events_clients_and_targets() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let first = root.join("first");
    let second = root.join("second");
    let edited = root.join("edited");
    std::fs::create_dir(&first).unwrap();
    std::fs::create_dir(&second).unwrap();
    std::fs::create_dir(&edited).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_numera-hook-maker"))
        .args(["wizard", "--tool-root"])
        .arg(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let input = format!(
        "1\n1\n3,4\n2\n3\n2\n{}\ndone\n5\nUserPromptSubmit\n3\n{}\ndone\n0\nundo\n{}\ndone\ny\n0\n",
        first.display(),
        second.display(),
        edited.display()
    );
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success());
    let first_doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(first.join(".claude/settings.local.json")).unwrap())
            .unwrap();
    let second_doc: serde_json::Value =
        serde_json::from_slice(&std::fs::read(edited.join(".codex/hooks.json")).unwrap()).unwrap();
    assert!(first_doc["hooks"]["SessionStart"].is_array());
    assert!(first_doc["hooks"]["Stop"].is_null());
    assert!(second_doc["hooks"]["UserPromptSubmit"].is_array());
    assert!(!first.join(".codex/hooks.json").exists());
    assert!(!second.join(".claude/settings.local.json").exists());
    assert!(!second.join(".codex/hooks.json").exists());
    assert!(!edited.join(".claude/settings.local.json").exists());
}

#[test]
fn sync_group_merges_overlaps_with_consent_and_preserves_disabled_routes() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let a = root.join("a");
    let b = root.join("b");
    let c = root.join("c");
    for d in [&a, &b, &c] {
        std::fs::create_dir(d).unwrap();
    }
    let config = root.join("sync-hooks.json");
    std::fs::write(&config, serde_json::json!({"version":2,"profiles":[{"id":"retained","name":"Earlier group","routes":[{"id":"old-disabled","enabled":false,"source":{"root":a},"destination":{"root":b}},{"id":"reverse","enabled":true,"source":{"root":b},"destination":{"root":a}}]}]}).to_string()).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_numera-hook-maker"))
        .args(["wizard", "--tool-root"])
        .arg(root)
        .arg("--config-path")
        .arg(&config)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let input = format!(
        "1\n1\n2\nExpanded\n{}\n{}\ndone\n2\ny\ny\n0\n",
        b.display(),
        c.display()
    );
    child
        .stdin
        .take()
        .unwrap()
        .write_all(input.as_bytes())
        .unwrap();
    assert!(child.wait_with_output().unwrap().status.success());
    let json: serde_json::Value = serde_json::from_slice(&std::fs::read(config).unwrap()).unwrap();
    let profiles = json["profiles"].as_array().unwrap();
    assert_eq!(profiles.len(), 1);
    assert_eq!(profiles[0]["id"], "retained");
    let routes = profiles[0]["routes"].as_array().unwrap();
    assert_eq!(routes.len(), 6);
    assert!(
        routes
            .iter()
            .any(|r| r["id"] == "old-disabled" && r["enabled"] == false)
    );
    assert!(c.join(".ai").is_dir());
}
