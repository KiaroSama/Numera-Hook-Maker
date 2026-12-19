use crate::common::{IsolatedEnv, init_git_repo};
use serde_json::json;
use std::fs;

#[test]
fn rules_and_synapse_checks_run_cleanly_on_user_prompt_and_stop() {
    let env = IsolatedEnv::new();
    let ups = json!({
        "session_id": "rul-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "UserPromptSubmit",
        "prompt": "Implement a new helper module in Rust."
    })
    .to_string();

    for hook in [
        "Rules-Check",
        "Synapse-Rules-Check",
        "Speckit-Check",
        "Skills-Check",
        "Feature-Request-Check",
    ] {
        let out = env.run(&["hook", hook, "--client", "claude"], &ups, None);
        assert_eq!(
            out.code, 0,
            "hook {hook} exited {}: {}",
            out.code, out.stderr
        );
    }

    // Create a `.specify/` spec layout and verify Speckit-Check handles it cleanly.
    fs::create_dir_all(env.project.join(".specify")).expect(".specify");
    fs::create_dir_all(env.project.join("specs").join("001-demo")).expect("specs");
    fs::write(
        env.project.join("specs").join("001-demo").join("spec.md"),
        "# Spec\n",
    )
    .expect("spec.md");
    let sp_out = env.run(&["hook", "Speckit-Check", "--client", "claude"], &ups, None);
    assert_eq!(sp_out.code, 0);
}

#[test]
fn feature_request_check_detects_project_changing_prompt() {
    let env = IsolatedEnv::new();
    let ups = json!({
        "session_id": "feat-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "UserPromptSubmit",
        "prompt": "Add a brand new OAuth login page with Stripe checkout and database migrations."
    })
    .to_string();

    let out = env.run(
        &["hook", "Feature-Request-Check", "--client", "claude"],
        &ups,
        None,
    );
    assert_eq!(out.code, 0);
}

#[test]
fn feature_request_advises_once_across_event_casing() {
    let env = IsolatedEnv::new();
    let run = |event: &str| {
        let input = json!({
            "session_id": "feature-event-casing",
            "cwd": env.project.to_string_lossy(),
            "hook_event_name": event,
            "prompt": "Add a new dashboard screen."
        })
        .to_string();
        env.run(
            &["hook", "Feature-Request-Check", "--client", "claude"],
            &input,
            None,
        )
    };

    let first = run("userpromptsubmit");
    assert_eq!(first.code, 0, "{}", first.stderr);
    let response: serde_json::Value = serde_json::from_str(&first.stdout)
        .unwrap_or_else(|err| panic!("Expected an advisory, got {:?}: {err}", first.stdout));
    let context = response["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap();
    assert!(context.starts_with("Feature-Request-Check: advisory feature intake;"));
    assert!(context.contains("grilling + domain-modeling first"));

    let duplicate = run("UserPromptSubmit");
    assert_eq!(duplicate.code, 0, "{}", duplicate.stderr);
    assert!(duplicate.stdout.trim().is_empty(), "{}", duplicate.stdout);
}

#[test]
fn dependency_version_dependabot_and_install_location_checks_succeed() {
    let env = IsolatedEnv::new();
    init_git_repo(&env.project);
    fs::write(
        env.project.join("Cargo.toml"),
        "[package]\nname = \"demo\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
    )
    .expect("cargo.toml");

    let stop = json!({
        "session_id": "dep-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "Stop",
        "stop_hook_active": false
    })
    .to_string();
    let pre = json!({
        "session_id": "dep-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Read",
        "tool_input": { "file_path": "Cargo.toml" }
    })
    .to_string();

    assert_eq!(
        env.run(
            &["hook", "Dependabot-Check", "--client", "claude"],
            &stop,
            None
        )
        .code,
        0
    );
    assert_eq!(
        env.run(
            &["hook", "Dependency-Version-Check", "--client", "claude"],
            &pre,
            None
        )
        .code,
        0
    );

    // Test Install-Location-Check warns/allows cleanly for cargo install or pip.
    let bash_pre = json!({
        "session_id": "inst-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "pip install --user requests" }
    })
    .to_string();
    let inst_out = env.run(
        &["hook", "Install-Location-Check", "--client", "claude"],
        &bash_pre,
        None,
    );
    assert_eq!(inst_out.code, 0);
}

fn speckit_bom_fixture(pointer_bom: &str, tasks_bom: &str) -> String {
    let env = IsolatedEnv::new();
    fs::create_dir_all(env.project.join(".specify")).unwrap();
    let pointer = json!({"feature_directory": "specs/chosen"});
    fs::write(
        env.project.join(".specify/feature.json"),
        format!("{pointer_bom}{pointer}"),
    )
    .unwrap();
    for feature in ["chosen", "recent"] {
        let path = env.project.join("specs").join(feature);
        fs::create_dir_all(&path).unwrap();
        fs::write(path.join("spec.md"), "# Fixture\n").unwrap();
        let body = if feature == "chosen" {
            format!("{tasks_bom}- [ ] First task\n")
        } else {
            "- [x] Done\n".to_owned()
        };
        let tasks_path = path.join("tasks.md");
        fs::write(&tasks_path, body).unwrap();
        let seconds = if feature == "chosen" { 1000 } else { 2000 };
        fs::OpenOptions::new()
            .write(true)
            .open(tasks_path)
            .unwrap()
            .set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(seconds))
            .unwrap();
    }
    let input = json!({
        "cwd": env.project,
        "hook_event_name": "SessionStart",
        "session_id": "spec-bom-fixture",
    });
    let out = env.run(
        &["hook", "Speckit-Check", "--client", "claude"],
        &input.to_string(),
        None,
    );
    assert_eq!(out.code, 0, "{}", out.stderr);
    out.stdout
}

#[test]
fn speckit_bom_pointer_preserves_selected_feature() {
    let report = speckit_bom_fixture("\u{feff}", "");
    assert!(report.contains("Active feature"), "{report}");
    assert!(report.contains("specs/chosen"), "{report}");
    assert!(report.contains("1 unchecked"), "{report}");
}

#[test]
fn speckit_bom_checklist_counts_first_unchecked_task() {
    let report = speckit_bom_fixture("", "\u{feff}");
    assert!(report.contains("Active feature"), "{report}");
    assert!(report.contains("specs/chosen"), "{report}");
    assert!(report.contains("1 unchecked"), "{report}");
}
