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
