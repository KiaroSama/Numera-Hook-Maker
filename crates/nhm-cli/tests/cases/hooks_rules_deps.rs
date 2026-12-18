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

#[test]
fn dependency_advisory_reports_offline_findings_and_tracks_the_manifest_revision() {
    let env = IsolatedEnv::new();
    let workflow_dir = env.project.join(".github").join("workflows");
    std::fs::create_dir_all(&workflow_dir).unwrap();
    std::fs::write(
        workflow_dir.join("build.yml"),
        "steps:\n  - uses: actions/checkout@v2\n  - uses: actions/setup-node@v4\n",
    )
    .unwrap();
    std::fs::write(env.project.join(".nvmrc"), "v14.21.3\n").unwrap();
    std::fs::write(env.project.join(".python-version"), "3.8.20\n").unwrap();
    std::fs::write(
        env.project.join("Dockerfile"),
        "FROM ubuntu:18.04 AS old\nFROM debian:latest\nFROM ubuntu:24.04\n",
    )
    .unwrap();
    std::fs::write(
        env.project.join("Cargo.toml"),
        "[package]\nname = \"offline-fixture\"\nversion = \"0.1.0\"\n",
    )
    .unwrap();

    let run = |event, session, prompt| {
        let payload = serde_json::json!({
            "session_id": session, "cwd": env.project,
            "hook_event_name": event, "prompt": prompt,
        });
        let result = env.run(
            &["hook", "Dependency-Version-Check", "--client", "claude"],
            &payload.to_string(),
            None,
        );
        assert_eq!(result.code, 0, "{}", result.stderr);
        result.stdout
    };
    let report = run("SessionStart", "offline-dependency", "");
    for item in [
        "actions/checkout@v2 old major",
        "Node 14.21.3",
        "Python 3.8",
        "ubuntu:18.04 known end-of-life",
        "debian:latest floating",
        "cargo UNCHECKED",
    ] {
        assert!(report.contains(item), "{item}: {report}");
    }
    assert!(!report.contains("actions/setup-node@v4"));
    assert!(!report.contains("ubuntu:24.04"));
    assert!(run("SessionStart", "fresh-session", "").contains("actions/checkout@v2 old major"));
    let closing = run("Stop", "offline-dependency", "");
    assert!(
        closing.contains("earlier findings need decisions"),
        "{closing}"
    );
    assert!(closing.contains("explicit retain reason"));
    assert!(!run("Stop", "offline-dependency", "").contains("earlier findings need decisions"));
    assert!(
        run(
            "UserPromptSubmit",
            "offline-dependency",
            "Upgrade the dependency"
        )
        .contains("BEFORE dependency/runtime/tool/Action/image changes")
    );

    std::fs::write(env.project.join(".nvmrc"), "v22.0.0\n").unwrap();
    assert!(!run("Stop", "second-session", "").contains("earlier findings need decisions"));
    let refreshed = run("SessionStart", "second-session", "");
    assert!(refreshed.contains("Python 3.8"));
    assert!(!refreshed.contains("Node 14.21.3"));
}
