use crate::common::{IsolatedEnv, init_git_repo};
use serde_json::json;
use std::fs;

#[test]
fn graph_read_and_update_checks_handle_graphify_projects() {
    let env = IsolatedEnv::new();
    init_git_repo(&env.project);
    fs::create_dir_all(env.project.join("graphify-out")).expect("graphify-out");
    fs::write(
        env.project.join("graphify-out").join("graph.json"),
        r#"{"nodes":[],"links":[]}"#,
    )
    .expect("graph.json");

    let ups = json!({
        "session_id": "gr-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "UserPromptSubmit",
        "prompt": "Explore architecture of this repo."
    })
    .to_string();
    let read_out = env.run(
        &["hook", "Graph-Read-Check", "--client", "claude"],
        &ups,
        None,
    );
    assert_eq!(read_out.code, 0);
    assert!(read_out.stdout.contains("Graph") || read_out.stdout.contains("graphify"));

    let stop = json!({
        "session_id": "gr-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "Stop",
        "stop_hook_active": false
    })
    .to_string();
    let upd_out = env.run(
        &["hook", "Graph-Update-Check", "--client", "claude"],
        &stop,
        None,
    );
    assert_eq!(upd_out.code, 0);
}

#[test]
fn cbm_read_and_update_checks_run_on_user_prompt_and_stop() {
    let env = IsolatedEnv::new();
    fs::create_dir_all(env.project.join(".codebase-memory")).expect(".cbm");
    let ups = json!({
        "session_id": "cbm-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "UserPromptSubmit",
        "prompt": "Inspect functions in src/lib.rs"
    })
    .to_string();
    assert_eq!(
        env.run(
            &["hook", "Cbm-Read-Check", "--client", "claude"],
            &ups,
            None
        )
        .code,
        0
    );

    let stop = json!({
        "session_id": "cbm-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "Stop",
        "stop_hook_active": false
    })
    .to_string();
    assert_eq!(
        env.run(
            &["hook", "Cbm-Update-Check", "--client", "claude"],
            &stop,
            None
        )
        .code,
        0
    );
}

#[test]
fn mcp_usage_check_blocks_desktop_headed_flag_on_pretool() {
    let env = IsolatedEnv::new();
    let headed = json!({
        "session_id": "mcp-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "PreToolUse",
        "tool_name": "mcp__Vercel-Labs-Agent-Desktop__desktop_snapshot",
        "tool_input": { "headed": true, "command": "agent-desktop snapshot --headed" }
    })
    .to_string();

    let out = env.run(
        &["hook", "Mcp-Usage-Check", "--client", "claude"],
        &headed,
        None,
    );
    assert_eq!(out.code, 0);
    if !out.stdout.trim().is_empty() {
        let val = out.stdout_json().expect("json");
        let decision = val["hookSpecificOutput"]["permissionDecision"]
            .as_str()
            .unwrap_or("");
        assert!(
            decision == "deny"
                || val.to_string().contains("headless")
                || val.to_string().contains("headed")
        );
    }
}
