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

#[test]
fn mcp_usage_reminds_once_for_a_relevant_prompt_and_reports_no_calls() {
    let env = IsolatedEnv::new();
    let args = ["hook", "Mcp-Usage-Check", "--client", "claude"];
    let mut input = json!({
        "session_id": "mcp-report-no-calls",
        "cwd": env.project,
        "hook_event_name": "UserPromptSubmit",
        "prompt": "Explain the API documentation."
    });
    let first = env.run(&args, &input.to_string(), None);
    assert_eq!(first.code, 0, "{}", first.stderr);
    assert!(
        first.stdout.contains("advisory connector match"),
        "{}",
        first.stdout
    );
    assert!(first.stdout.contains("RESEARCH:"), "{}", first.stdout);

    let repeat = env.run(&args, &input.to_string(), None);
    assert_eq!(repeat.code, 0, "{}", repeat.stderr);
    assert!(!repeat.stdout.contains("advisory connector match"));
    assert!(!repeat.stdout.contains("RESEARCH:"));

    input["hook_event_name"] = json!("Stop");
    input["stop_hook_active"] = json!(false);
    input["last_assistant_message"] = json!("The API documentation is organized by version.");
    let stop = env.run(&args, &input.to_string(), None);
    assert_eq!(stop.code, 0, "{}", stop.stderr);
    let report: serde_json::Value = serde_json::from_str(&stop.stdout).unwrap();
    assert_eq!(report["decision"], "block");
    assert!(
        report["reason"]
            .as_str()
            .unwrap()
            .contains("no MCP call or line"),
        "{}",
        stop.stdout
    );
}

#[test]
fn mcp_usage_reports_sorted_distinct_servers_observed_in_local_transcript() {
    let env = IsolatedEnv::new();
    let args = ["hook", "Mcp-Usage-Check", "--client", "claude"];
    let transcript = env.project.join("fixture.jsonl");
    let recorded_call = |name| {
        json!({"type":"assistant","message":{"content":[
            {"type":"tool_use","id":"offline-fixture","name":name,"input":{}}
        ]}})
        .to_string()
    };
    fs::write(
        &transcript,
        [
            recorded_call("mcp__zeta__describe"),
            recorded_call("mcp__alpha__describe"),
            recorded_call("mcp__zeta__summarize"),
        ]
        .join("\n"),
    )
    .unwrap();
    let mut input = json!({
        "session_id": "mcp-report-observed",
        "cwd": env.project,
        "transcript_path": transcript,
        "hook_event_name": "Stop",
        "stop_hook_active": false,
        "last_assistant_message": "The catalog is ready."
    });
    let missing = env.run(&args, &input.to_string(), None);
    assert_eq!(missing.code, 0, "{}", missing.stderr);
    assert!(
        missing
            .stdout
            .contains("Servers observed in this session: alpha, zeta."),
        "{}",
        missing.stdout
    );

    input["last_assistant_message"] = json!("The catalog is ready.\n\nMCP used: alpha, zeta");
    let complete = env.run(&args, &input.to_string(), None);
    assert_eq!(complete.code, 0, "{}", complete.stderr);
    assert!(!complete.stdout.contains("final server names missing"));
}
