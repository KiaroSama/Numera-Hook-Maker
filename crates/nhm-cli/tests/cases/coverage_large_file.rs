use crate::common::{IsolatedEnv, NhlOutput};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;

fn run(env: &IsolatedEnv, event: &str) -> NhlOutput {
    let extra = BTreeMap::from([("HOOKMAKER_ROOT", env.tool_root.to_str().expect("tool root"))]);
    env.run_with_env(
        &["hook", "Large-File-Check", "--client", "claude"],
        &json!({
            "session_id": "size-fixture",
            "cwd": env.project,
            "hook_event_name": event,
            "stop_hook_active": false
        })
        .to_string(),
        None,
        &extra,
    )
}

fn config(env: &IsolatedEnv, contents: &str) {
    let directory = env.tool_root.join("hooks/Large-File-Check");
    fs::create_dir_all(&directory).expect("config directory");
    fs::write(directory.join(".env"), contents).expect("fixture config");
}

fn source(env: &IsolatedEnv, path: &str, lines: usize) {
    let path = env.project.join(path);
    fs::create_dir_all(path.parent().expect("parent")).expect("source directory");
    fs::write(path, "fn example() {}\n".repeat(lines)).expect("fixture source");
}

#[test]
fn existing_oversized_sources_are_reported_but_repeat_is_rate_limited() {
    let env = IsolatedEnv::new();
    config(&env, "LINE_THRESHOLD=120\nCOOLDOWN_MINUTES=60\n");
    source(&env, "legacy.rs", 121);
    source(&env, "notes.txt", 200);
    source(&env, "node_modules/dependency.rs", 200);
    let first = run(&env, "Stop");
    assert_eq!(first.code, 0, "{}", first.stderr);
    assert!(
        first.stdout.contains("legacy.rs (121 lines)"),
        "{}",
        first.stdout
    );
    assert!(!first.stdout.contains("notes.txt"));
    assert!(!first.stdout.contains("dependency.rs"));
    let repeated = run(&env, "Stop");
    assert_eq!(repeated.code, 0, "{}", repeated.stderr);
    assert!(
        !repeated.stdout.contains("legacy.rs"),
        "{}",
        repeated.stdout
    );
}

#[test]
fn baseline_distinguishes_task_growth_from_pre_existing_overflow() {
    let env = IsolatedEnv::new();
    config(&env, "LINE_THRESHOLD=120\n");
    source(&env, "growing.rs", 120);
    source(&env, "legacy.rs", 121);
    let start = run(&env, "SessionStart");
    assert_eq!(start.code, 0, "{}", start.stderr);
    assert!(
        start.stdout.contains("HARD CEILING 120 lines/source file"),
        "{}",
        start.stdout
    );
    source(&env, "growing.rs", 122);
    let stop = run(&env, "Stop");
    assert_eq!(stop.code, 0, "{}", stop.stderr);
    assert!(
        stop.stdout
            .contains("growing.rs (122 lines now, 120 at session start)"),
        "{}",
        stop.stdout
    );
    assert!(!stop.stdout.contains("legacy.rs"), "{}", stop.stdout);
}

#[test]
fn bounded_scan_reports_incomplete_without_raising_a_false_overflow() {
    let env = IsolatedEnv::new();
    config(
        &env,
        "LINE_THRESHOLD=120\nMAX_DIRECTORIES=1\nEXTENSIONS=rs\n",
    );
    source(&env, "visible.rs", 5);
    source(&env, "deeper/unseen.rs", 140);
    let stop = run(&env, "Stop");
    assert_eq!(stop.code, 0, "{}", stop.stderr);
    assert!(stop.stdout.contains("INCOMPLETE scan"), "{}", stop.stdout);
    assert!(
        stop.stdout.contains("directory ceiling 1 reached"),
        "{}",
        stop.stdout
    );
    assert!(!stop.stdout.contains("unseen.rs"), "{}", stop.stdout);
}

#[test]
fn oversized_source_is_reported_as_incomplete() {
    let env = IsolatedEnv::new();
    config(&env, "LINE_THRESHOLD=120\nEXTENSIONS=rs\n");
    fs::write(
        env.project.join("oversize.rs"),
        vec![b'a'; 3 * 1024 * 1024 + 1],
    )
    .unwrap();
    fs::write(
        env.project.join("excluded.bin"),
        vec![b'a'; 3 * 1024 * 1024 + 1],
    )
    .unwrap();
    let output = run(&env, "Stop");
    assert_eq!(output.code, 0, "{}", output.stderr);
    assert!(output.stdout.contains("INCOMPLETE scan"));
    assert!(output.stdout.contains("source byte ceiling"));
    assert!(!output.stdout.contains("excluded.bin"));
}

#[test]
fn reminder_preserves_signed_margin_for_supported_thresholds() {
    for (threshold, expected) in [(Some(50), -50), (Some(99), -1), (Some(100), 0), (None, 700)] {
        let env = IsolatedEnv::new();
        let settings = threshold.map_or_else(String::new, |n| format!("LINE_THRESHOLD={n}\n"));
        config(&env, &settings);
        let ceiling = threshold.unwrap_or(800);
        for event in ["SessionStart", "UserPromptSubmit"] {
            let output = run(&env, event);
            assert_eq!(
                output.code, 0,
                "threshold {ceiling}, {event}: {}",
                output.stderr
            );
            let response = output.stdout_json().expect("hook reminder JSON");
            let context = response["hookSpecificOutput"]["additionalContext"]
                .as_str()
                .expect("hook reminder");
            assert!(
                context.contains(&format!("HARD CEILING {ceiling} lines/source file")),
                "{context}"
            );
            assert!(
                context.contains(&format!(">={expected} lines CLOSED")),
                "{context}"
            );
        }
    }
}

#[test]
fn stop_observes_the_configured_low_ceiling() {
    let env = IsolatedEnv::new();
    config(&env, "LINE_THRESHOLD=50\n");
    source(&env, "example.rs", 50);

    let start = run(&env, "SessionStart");
    assert_eq!(start.code, 0, "{}", start.stderr);
    let at_ceiling = run(&env, "Stop");
    assert_eq!(at_ceiling.code, 0, "{}", at_ceiling.stderr);
    assert!(at_ceiling.stdout.trim().is_empty(), "{}", at_ceiling.stdout);

    source(&env, "example.rs", 51);
    let above_ceiling = run(&env, "Stop");
    assert_eq!(above_ceiling.code, 0, "{}", above_ceiling.stderr);
    let response = above_ceiling.stdout_json().expect("hook warning JSON");
    let warning = response["systemMessage"].as_str().expect("stop warning");
    assert!(
        warning.contains("example.rs (51 lines now, 50 at session start)"),
        "{warning}"
    );
}
