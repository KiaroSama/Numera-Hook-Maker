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

fn run_rules(env: &IsolatedEnv, client: &str, input: serde_json::Value) -> String {
    let output = env.run(
        &["hook", "Rules-Check", "--client", client],
        &input.to_string(),
        None,
    );
    assert_eq!(output.code, 0, "{}", output.stderr);
    output.stdout
}

#[test]
fn rules_inventory_reports_changes_and_selects_the_active_client_policy() {
    let env = IsolatedEnv::new();
    let rules = env.project.join(".claude/rules");
    let global_rules = env.home_dir.join(".claude/rules");
    fs::create_dir_all(&rules).unwrap();
    fs::create_dir_all(&global_rules).unwrap();
    fs::write(global_rules.join("readme-policy (1).md"), "# Old copy\n").unwrap();
    fs::write(rules.join("styles.md"), "# Style\n").unwrap();
    fs::write(rules.join("retired.md"), "# Retired\n").unwrap();
    fs::write(rules.join("ignored.txt"), "Not a rule\n").unwrap();
    let session_start = json!({
        "session_id": "rules-inventory",
        "cwd": env.project,
        "hook_event_name": "SessionStart"
    });
    let first = run_rules(&env, "claude", session_start.clone());
    assert!(first.contains("first check"), "{first}");
    assert!(first.contains("load ONLY skill-policy.md"), "{first}");
    assert!(first.contains("NOT canonical"), "{first}");
    assert!(first.contains("readme-policy (1).md"), "{first}");
    assert!(!first.contains("ignored.txt"), "{first}");
    assert!(!run_rules(&env, "claude", session_start.clone()).contains("RULES CHECK"));

    fs::write(rules.join("styles.md"), "# Updated style guide\n").unwrap();
    fs::write(rules.join("new.md"), "# Current\n").unwrap();
    fs::remove_file(rules.join("retired.md")).unwrap();
    let changed = run_rules(&env, "claude", session_start.clone());
    let report: serde_json::Value = serde_json::from_str(&changed).unwrap();
    let context = report["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .expect("rules inventory context");
    for (marker, file) in [
        ("NEW", "new.md"),
        ("CHANGED", "styles.md"),
        ("REMOVED", "retired.md"),
    ] {
        let expected = format!("- {marker}: ");
        assert!(
            context
                .lines()
                .any(|line| line.starts_with(&expected) && line.contains(file)),
            "{expected}{file}: {changed}",
        );
    }
    assert!(changed.contains("Route complete registry"), "{changed}");

    let codex_rules = env.project.join(".codex/rules");
    fs::create_dir_all(&codex_rules).unwrap();
    fs::write(codex_rules.join("codex-only.md"), "# Codex\n").unwrap();
    let codex = run_rules(&env, "codex", session_start);
    assert!(
        codex.contains("load ONLY skill-policy-codex-optimized.md"),
        "{codex}"
    );
    assert!(!codex.contains("readme-policy (1).md"), "{codex}");
}

#[test]
fn rules_language_and_bot_advice_repeats_only_for_new_context() {
    let env = IsolatedEnv::new();
    let rules = env.project.join(".claude/rules");
    fs::create_dir_all(&rules).unwrap();
    let policy = rules.join("global-architecture-rules.md");
    fs::write(&policy, "# Policy\n").unwrap();
    let run = |session| {
        run_rules(
            &env,
            "claude",
            json!({
                "session_id": session, "cwd": env.project,
                "hook_event_name": "UserPromptSubmit",
                "prompt": "Choose a language for the Telegram bot."
            }),
        )
    };
    let first = run("rules-reminders");
    assert!(first.contains("LANGUAGE: BEFORE selection"), "{first}");
    assert!(first.contains("TELEGRAM BOT:"), "{first}");
    let repeated = run("rules-reminders");
    assert!(!repeated.contains("LANGUAGE: BEFORE selection"));
    assert!(!repeated.contains("TELEGRAM BOT:"));
    fs::write(&policy, "# Revised language guidance\n").unwrap();
    let updated = run("rules-reminders");
    assert!(updated.contains("LANGUAGE: BEFORE selection"), "{updated}");
    assert!(!updated.contains("TELEGRAM BOT:"));
    let fresh = run("new-rules-session");
    assert!(fresh.contains("LANGUAGE: BEFORE selection"), "{fresh}");
    assert!(fresh.contains("TELEGRAM BOT:"), "{fresh}");
}

#[test]
fn rules_typescript_advice_distinguishes_source_from_generated_files() {
    let env = IsolatedEnv::new();
    let run = |file, session| {
        run_rules(
            &env,
            "claude",
            json!({
                "session_id": session, "cwd": env.project,
                "hook_event_name": "PreToolUse",
                "tool_name": "Write", "tool_input": {"file_path": file}
            }),
        )
    };
    const MARKER: &str = "TypeScript-First Development Policy";
    assert!(!run("src/main.js", "no-manifest").contains(MARKER));
    fs::write(env.project.join("package.json"), "{}\n").unwrap();
    for file in [
        "dist/render.js",
        "src/view.generated.js",
        "tool.config.js",
        "src/main.ts",
    ] {
        assert!(!run(file, "rules-ts").contains(MARKER), "{file}");
    }
    let report = run("src/main.js", "rules-ts");
    assert!(report.contains(MARKER), "{report}");
    assert!(!run("src/other.js", "rules-ts").contains(MARKER));
    assert!(run("src/other.js", "new-ts-session").contains(MARKER));
}

#[test]
fn rules_workflow_reminders_are_distinct_and_once_per_session() {
    let env = IsolatedEnv::new();
    let rules = env.project.join(".claude/rules");
    fs::create_dir_all(&rules).unwrap();
    fs::write(rules.join("guide.md"), "# Guide\n").unwrap();
    let run = |prompt, session| {
        run_rules(
            &env,
            "claude",
            json!({
                "session_id": session, "cwd": env.project,
                "hook_event_name": "UserPromptSubmit", "prompt": prompt,
            }),
        )
    };
    let debug = "::deep-debug Please investigate the incorrect heading.";
    let closure = "::final-closure Please finish the formatting review.";
    let first = run(debug, "rules-workflow");
    assert!(first.contains("DEEP DEBUG: BLOCKED"), "{first}");
    assert!(!first.contains("FINAL CLOSURE: BLOCKED"), "{first}");
    assert!(!run(debug, "rules-workflow").contains("DEEP DEBUG: BLOCKED"));
    let closing = run(closure, "rules-workflow");
    assert!(closing.contains("FINAL CLOSURE: BLOCKED"), "{closing}");
    assert!(!closing.contains("DEEP DEBUG: BLOCKED"), "{closing}");
    assert!(!run(closure, "rules-workflow").contains("FINAL CLOSURE: BLOCKED"));
    assert!(run(closure, "new-workflow-session").contains("FINAL CLOSURE: BLOCKED"));
}

#[test]
fn rules_read_only_closing_reports_missing_confirmation_without_blocking() {
    let env = IsolatedEnv::new();
    let rules = env.project.join(".claude/rules");
    fs::create_dir_all(&rules).unwrap();
    fs::write(rules.join("guide.md"), "# Guide\n").unwrap();
    let input = json!({
        "session_id": "rules-read-only",
        "cwd": env.project,
        "hook_event_name": "Stop",
        "stop_hook_active": false,
        "last_assistant_message": "I summarized the guide without making edits."
    });
    let text = run_rules(&env, "claude", input.clone());
    assert!(text.contains("no rule-compliance confirmation"), "{text}");
    assert!(text.contains("Rules applied:"), "{text}");
    let payload: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_ne!(payload["decision"], "block", "{payload}");
    assert!(!run_rules(&env, "claude", input).contains("no rule-compliance confirmation"));
}
