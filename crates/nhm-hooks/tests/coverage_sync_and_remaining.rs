use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_hooks::{
    ai_memory_check, ai_memory_load, cbm_read_check, cbm_update_check,
    cross_project_sync::{self, acknowledge_review},
    feature_request_check, graph_read_check, graph_update_check,
};
use nhm_protocol::client::{ClientId, HookInput, HookResultKind, deliver_hook_result};
use serde_json::{Value, json};
use tempfile::tempdir;

fn run_isolated(test_name: &str, env_var: &str, root: &Path) {
    let status = Command::new(env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(env_var, root)
        .env("NHM_CLIENT", "claude")
        .env("CLAUDE_PROJECT_DIR", root)
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("LOCALAPPDATA", root)
        .env("HOOKMAKER_ROOT", root)
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "{test_name} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr)
    );
}

fn write_hook_env(root: &Path, hook_name: &str, body: &str) {
    let path = root.join("hooks").join(hook_name).join(".env");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
}

fn write_jsonl(path: &Path, lines: &[Value]) {
    let mut text = String::new();
    for line in lines {
        text.push_str(&line.to_string());
        text.push('\n');
    }
    fs::write(path, text).unwrap();
}

fn prompt_line(text: &str) -> Value {
    json!({
        "type": "user",
        "message": { "role": "user", "content": text }
    })
}

fn tool_use_line(name: &str, input: Value) -> Value {
    json!({
        "type": "assistant",
        "message": {
            "role": "assistant",
            "content": [{ "type": "tool_use", "name": name, "input": input }]
        }
    })
}

#[test]
fn cross_project_sync_execute_and_acknowledge_review_lifecycle() {
    const CHILD: &str = "NHM_COV_SYNC_ROOT";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);
        let src = root_path.join("source");
        let dst = root_path.join("dest");
        fs::create_dir_all(src.join(".ai")).unwrap();
        fs::create_dir_all(dst.join(".ai")).unwrap();
        fs::write(src.join(".ai").join("LESSON.md"), "# Shared lesson\n").unwrap();

        let cfg_path = root_path.join("sync-hooks.json");
        assert!(
            acknowledge_review(dst.to_str().unwrap(), "", "notes", Some(&cfg_path), "fp").is_err()
        );
        assert_eq!(
            acknowledge_review(dst.to_str().unwrap(), "p", "r", Some(&cfg_path), "fp").unwrap(),
            ""
        );

        let cfg = json!({
            "defaults": {
                "events": ["SessionStart"],
                "includeExtensions": [".md"],
                "rescanMinutes": 0,
                "runBudgetSeconds": 30
            },
            "profiles": [{
                "id": "demo",
                "routes": [{
                    "id": "notes",
                    "source": { "root": src, "directory": ".ai" },
                    "destination": { "root": dst, "directory": ".ai" },
                    "initialSyncMode": "review"
                }]
            }]
        });
        fs::write(&cfg_path, cfg.to_string()).unwrap();

        let start = HookInput {
            hook_event_name: Some("SessionStart".to_owned()),
            cwd: Some(dst.to_str().unwrap().to_owned()),
            session_id: Some("sync-s1".to_owned()),
            ..HookInput::default()
        };
        let out = cross_project_sync::execute(&start, Some(ClientId::Claude));
        assert_eq!(out.kind, HookResultKind::Context);
        let msg = &out.message;
        assert!(msg.contains("LESSON.md"), "{msg}");

        // Same session with unchanged quick fingerprint stays silent.
        let dup = cross_project_sync::execute(&start, Some(ClientId::Claude));
        assert_eq!(dup.kind, HookResultKind::Silent);

        // Extract review fingerprint from pending state and acknowledge it.
        let (state_path, _) = cross_project_sync::route_state::get_state_paths(
            dst.join(".ai").to_str().unwrap(),
            "demo",
            "notes",
            src.to_str().unwrap(),
        );
        let state_doc: Value =
            serde_json::from_str(&fs::read_to_string(&state_path).unwrap()).unwrap();
        let review_fp = state_doc["pending"]["reviewFingerprint"]
            .as_str()
            .unwrap()
            .to_owned();
        assert!(
            acknowledge_review(
                dst.to_str().unwrap(),
                "demo",
                "notes",
                Some(&cfg_path),
                "wrong"
            )
            .is_err()
        );
        let ack = acknowledge_review(
            dst.to_str().unwrap(),
            "demo",
            "notes",
            Some(&cfg_path),
            &review_fp,
        )
        .unwrap();
        assert_eq!(ack, "Review acknowledged.");

        // Missing event is silent.
        assert_eq!(
            cross_project_sync::execute(&HookInput::default(), Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        return;
    }

    let root = tempdir().unwrap();
    run_isolated(
        "cross_project_sync_execute_and_acknowledge_review_lifecycle",
        CHILD,
        root.path(),
    );
}

#[test]
fn regression_sync_cost() {
    use cross_project_sync::route_state::get_state_paths;
    use cross_project_sync::sync_paths::{get_eligible_files, get_scan_stamp_path};
    let temp = tempdir().unwrap();
    let first = temp.path().join("a-source");
    let second = temp.path().join("b-source");
    let destination = temp.path().join("destination");
    for root in [&first, &second, &destination] {
        fs::create_dir_all(root.join(".ai")).unwrap();
    }
    for i in 0..24 {
        fs::write(first.join(".ai").join(format!("note-{i}.md")), "# note").unwrap();
    }
    fs::write(first.join(".ai/skip-this.md"), "excluded").unwrap();
    fs::write(second.join(".ai/second.md"), "# second").unwrap();
    let patterns = vec!["skip*.md".to_owned()];
    let eligible = get_eligible_files(
        first.to_str().unwrap(),
        first.join(".ai").to_str().unwrap(),
        &[".md".into()],
        &patterns,
        128,
    )
    .unwrap();
    assert_eq!(eligible.len(), 24);
    assert!(eligible.iter().all(|file| !file.path.starts_with("skip")));

    let config_path = temp.path().join("sync.json");
    fs::write(&config_path, json!({"defaults":{"rescanMinutes":0,"events":["SessionStart"],"excludePatterns":patterns},"profiles":[{"id":"profile","routes":[
        {"id":"first","source":{"root":first},"destination":{"root":destination}},
        {"id":"second","source":{"root":second},"destination":{"root":destination}}
    ]}]}).to_string()).unwrap();
    let mut input = HookInput {
        hook_event_name: Some("SessionStart".into()),
        cwd: Some(destination.to_string_lossy().into_owned()),
        session_id: Some("first-session".into()),
        ..HookInput::default()
    };
    let first_out = cross_project_sync::execute_binding(
        &input,
        Some(ClientId::Claude),
        Some(&config_path),
        "profile",
        "",
    );
    assert_eq!(first_out.kind, HookResultKind::Context);
    assert!(first_out.message.contains("note-0.md"));
    assert!(!first_out.message.contains("second.md"));
    let (second_state, _) = get_state_paths(
        destination.join(".ai").to_str().unwrap(),
        "profile",
        "second",
        second.to_str().unwrap(),
    );
    assert!(!Path::new(&second_state).exists());
    assert!(!Path::new(&get_scan_stamp_path(&second_state).unwrap()).exists());
    input.session_id = Some("second-session".into());
    let next = cross_project_sync::execute_binding(
        &input,
        Some(ClientId::Claude),
        Some(&config_path),
        "profile",
        "",
    );
    assert!(next.message.contains("second.md"), "{}", next.message);
    assert!(Path::new(&second_state).is_file());
}

#[test]
fn ai_memory_load_check_and_feature_request_work_end_to_end() {
    const CHILD: &str = "NHM_COV_MEM_FEAT_ROOT";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);
        let proj = root_path.join("proj");
        let ai_dir = proj.join(".ai");
        fs::create_dir_all(&ai_dir).unwrap();
        let init = Command::new("git")
            .arg("-C")
            .arg(&proj)
            .args(["init", "-b", "main"])
            .output()
            .unwrap();
        assert!(init.status.success());
        fs::write(proj.join("work.txt"), "latest work\n").unwrap();
        let cwd = proj.to_str().unwrap();

        // Ai-Memory-Check blocks when .ai/ exists without memory.md and work exists.
        let stop_mem = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("mem-1".to_owned()),
            ..HookInput::default()
        };
        let mc_out = ai_memory_check::execute(&stop_mem, Some(ClientId::Claude));
        assert_eq!(mc_out.kind, HookResultKind::Advisory);
        assert!(mc_out.message.contains("memory.md missing"));
        // Cooldown suppresses immediate repeat.
        assert_eq!(
            ai_memory_check::execute(&stop_mem, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Ai-Memory-Load loads memory.md with BOM stripped, truncates, dedups, and handles ::deep-debug.
        write_hook_env(root_path, "Ai-Memory-Load", "MAX_CHARS=20\n");
        fs::write(
            ai_dir.join("memory.md"),
            "\u{FEFF}# Router\nLong body text beyond twenty characters",
        )
        .unwrap();
        fs::write(ai_dir.join("LESSON.md"), "# Lesson\n").unwrap();
        let load_in = HookInput {
            hook_event_name: Some("SessionStart".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("mem-1".to_owned()),
            ..HookInput::default()
        };
        let l1 = ai_memory_load::execute(&load_in, Some(ClientId::Claude));
        assert_eq!(l1.kind, HookResultKind::Context);
        let l1_msg = &l1.message;
        assert!(l1_msg.contains("truncated at 20 chars"));
        assert!(l1_msg.contains("LESSON.md"));
        assert_eq!(
            ai_memory_load::execute(&load_in, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // ::deep-debug note emits once per session.
        let dd_in = HookInput {
            hook_event_name: Some("UserPromptSubmit".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("mem-dd".to_owned()),
            prompt: Some("Please run ::deep-debug on this parser".to_owned()),
            ..HookInput::default()
        };
        let dd_out = ai_memory_load::execute(&dd_in, Some(ClientId::Claude));
        assert_eq!(dd_out.kind, HookResultKind::Context);
        assert!(dd_out.message.contains("::deep-debug:"));
        assert_eq!(
            ai_memory_load::execute(&dd_in, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Invalid UTF-8 triggers safe diagnostic without raw bytes.
        fs::write(ai_dir.join("memory.md"), [0xFFu8, 0xFE, 0x00]).unwrap();
        let bad = ai_memory_load::execute(&load_in, Some(ClientId::Claude));
        assert!(bad.message.contains("invalid UTF-8"));

        // Feature-Request-Check advises on UserPromptSubmit and blocks Stop without grilling/domain-modeling.
        let feat_ups = HookInput {
            hook_event_name: Some("UserPromptSubmit".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("fr-1".to_owned()),
            prompt: Some("Please add a new export feature for reports".to_owned()),
            ..HookInput::default()
        };
        let fu = feature_request_check::execute(&feat_ups, Some(ClientId::Claude));
        assert_eq!(fu.kind, HookResultKind::Context);
        assert!(
            deliver_hook_result(&fu, Some(&feat_ups), |_| Ok(()))
                .unwrap()
                .emitted
        );
        assert_eq!(
            feature_request_check::execute(&feat_ups, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        let t_miss = root_path.join("fr-miss.jsonl");
        write_jsonl(
            &t_miss,
            &[
                prompt_line("Please add a new export feature for reports"),
                tool_use_line("Skill", json!({"skill": "grilling"})),
            ],
        );
        let feat_stop = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("fr-2".to_owned()),
            transcript_path: Some(t_miss.to_str().unwrap().to_owned()),
            ..HookInput::default()
        };
        let fs_out = feature_request_check::execute(&feat_stop, Some(ClientId::Claude));
        assert_eq!(fs_out.kind, HookResultKind::Advisory);
        assert!(fs_out.message.contains("\"domain-modeling\""));

        let t_ok = root_path.join("fr-ok.jsonl");
        write_jsonl(
            &t_ok,
            &[
                prompt_line("Please add a new export feature for reports"),
                tool_use_line("Skill", json!({"skill": "grilling"})),
                tool_use_line("Skill", json!({"skill": "domain-modeling"})),
            ],
        );
        let feat_ok = HookInput {
            transcript_path: Some(t_ok.to_str().unwrap().to_owned()),
            session_id: Some("fr-3".to_owned()),
            ..feat_stop
        };
        assert_eq!(
            feature_request_check::execute(&feat_ok, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        return;
    }

    let root = tempdir().unwrap();
    run_isolated(
        "ai_memory_load_check_and_feature_request_work_end_to_end",
        CHILD,
        root.path(),
    );
}

#[test]
fn graph_and_cbm_checks_cover_read_update_and_structural_refresh() {
    const CHILD: &str = "NHM_COV_GRAPH_CBM_ROOT";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);
        let proj = root_path.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let cwd = proj.to_str().unwrap();

        // CBM hooks stay silent on non-applicable events / absent install.
        let non_app = HookInput {
            hook_event_name: Some("PreToolUse".to_owned()),
            cwd: Some(cwd.to_owned()),
            ..HookInput::default()
        };
        assert_eq!(
            cbm_read_check::execute(&non_app, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        assert_eq!(
            cbm_update_check::execute(&non_app, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        assert_eq!(
            graph_read_check::execute(&non_app, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        assert_eq!(
            graph_update_check::execute(&non_app, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Graph-Read-Check silent on SessionStart when graph absent.
        let g_start = HookInput {
            hook_event_name: Some("SessionStart".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("gr-1".to_owned()),
            ..HookInput::default()
        };
        assert_eq!(
            graph_read_check::execute(&g_start, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // UserPromptSubmit structural prompt without graph emits advisory once.
        let g_ups = HookInput {
            hook_event_name: Some("UserPromptSubmit".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("gr-1".to_owned()),
            prompt: Some("Explain the architecture and call graph of this repository".to_owned()),
            ..HookInput::default()
        };
        let gu1 = graph_read_check::execute(&g_ups, Some(ClientId::Claude));
        assert_eq!(gu1.kind, HookResultKind::Context);
        assert!(gu1.message.contains("graph.json absent"));
        assert!(
            deliver_hook_result(&gu1, Some(&g_ups), |_| Err(std::io::Error::other(
                "broken pipe"
            )))
            .is_err()
        );
        assert_eq!(
            graph_read_check::execute(&g_ups, Some(ClientId::Claude)).kind,
            HookResultKind::Context
        );
        assert!(
            deliver_hook_result(&gu1, Some(&g_ups), |_| Ok(()))
                .unwrap()
                .emitted
        );
        assert_eq!(
            graph_read_check::execute(&g_ups, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Create graph.json and ignored .ai markdown; SessionStart notes missing markdown.
        let g_dir = proj.join("graphify-out");
        fs::create_dir_all(&g_dir).unwrap();
        fs::write(g_dir.join("graph.json"), "{}").unwrap();
        fs::create_dir_all(proj.join(".ai")).unwrap();
        fs::write(proj.join(".ai").join("memory.md"), "# router\n").unwrap();
        let gs2 = graph_read_check::execute(&g_start, Some(ClientId::Claude));
        assert_eq!(gs2.kind, HookResultKind::Context);
        assert!(gs2.message.contains("Missing ignored Markdown"));

        // Transcript satisfying graph read keeps UserPromptSubmit silent.
        let t_graph = root_path.join("t-graph.jsonl");
        write_jsonl(
            &t_graph,
            &[tool_use_line(
                "mcp__Graphify-mcp__query_graph",
                json!({"query": "arch"}),
            )],
        );
        let g_ups_ok = HookInput {
            transcript_path: Some(t_graph.to_str().unwrap().to_owned()),
            session_id: Some("gr-2".to_owned()),
            ..g_ups
        };
        assert_eq!(
            graph_read_check::execute(&g_ups_ok, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Graph-Update-Check blocks when 3+ files edited with no graphify update.
        let t_stale = root_path.join("t-gupdate.jsonl");
        write_jsonl(
            &t_stale,
            &[
                prompt_line("Refactor the hook dispatch modules cleanly"),
                tool_use_line("Write", json!({"file_path": "src/a.rs"})),
                tool_use_line("Write", json!({"file_path": "src/b.rs"})),
                tool_use_line("Write", json!({"file_path": "src/c.rs"})),
            ],
        );
        let g_stop = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("gu-1".to_owned()),
            transcript_path: Some(t_stale.to_str().unwrap().to_owned()),
            last_assistant_message: Some(json!("Done refactoring.")),
            has_last_assistant_message: true,
            ..HookInput::default()
        };
        let go = graph_update_check::execute(&g_stop, Some(ClientId::Claude));
        assert_eq!(go.kind, HookResultKind::Block);
        assert!(go.message.contains("GRAPH UPDATE CHECK"));
        return;
    }

    let root = tempdir().unwrap();
    run_isolated(
        "graph_and_cbm_checks_cover_read_update_and_structural_refresh",
        CHILD,
        root.path(),
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
