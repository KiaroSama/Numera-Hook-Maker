use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use nhm_hooks::mcp_usage_check;
use nhm_hooks::rules_check;
use nhm_hooks::session_summary_check;
use nhm_hooks::session_summary_check::generation_schema::get_generation_readiness;
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use nhm_protocol::client_override::push_hook_client_override;
use nhm_protocol::stop_ledger::{get_stop_project_key, register_stop_block_ledger};
use nhm_protocol::task_identity::register_user_task_boundary;
use serde_json::json;
use tempfile::tempdir;

fn run_child(test_name: &str, sentinel: &str, root: &Path) {
    let out = Command::new(env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(sentinel, root)
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("LOCALAPPDATA", root.join("localdata"))
        .env("APPDATA", root.join("appdata"))
        .env("XDG_DATA_HOME", root.join("xdgdata"))
        .env_remove("CLAUDE_PROJECT_DIR")
        .env("HOOKMAKER_ROOT", root.join("tool"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn state_dir_from_root(root: &Path) -> PathBuf {
    root.join("localdata").join("HookMaker").join("state")
}

fn write_transcript(path: &Path, lines: &[String]) {
    fs::write(path, format!("{}\n", lines.join("\n"))).unwrap();
}

#[test]
fn w6_rules_check_unread_apk_ts_missing_and_research() {
    const CHILD: &str = "NHM_W6_RULES_CHECK";
    if let Some(sb) = child_root::resolve(CHILD) {
        let _client = push_hook_client_override(Some(ClientId::Claude));
        let root = PathBuf::from(sb);
        let proj = root.join("proj");
        let proj_rules = proj.join(".claude").join("rules");
        let source_rules = root.join("source_rules");
        fs::create_dir_all(&proj_rules).unwrap();
        fs::create_dir_all(&source_rules).unwrap();
        fs::write(proj.join("package.json"), r#"{"name":"demo"}"#).unwrap();
        fs::write(proj.join("app.js"), "export const v = 1;\n").unwrap();
        fs::write(proj_rules.join("loaded.md"), "# Loaded rule\n").unwrap();
        fs::write(source_rules.join("global-demo-rules.md"), "# Unread rule\n").unwrap();

        let env_path = root.join("tool/hooks/Rules-Check/.env");
        fs::create_dir_all(env_path.parent().unwrap()).unwrap();
        let src_dir_str = source_rules.to_string_lossy();
        let proj_str = proj.to_string_lossy().into_owned();
        let js_str = proj.join("app.js").to_string_lossy().into_owned();

        // 1. Unread claimed rule + unverified APK delivery note + TS-First advice (advisory).
        fs::write(
            &env_path,
            format!("RULES_SOURCE_DIR={src_dir_str}\nRULES_CONFIRMATION_ENFORCEMENT=advisory\n"),
        )
        .unwrap();
        let tx1 = root.join("tx1.jsonl");
        write_transcript(
            &tx1,
            &[
                json!({"type":"user","message":{"content":"Update app.js and build app.apk"}})
                    .to_string(),
                json!({"type":"assistant","message":{"content":[
                    {"type":"tool_use","id":"w1","name":"Write","input":{"file_path": js_str}},
                    {"type":"text","text":"Delivered patched and signed app.apk ready to install.\nRules applied: global-demo-rules.md"}
                ]}}).to_string(),
            ],
        );
        let inp1 = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(proj_str.clone()),
            session_id: Some("w6-r-unread".to_owned()),
            transcript_path: Some(tx1.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let out1 = rules_check::execute(&inp1, Some(ClientId::Claude));
        assert_eq!(out1.kind, HookResultKind::Advisory);
        assert!(
            out1.message.contains("global-demo-rules.md"),
            "msg={}",
            out1.message
        );
        assert!(out1.message.contains("SHA-256"), "msg={}", out1.message);
        assert!(
            out1.message.contains("TypeScript-First"),
            "msg={}",
            out1.message
        );

        // 2. Claimed rule IS loaded, so unread is empty; unverified APK note triggers advisory.
        let tx2 = root.join("tx2.jsonl");
        write_transcript(
            &tx2,
            &[
                json!({"type":"user","message":{"content":"Package app.apk"}}).to_string(),
                json!({"type":"assistant","message":{"content":[
                    {"type":"text","text":"Delivered patched and signed app.apk ready to install.\nRules applied: loaded.md"}
                ]}}).to_string(),
            ],
        );
        let inp2 = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(proj_str.clone()),
            session_id: Some("w6-r-apk".to_owned()),
            transcript_path: Some(tx2.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let out2 = rules_check::execute(&inp2, Some(ClientId::Claude));
        assert_eq!(out2.kind, HookResultKind::Advisory);
        assert!(out2.message.contains("SHA-256"), "msg={}", out2.message);

        // 3. Edit evidence with missing "Rules applied:" in advisory mode.
        let tx3 = root.join("tx3.jsonl");
        write_transcript(
            &tx3,
            &[
                json!({"type":"user","message":{"content":"Edit app.js"}}).to_string(),
                json!({"type":"assistant","message":{"content":[
                    {"type":"tool_use","id":"e1","name":"Edit","input":{"file_path": js_str}},
                    {"type":"text","text":"Updated app.js."}
                ]}})
                .to_string(),
            ],
        );
        let inp3 = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(proj_str.clone()),
            session_id: Some("w6-r-edit-adv".to_owned()),
            transcript_path: Some(tx3.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let out3 = rules_check::execute(&inp3, Some(ClientId::Claude));
        assert_eq!(out3.kind, HookResultKind::Advisory);
        assert!(
            out3.message
                .contains("files edited; final governing rules missing"),
            "msg={}",
            out3.message
        );

        // 4. Edit evidence with missing "Rules applied:" in block mode, then duplicate silence.
        fs::write(
            &env_path,
            format!("RULES_SOURCE_DIR={src_dir_str}\nRULES_CONFIRMATION_ENFORCEMENT=block\n"),
        )
        .unwrap();
        let inp4 = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(proj_str.clone()),
            session_id: Some("w6-r-edit-blk".to_owned()),
            transcript_path: Some(tx3.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let out4_first = rules_check::execute(&inp4, Some(ClientId::Claude));
        assert_eq!(out4_first.kind, HookResultKind::Block);
        assert!(
            out4_first
                .message
                .contains("files edited; final governing rules missing"),
            "msg={}",
            out4_first.message
        );
        let out4_second = rules_check::execute(&inp4, Some(ClientId::Claude));
        assert_eq!(out4_second.kind, HookResultKind::Silent);

        // 5. No-edit session with missing closing declaration.
        let tx5 = root.join("tx5.jsonl");
        write_transcript(
            &tx5,
            &[
                json!({"type":"user","message":{"content":"Explain app.js"}}).to_string(),
                json!({"type":"assistant","message":{"content":[
                    {"type":"text","text":"It exports the constant v."}
                ]}})
                .to_string(),
            ],
        );
        let inp5 = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(proj_str.clone()),
            session_id: Some("w6-r-noedit".to_owned()),
            transcript_path: Some(tx5.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let out5 = rules_check::execute(&inp5, Some(ClientId::Claude));
        assert_eq!(out5.kind, HookResultKind::Advisory);
        assert!(
            out5.message
                .contains("no rule-compliance confirmation found"),
            "msg={}",
            out5.message
        );

        // 6. UserPromptSubmit with explicit ::deep-research trigger emits and deduplicates.
        let inp6 = HookInput {
            hook_event_name: Some("UserPromptSubmit".to_owned()),
            cwd: Some(proj_str),
            session_id: Some("w6-r-research".to_owned()),
            prompt: Some("::deep-research compare SQLite WAL vs rollback journal".to_owned()),
            ..Default::default()
        };
        let out6_first = rules_check::execute(&inp6, Some(ClientId::Claude));
        assert_eq!(out6_first.kind, HookResultKind::Context);
        assert!(
            out6_first.message.contains("::deep-research:"),
            "msg={}",
            out6_first.message
        );
        let out6_second = rules_check::execute(&inp6, Some(ClientId::Claude));
        assert!(
            !out6_second.message.contains("::deep-research:"),
            "msg={}",
            out6_second.message
        );
        return;
    }
    let dir = tempdir().unwrap();
    run_child(
        "w6_rules_check_unread_apk_ts_missing_and_research",
        CHILD,
        dir.path(),
    );
}

#[test]
fn w6_mcp_usage_check_research_legacy_optout_block_and_advisory() {
    const CHILD: &str = "NHM_W6_MCP_USAGE";
    if let Some(sb) = child_root::resolve(CHILD) {
        let _client = push_hook_client_override(Some(ClientId::Claude));
        let root = PathBuf::from(sb);
        let proj = root.join("proj");
        let sdir = state_dir_from_root(&root);
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&sdir).unwrap();
        let proj_str = proj.to_string_lossy().into_owned();
        let project_key = nhm_protocol::stop_ledger::get_ascii_folded_local_project_key(&proj_str);
        let trigger_file = sdir.join(format!("McpUsageCheck-trigger-claude-{project_key}.json"));
        let env_path = root.join("tool/hooks/Mcp-Usage-Check/.env");
        fs::create_dir_all(env_path.parent().unwrap()).unwrap();

        // 1. UserPromptSubmit: non-relevant prompt that IS project-changing -> research reminder.
        let inp_ups = HookInput {
            hook_event_name: Some("UserPromptSubmit".to_owned()),
            cwd: Some(proj_str.clone()),
            session_id: Some("w6-m-res".to_owned()),
            prompt: Some("fix the local counter bug in src/main.rs".to_owned()),
            ..Default::default()
        };
        let out_ups = mcp_usage_check::execute(&inp_ups, Some(ClientId::Claude));
        assert_eq!(out_ups.kind, HookResultKind::Context);
        assert!(
            out_ups.message.contains("RESEARCH: substantive task"),
            "msg={}",
            out_ups.message
        );

        // 2. Legacy v1 trigger file + rust-anything opt-out in MCP used line -> Silent.
        fs::write(
            &trigger_file,
            json!({"sessionId": "w6-m-ra", "triggers": "rust-anything"}).to_string(),
        )
        .unwrap();
        let tx_ra = root.join("tx_ra.jsonl");
        write_transcript(
            &tx_ra,
            &[
                json!({"type":"user","message":{"content":"Should we rewrite this to Rust?"}})
                    .to_string(),
                json!({"type":"assistant","message":{"content":[
                    {"type":"text","text":"No rewrite needed.\nMCP used: Context7 (rust-anything: none - pure docs change)"}
                ]}})
                .to_string(),
            ],
        );
        let inp_ra = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(proj_str.clone()),
            session_id: Some("w6-m-ra".to_owned()),
            transcript_path: Some(tx_ra.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let out_ra = mcp_usage_check::execute(&inp_ra, Some(ClientId::Claude));
        assert_eq!(out_ra.kind, HookResultKind::Silent);

        // 3. MCP tool call in transcript without "MCP used:" line (advisory mode).
        fs::write(&env_path, "MCP_SUMMARY_ENFORCEMENT=advisory\n").unwrap();
        fs::write(
            &trigger_file,
            json!({"schema": 2, "sessions": {}}).to_string(),
        )
        .unwrap();
        let tx_mcp = root.join("tx_mcp.jsonl");
        write_transcript(
            &tx_mcp,
            &[
                json!({"type":"user","message":{"content":"Ping demo server"}}).to_string(),
                json!({"type":"assistant","message":{"content":[
                    {"type":"tool_use","id":"m1","name":"mcp__demo_srv__ping","input":{}},
                    {"type":"text","text":"Ping succeeded."}
                ]}})
                .to_string(),
            ],
        );
        let inp_adv = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(proj_str.clone()),
            session_id: Some("w6-m-adv".to_owned()),
            transcript_path: Some(tx_mcp.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let out_adv = mcp_usage_check::execute(&inp_adv, Some(ClientId::Claude));
        assert_eq!(out_adv.kind, HookResultKind::Advisory);
        assert!(
            out_adv.message.contains("demo_srv"),
            "msg={}",
            out_adv.message
        );

        // 4. MCP tool call in transcript without "MCP used:" line (block mode).
        fs::write(&env_path, "MCP_SUMMARY_ENFORCEMENT=block\n").unwrap();
        let inp_blk = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(proj_str.clone()),
            session_id: Some("w6-m-blk".to_owned()),
            transcript_path: Some(tx_mcp.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let out_blk = mcp_usage_check::execute(&inp_blk, Some(ClientId::Claude));
        assert_eq!(out_blk.kind, HookResultKind::Block);
        assert!(
            out_blk.message.contains("demo_srv"),
            "msg={}",
            out_blk.message
        );

        // 5. Remaining trigger key with no MCP call and no summary line -> Block.
        fs::write(
            &trigger_file,
            json!({
                "schema": 2,
                "sessions": {
                    "w6-m-trig": { "triggers": "demo-trigger", "promptHash": "abc" }
                }
            })
            .to_string(),
        )
        .unwrap();
        let tx_plain = root.join("tx_plain.jsonl");
        write_transcript(
            &tx_plain,
            &[
                json!({"type":"user","message":{"content":"Check docs"}}).to_string(),
                json!({"type":"assistant","message":{"content":[
                    {"type":"text","text":"Checked locally."}
                ]}})
                .to_string(),
            ],
        );
        let inp_trig = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(proj_str.clone()),
            session_id: Some("w6-m-trig".to_owned()),
            transcript_path: Some(tx_plain.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let out_trig = mcp_usage_check::execute(&inp_trig, Some(ClientId::Claude));
        assert_eq!(out_trig.kind, HookResultKind::Block);
        assert!(
            out_trig.message.contains("demo-trigger"),
            "msg={}",
            out_trig.message
        );

        // 6. Session marked relevant with no triggers, no calls, no summary -> Advisory.
        let inp_rel_ups = HookInput {
            hook_event_name: Some("UserPromptSubmit".to_owned()),
            cwd: Some(proj_str.clone()),
            session_id: Some("w6-m-rel".to_owned()),
            prompt: Some("check the API documentation".to_owned()),
            ..Default::default()
        };
        let out_rel_ups = mcp_usage_check::execute(&inp_rel_ups, Some(ClientId::Claude));
        assert_eq!(out_rel_ups.kind, HookResultKind::Context);
        let delivered =
            nhm_protocol::client::deliver_hook_result(&out_rel_ups, Some(&inp_rel_ups), |_| Ok(()))
                .unwrap();
        assert!(delivered.emitted);
        fs::write(
            &trigger_file,
            json!({
                "schema": 2,
                "sessions": { "w6-m-rel": { "triggers": "", "promptHash": "xyz" } }
            })
            .to_string(),
        )
        .unwrap();
        let inp_rel_stop = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(proj_str),
            session_id: Some("w6-m-rel".to_owned()),
            transcript_path: Some(tx_plain.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let out_rel_stop = mcp_usage_check::execute(&inp_rel_stop, Some(ClientId::Claude));
        assert_eq!(out_rel_stop.kind, HookResultKind::Advisory);
        assert!(
            out_rel_stop
                .message
                .contains("MCP task; no connected tool called."),
            "msg={}",
            out_rel_stop.message
        );
        return;
    }
    let dir = tempdir().unwrap();
    run_child(
        "w6_mcp_usage_check_research_legacy_optout_block_and_advisory",
        CHILD,
        dir.path(),
    );
}

#[test]
fn w6_session_summary_persian_cooldown_compact_resume_blocked_and_failure() {
    const CHILD: &str = "NHM_W6_SESSION_SUMMARY";
    if let Some(sb) = child_root::resolve(CHILD) {
        let _client = push_hook_client_override(Some(ClientId::Claude));
        let root = PathBuf::from(sb);
        let proj = root.join("proj");
        let sdir = state_dir_from_root(&root);
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&sdir).unwrap();
        let proj_str = proj.to_string_lossy().into_owned();
        let project_key = nhm_protocol::stop_ledger::get_local_project_key(&proj_str);

        let env_path = root.join("tool/hooks/Session-Summary-Check/.env");
        fs::create_dir_all(env_path.parent().unwrap()).unwrap();
        fs::write(&env_path, "COOLDOWN_MINUTES=15\n").unwrap();

        // 1. First Persian UserPromptSubmit admits claim and includes language line + advisory.
        let inp_fa = HookInput {
            hook_event_name: Some("UserPromptSubmit".to_owned()),
            cwd: Some(proj_str.clone()),
            session_id: Some("w6-s-fa".to_owned()),
            prompt: Some("سلام لطفا این فایل را بررسی کن".to_owned()),
            ..Default::default()
        };
        let out_fa1 = session_summary_check::execute(&inp_fa, Some(ClientId::Claude));
        assert_eq!(out_fa1.kind, HookResultKind::Context);
        assert!(
            out_fa1
                .message
                .contains("LANGUAGE: replies/progress Persian"),
            "msg={}",
            out_fa1.message
        );
        assert!(
            out_fa1.message.contains("Session-Summary-Check: advisory"),
            "msg={}",
            out_fa1.message
        );

        // 2. Second Persian UserPromptSubmit within cooldown returns language-only Context.
        let out_fa2 = session_summary_check::execute(&inp_fa, Some(ClientId::Claude));
        assert_eq!(out_fa2.kind, HookResultKind::Context);
        assert!(
            out_fa2
                .message
                .contains("LANGUAGE: replies/progress Persian"),
            "msg={}",
            out_fa2.message
        );
        assert!(
            !out_fa2.message.contains("Session-Summary-Check: advisory"),
            "msg={}",
            out_fa2.message
        );

        // 3. SessionStart compact and resume force-admit and include Persian language line.
        for src in ["compact", "resume"] {
            let inp_ss = HookInput {
                hook_event_name: Some("SessionStart".to_owned()),
                source: Some(src.to_owned()),
                cwd: Some(proj_str.clone()),
                session_id: Some("w6-s-fa".to_owned()),
                ..Default::default()
            };
            let out_ss = session_summary_check::execute(&inp_ss, Some(ClientId::Claude));
            assert_eq!(out_ss.kind, HookResultKind::Context);
            assert!(
                out_ss
                    .message
                    .contains("LANGUAGE: replies/progress Persian"),
                "src={src} msg={}",
                out_ss.message
            );
            assert!(
                out_ss.message.contains("Session-Summary-Check: advisory"),
                "src={src} msg={}",
                out_ss.message
            );
        }

        // 4. get_blocked_gate_names aggregates stop-ledger history and StopBlock-*.txt files.
        assert!(
            session_summary_check::get_blocked_gate_names(&proj_str, &project_key, "").is_empty()
        );
        let ledger_input = json!({
            "hook_event_name": "Stop",
            "cwd": proj_str,
            "session_id": "w6-s-blk"
        });
        let _ = register_stop_block_ledger(&ledger_input, "Demo-Gate", false, "fp-w6");
        fs::write(
            sdir.join(format!("StopBlock-FileGate-{project_key}.txt")),
            "w6-s-blk\n",
        )
        .unwrap();
        fs::write(
            sdir.join(format!("StopBlock-Other-{project_key}.txt")),
            "different-session\n",
        )
        .unwrap();
        fs::write(
            sdir.join(format!("StopBlock--{project_key}.txt")),
            "w6-s-blk\n",
        )
        .unwrap();
        let blocked =
            session_summary_check::get_blocked_gate_names(&proj_str, &project_key, "w6-s-blk");
        assert!(
            blocked.iter().any(|g| g == "DemoGate"),
            "blocked={blocked:?}"
        );
        assert!(
            blocked.iter().any(|g| g == "FileGate"),
            "blocked={blocked:?}"
        );
        assert!(!blocked.iter().any(|g| g == "Other"), "blocked={blocked:?}");

        // 5. Stop observes generation summary (no stop registration -> gate-registration-unknown),
        //    and next SessionStart reports past_failure once.
        fs::create_dir_all(proj.join(".claude")).unwrap();
        fs::write(proj.join(".claude/settings.local.json"), "{").unwrap();
        let mut ups_val = json!({
            "hook_event_name": "UserPromptSubmit",
            "cwd": proj_str,
            "session_id": "w6-s-gen",
            "prompt": "Update README docs"
        });
        register_user_task_boundary(&mut ups_val);
        let tx_gen = root.join("tx_gen.jsonl");
        write_transcript(
            &tx_gen,
            &[
                json!({"type":"user","message":{"content":"Update README docs"}}).to_string(),
                json!({"type":"assistant","message":{"content":[
                    {"type":"text","text":"**DONE: updated docs**\n\n\n**REMAINING: none**"}
                ]}})
                .to_string(),
            ],
        );
        let inp_stop = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(proj_str.clone()),
            session_id: Some("w6-s-gen".to_owned()),
            transcript_path: Some(tx_gen.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let closing = nhm_protocol::stop_ledger_closing::get_closing_assistant_text(
            &inp_stop.to_value(),
            1_000_000,
        );
        assert!(closing.known, "closing text was not discovered");
        assert!(session_summary_check::generation::test_generation_summary_text(&closing.text));
        assert!(!nhm_protocol::receipts::get_required_stop_gates(&inp_stop.to_value()).known);
        assert_eq!(
            session_summary_check::execute(&inp_stop, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        let inp_gen_ss = HookInput {
            hook_event_name: Some("SessionStart".to_owned()),
            cwd: Some(proj_str.clone()),
            session_id: Some("w6-s-gen".to_owned()),
            ..Default::default()
        };
        let out_gen_first = session_summary_check::execute(&inp_gen_ss, Some(ClientId::Claude));
        assert_eq!(out_gen_first.kind, HookResultKind::Context);
        assert!(
            out_gen_first
                .message
                .contains("NOTED ONCE: wrap-up UNVERIFIED"),
            "msg={}",
            out_gen_first.message
        );
        let out_gen_second = session_summary_check::execute(&inp_gen_ss, Some(ClientId::Claude));
        assert!(
            !out_gen_second.message.contains("NOTED ONCE:"),
            "msg={}",
            out_gen_second.message
        );

        // 6. SubagentStop and unsupported events stay Silent; unwritable claim dir warns.
        let inp_sub = HookInput {
            hook_event_name: Some("SubagentStop".to_owned()),
            cwd: Some(proj_str.clone()),
            session_id: Some("w6-s-sub".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            session_summary_check::execute(&inp_sub, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        let inp_other = HookInput {
            hook_event_name: Some("PreToolUse".to_owned()),
            cwd: Some(proj_str),
            session_id: Some("w6-s-other".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            session_summary_check::execute(&inp_other, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        let proj_err = root.join("proj_err");
        fs::create_dir_all(&proj_err).unwrap();
        let proj_err_str = proj_err.to_string_lossy().into_owned();
        let err_state_key = get_stop_project_key(&proj_err_str);
        let bad_claim = sdir.join(format!("SessionSummary-{err_state_key}.txt.claims.json"));
        fs::create_dir_all(&bad_claim).unwrap();
        let inp_err = HookInput {
            hook_event_name: Some("SessionStart".to_owned()),
            cwd: Some(proj_err_str),
            session_id: Some("w6-s-err".to_owned()),
            ..Default::default()
        };
        let out_err = session_summary_check::execute(&inp_err, Some(ClientId::Claude));
        assert_eq!(out_err.kind, HookResultKind::Advisory);
        assert!(
            out_err.message.contains("reservation UNVERIFIED"),
            "msg={}",
            out_err.message
        );
        return;
    }
    let dir = tempdir().unwrap();
    run_child(
        "w6_session_summary_persian_cooldown_compact_resume_blocked_and_failure",
        CHILD,
        dir.path(),
    );
}

#[test]
fn w6_generation_schema_readiness_edges() {
    let unknown = get_generation_readiness(None, &[], "");
    assert!(!unknown.ready);
    assert_eq!(unknown.missing, vec!["generation-unknown".to_owned()]);

    let finalized_unpub = json!({
        "state": "finalized",
        "evidence": "ev-1",
        "publication": null,
        "verdicts": [
            { "gate": "ci", "affirmative": false },
            { "gate": "lint", "affirmative": true }
        ]
    });
    let r = get_generation_readiness(
        Some(&finalized_unpub),
        &["owner:check".to_owned(), "bad obj!".to_owned()],
        "ev-2",
    );
    assert!(!r.ready);
    assert_eq!(r.evidence, "ev-1");
    for expected in [
        "ci",
        "evidence-moved",
        "owner:check",
        "publication-unverified",
        "unverified-objection",
    ] {
        assert!(
            r.missing.iter().any(|m| m == expected),
            "missing={:?} expected={expected}",
            r.missing
        );
    }

    let working_empty = json!({ "state": "working", "evidence": "", "verdicts": [] });
    let rw = get_generation_readiness(Some(&working_empty), &[], "");
    assert!(!rw.ready);
    assert_eq!(rw.missing, vec!["validation-not-recorded".to_owned()]);

    let ready_entry = json!({
        "state": "ready",
        "evidence": "ev-ok",
        "verdicts": [{ "gate": "ci", "affirmative": true }]
    });
    let rr = get_generation_readiness(Some(&ready_entry), &[], "ev-ok");
    assert!(rr.ready);
    assert!(rr.missing.is_empty());
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
