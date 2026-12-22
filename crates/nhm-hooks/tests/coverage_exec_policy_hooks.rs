use std::{env, fs, path::Path, process::Command};

use nhm_hooks::{mcp_usage_check, rules_check, skills_check};
use nhm_protocol::client::{ClientId, HookInput, HookResultKind, deliver_hook_result};
use serde_json::json;

fn write(root: &Path, rel: &str, body: impl AsRef<[u8]>) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

fn run_isolated(test_name: &str, sentinel: &str, root: &Path, client: &str) {
    let out = Command::new(env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(sentinel, root)
        .env("LOCALAPPDATA", root.join("localdata"))
        .env("XDG_DATA_HOME", root.join("xdgdata"))
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("HOOKMAKER_ROOT", root.join("hmroot"))
        .env("NHM_CLIENT", client)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn rules_check_execute_covers_pretool_session_prompts_and_closing_gates() {
    const CHILD: &str = "NHM_COV_RULES_EXEC";
    if let Some(sandbox) = child_root::resolve(CHILD) {
        let s = Path::new(&sandbox);
        let proj = s.join("proj");
        fs::create_dir_all(&proj).unwrap();

        // Missing cwd / unknown event / missing client.
        assert_eq!(
            rules_check::execute(&HookInput::default(), Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        assert_eq!(
            rules_check::execute(
                &HookInput::from_value(json!({"cwd": proj, "hook_event_name": "Unknown"})).unwrap(),
                Some(ClientId::Claude),
            )
            .kind,
            HookResultKind::Silent
        );

        // PreToolUse TS-first check.
        write(&proj, "package.json", "{}");
        let pre = HookInput::from_value(json!({
            "cwd": proj,
            "session_id": "rc-1",
            "hook_event_name": "PreToolUse",
            "tool_name": "Write",
            "tool_input": {"file_path": "src/helper.js"}
        }))
        .unwrap();
        let pre_out = rules_check::execute(&pre, Some(ClientId::Claude));
        assert_eq!(pre_out.kind, HookResultKind::Advisory);
        assert!(
            pre_out.message.contains("TypeScript-First"),
            "{}",
            pre_out.message
        );
        // Repeat deduplicates to Silent.
        assert_eq!(
            rules_check::execute(&pre, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Populate global + project rules incl. a version-suffixed copy.
        write(
            s,
            "home/.claude/rules/global-architecture-rules.md",
            "# Arch v1\n",
        );
        write(&proj, ".claude/rules/local (2).md", "# Dup\n");
        let ss = HookInput::from_value(json!({
            "cwd": proj,
            "session_id": "rc-1",
            "hook_event_name": "SessionStart"
        }))
        .unwrap();
        let ss_out = rules_check::execute(&ss, Some(ClientId::Claude));
        assert_eq!(ss_out.kind, HookResultKind::Context);
        assert!(ss_out.message.contains("first check"), "{}", ss_out.message);
        assert!(
            ss_out.message.contains("version-suffixed copies"),
            "{}",
            ss_out.message
        );
        assert!(
            ss_out.message.contains("skill-policy.md"),
            "{}",
            ss_out.message
        );

        // Unchanged second SessionStart is Silent.
        assert_eq!(
            rules_check::execute(&ss, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Modify + add + remove rules triggers CHANGED / NEW / REMOVED.
        write(
            s,
            "home/.claude/rules/global-architecture-rules.md",
            "# Arch v2 longer\n",
        );
        write(&proj, ".claude/rules/extra.md", "# Extra\n");
        fs::remove_file(proj.join(".claude/rules/local (2).md")).unwrap();
        let ss_diff = rules_check::execute(&ss, Some(ClientId::Claude));
        assert!(ss_diff.message.contains("CHANGED:"), "{}", ss_diff.message);
        assert!(ss_diff.message.contains("NEW:"), "{}", ss_diff.message);
        assert!(ss_diff.message.contains("REMOVED:"), "{}", ss_diff.message);

        // UserPromptSubmit: ::deep-debug, ::final-closure, research, telegram, apk-reverse.
        let dd = HookInput::from_value(json!({
            "cwd": proj,
            "session_id": "rc-1",
            "hook_event_name": "UserPromptSubmit",
            "prompt": "::deep-debug ::deep-research fix telegram bot and reverse app.apk"
        }))
        .unwrap();
        let dd_out = rules_check::execute(&dd, Some(ClientId::Claude));
        assert!(
            dd_out.message.contains("DEEP DEBUG: COMPLETE"),
            "{}",
            dd_out.message
        );
        assert!(
            dd_out.message.contains("TELEGRAM BOT:"),
            "{}",
            dd_out.message
        );
        assert!(
            dd_out.message.contains("ANDROID APK RE:"),
            "{}",
            dd_out.message
        );
        // Same session ::deep-debug dedupes.
        let dd2 = rules_check::execute(&dd, Some(ClientId::Claude));
        assert!(
            !dd2.message.contains("DEEP DEBUG: COMPLETE"),
            "{}",
            dd2.message
        );

        let fc = HookInput::from_value(json!({
            "cwd": proj,
            "session_id": "rc-1",
            "hook_event_name": "UserPromptSubmit",
            "prompt": "::final-closure"
        }))
        .unwrap();
        assert!(
            rules_check::execute(&fc, Some(ClientId::Claude))
                .message
                .contains("FINAL CLOSURE: COMPLETE")
        );

        // Stop closing gate: edit evidence without Rules applied -> Block; with Rules applied -> Silent.
        let tx = s.join("tx.jsonl");
        write(
            &proj,
            "../tx.jsonl",
            format!(
                "{}\n",
                json!({"name": "Edit", "input": {"file_path": "src/lib.rs"}})
            ),
        );
        let stop_miss = HookInput::from_value(json!({
            "cwd": proj,
            "session_id": "rc-1",
            "hook_event_name": "Stop",
            "transcript_path": tx,
            "last_assistant_message": "Delivered patched and signed app.apk."
        }))
        .unwrap();
        let blk = rules_check::execute(&stop_miss, Some(ClientId::Claude));
        assert_eq!(blk.kind, HookResultKind::Block, "{}", blk.message);
        assert!(blk.message.contains("apk-reverse"), "{}", blk.message);

        // No-edit closing gate without Rules applied -> Advisory (new session).
        let stop_noedit = HookInput::from_value(json!({
            "cwd": proj,
            "session_id": "rc-2",
            "hook_event_name": "Stop",
            "last_assistant_message": "All done."
        }))
        .unwrap();
        let adv = rules_check::execute(&stop_noedit, Some(ClientId::Claude));
        assert_eq!(adv.kind, HookResultKind::Advisory, "{}", adv.message);

        // Closing with substantive Rules applied -> Silent.
        let stop_ok = HookInput::from_value(json!({
            "cwd": proj,
            "session_id": "rc-3",
            "hook_event_name": "Stop",
            "last_assistant_message": "Done.\nRules applied: global-architecture-rules.md (checked)"
        }))
        .unwrap();
        assert_eq!(
            rules_check::execute(&stop_ok, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    run_isolated(
        "rules_check_execute_covers_pretool_session_prompts_and_closing_gates",
        CHILD,
        tmp.path(),
        "claude",
    );
}

#[test]
fn mcp_usage_check_execute_covers_pretool_session_prompts_and_stop_enforcement() {
    const CHILD: &str = "NHM_COV_MCP_EXEC";
    if let Some(sandbox) = child_root::resolve(CHILD) {
        let s = Path::new(&sandbox);
        let proj = s.join("proj");
        fs::create_dir_all(&proj).unwrap();

        // Unsupported event is silent.
        assert_eq!(
            mcp_usage_check::execute(
                &HookInput::from_value(json!({"cwd": proj, "hook_event_name": "Other"})).unwrap(),
                Some(ClientId::Claude),
            )
            .kind,
            HookResultKind::Silent
        );

        // SessionStart advertises 23 live connectors in V107.
        let ss = mcp_usage_check::execute(
            &HookInput::from_value(json!({"cwd": proj, "hook_event_name": "SessionStart"}))
                .unwrap(),
            Some(ClientId::Claude),
        );
        assert!(ss.message.contains("23 live connectors"), "{}", ss.message);

        // PreToolUse: non-matching tool silent; agent-desktop headless deduped; headed always advisory.
        assert_eq!(
            mcp_usage_check::execute(
                &HookInput::from_value(json!({
                    "cwd": proj,
                    "session_id": "mc-1",
                    "hook_event_name": "PreToolUse",
                    "tool_name": "Read"
                }))
                .unwrap(),
                Some(ClientId::Claude),
            )
            .kind,
            HookResultKind::Silent
        );
        let ad_headless = HookInput::from_value(json!({
            "cwd": proj,
            "session_id": "mc-1",
            "hook_event_name": "PreToolUse",
            "tool_name": "mcp__agent-desktop__click",
            "tool_input": {}
        }))
        .unwrap();
        let first_headless = mcp_usage_check::execute(&ad_headless, Some(ClientId::Claude));
        assert!(first_headless.message.contains("DESKTOP HEADLESS"));
        assert!(
            deliver_hook_result(&first_headless, Some(&ad_headless), |_| Ok(()))
                .unwrap()
                .emitted
        );
        let repeat_headless = mcp_usage_check::execute(&ad_headless, Some(ClientId::Claude));
        assert!(
            !deliver_hook_result(&repeat_headless, Some(&ad_headless), |_| panic!(
                "duplicate reached sink"
            ))
            .unwrap()
            .emitted
        );
        let ad_headed = HookInput::from_value(json!({
            "cwd": proj,
            "session_id": "mc-1",
            "hook_event_name": "PreToolUse",
            "tool_name": "mcp__agent-desktop__click",
            "tool_input": {"headed": true}
        }))
        .unwrap();
        assert!(
            mcp_usage_check::execute(&ad_headed, Some(ClientId::Claude))
                .message
                .contains("DESKTOP HEADED")
        );

        // UserPromptSubmit: typo-only skipped; relevant prompt emits trigger + research reminder; repeat dedupes.
        let typo = mcp_usage_check::execute(
            &HookInput::from_value(json!({
                "cwd": proj,
                "session_id": "mc-1",
                "hook_event_name": "UserPromptSubmit",
                "prompt": "fix typo in greeting"
            }))
            .unwrap(),
            Some(ClientId::Claude),
        );
        assert_eq!(typo.kind, HookResultKind::Silent);

        let up = HookInput::from_value(json!({
            "cwd": proj,
            "session_id": "mc-1",
            "hook_event_name": "UserPromptSubmit",
            "prompt": "rewrite entire app to Rust and inspect API docs"
        }))
        .unwrap();
        let up1 = mcp_usage_check::execute(&up, Some(ClientId::Claude));
        assert!(up1.message.contains("rust-anything"), "{}", up1.message);
        assert!(up1.message.contains("RESEARCH:"), "{}", up1.message);
        assert!(
            deliver_hook_result(&up1, Some(&up), |_| Ok(()))
                .unwrap()
                .emitted
        );
        assert_eq!(
            mcp_usage_check::execute(&up, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Stop with rust-anything trigger and no call -> Advisory (default enforcement).
        let stop_miss = HookInput::from_value(json!({
            "cwd": proj,
            "session_id": "mc-1",
            "hook_event_name": "Stop",
            "last_assistant_message": "Done."
        }))
        .unwrap();
        let sm = mcp_usage_check::execute(&stop_miss, Some(ClientId::Claude));
        assert!(sm.message.contains("rust-anything"), "{}", sm.message);

        // Stop with observed mcp tool call and missing summary -> Advisory listing server.
        let tx = s.join("tx_mcp.jsonl");
        write(
            s,
            "tx_mcp.jsonl",
            format!("{}\n", json!({"name": "mcp__SOFA__sofa_search"})),
        );
        let stop_srv = HookInput::from_value(json!({
            "cwd": proj,
            "session_id": "mc-2",
            "hook_event_name": "Stop",
            "transcript_path": tx,
            "last_assistant_message": "Finished."
        }))
        .unwrap();
        let srv_out = mcp_usage_check::execute(&stop_srv, Some(ClientId::Claude));
        assert_eq!(srv_out.kind, HookResultKind::Advisory);
        assert!(srv_out.message.contains("SOFA"), "{}", srv_out.message);

        // Stop with summary line -> Silent.
        let stop_ok = HookInput::from_value(json!({
            "cwd": proj,
            "session_id": "mc-2",
            "hook_event_name": "Stop",
            "transcript_path": tx,
            "last_assistant_message": "Done.\nMCP used: SOFA"
        }))
        .unwrap();
        assert_eq!(
            mcp_usage_check::execute(&stop_ok, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Non-relevant prompt with video trigger only.
        let vid = mcp_usage_check::execute(
            &HookInput::from_value(json!({
                "cwd": proj,
                "session_id": "mc-3",
                "hook_event_name": "UserPromptSubmit",
                "prompt": "inspect clip.mp4"
            }))
            .unwrap(),
            Some(ClientId::Claude),
        );
        assert!(vid.message.contains("rea-video"), "{}", vid.message);
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    run_isolated(
        "mcp_usage_check_execute_covers_pretool_session_prompts_and_stop_enforcement",
        CHILD,
        tmp.path(),
        "claude",
    );
}

#[test]
fn skills_check_execute_covers_conflicts_overrides_prompt_and_stop_paths() {
    const CHILD: &str = "NHM_COV_SKILLS_EXEC";
    if let Some(sandbox) = child_root::resolve(CHILD) {
        let s = Path::new(&sandbox);
        let proj = s.join("proj");
        fs::create_dir_all(&proj).unwrap();

        // Empty project with no skills/library/record -> Silent.
        assert_eq!(
            skills_check::execute(&HookInput::default(), Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        assert_eq!(
            skills_check::execute(
                &HookInput::from_value(json!({"cwd": proj, "hook_event_name": "SessionStart"}))
                    .unwrap(),
                Some(ClientId::Claude),
            )
            .kind,
            HookResultKind::Silent
        );

        // Add conflicting project & global skill + override + .ai/SKILLS.md + library dir.
        write(
            &proj,
            ".claude/skills/widget/SKILL.md",
            "---\nname: widget\n---\nproject version\n",
        );
        write(
            s,
            "home/.claude/skills/widget/SKILL.md",
            "---\nname: widget\n---\nglobal version\n",
        );
        write(
            s,
            "home/.claude/skills/disabled-one/SKILL.md",
            "---\nname: disabled-one\n---\ndisabled\n",
        );
        write(
            s,
            "home/.claude/skills/manual-one/SKILL.md",
            "---\nname: manual-one\n---\nmanual\n",
        );
        write(
            &proj,
            ".claude/settings.local.json",
            r#"{"disableBundledSkills":true,"skillOverrides":{"disabled-one":"off","manual-one":"user-invocable-only","pkg:skill":"off"}}"#,
        );
        write(&proj, ".ai/SKILLS.md", "# Skills\n");
        write(
            s,
            "library/widget-extra/SKILL.md",
            "---\nname: widget-extra\n---\nextra\n",
        );
        write(
            s,
            "hmroot/hooks/Skills-Check/.env",
            format!("SKILLS_DIR={}\n", s.join("library").display()),
        );

        let ss = skills_check::execute(
            &HookInput::from_value(json!({
                "cwd": proj,
                "session_id": "sk-1",
                "hook_event_name": "SessionStart"
            }))
            .unwrap(),
            Some(ClientId::Claude),
        );
        assert_eq!(ss.kind, HookResultKind::Context);
        for needle in [
            "CONFLICT:",
            "widget [global+project]",
            "skillOverrides advisory:",
            ".ai/SKILLS.md",
            "Library:",
        ] {
            assert!(ss.message.contains(needle), "{needle}: {}", ss.message);
        }

        let up = skills_check::execute(
            &HookInput::from_value(json!({
                "cwd": proj,
                "session_id": "sk-1",
                "hook_event_name": "UserPromptSubmit",
                "prompt": "build widget helper"
            }))
            .unwrap(),
            Some(ClientId::Claude),
        );
        assert!(up.message.contains("widget"), "{}", up.message);

        let stop = skills_check::execute(
            &HookInput::from_value(json!({
                "cwd": proj,
                "session_id": "sk-1",
                "hook_event_name": "Stop",
                "last_assistant_message": "Done.\nSkills used: widget"
            }))
            .unwrap(),
            Some(ClientId::Claude),
        );
        assert_eq!(stop.kind, HookResultKind::Silent, "{}", stop.message);
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    run_isolated(
        "skills_check_execute_covers_conflicts_overrides_prompt_and_stop_paths",
        CHILD,
        tmp.path(),
        "claude",
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
