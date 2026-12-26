use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_hooks::session_summary_check::{
    self,
    generation::{
        get_generation_path, get_generation_record, get_generation_scope,
        publish_generation_summary, read_generation_failure_once, test_generation_summary_text,
    },
    generation_schema::get_generation_identity,
};
use nhm_hooks::writing_voice_check::{
    self, detect_corrupted_persian_rtl, format_voice_keys, get_voice_command_prose,
    get_voice_comment_prose, get_voice_file_prose, get_voice_language,
    test_voice_telegram_bot_context,
};
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use nhm_protocol::task_identity::register_user_task_boundary;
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

fn compact_line() -> Value {
    json!({ "isCompactSummary": true })
}

#[test]
fn session_summary_generation_lifecycle_and_delivery_paths() {
    const CHILD: &str = "NHM_COV_SUMMARY_ROOT";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);
        let project = root_path.join("proj");
        fs::create_dir_all(&project).unwrap();
        let cwd = project.to_str().unwrap();

        let pre = HookInput {
            hook_event_name: Some("PreToolUse".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("s-pre".to_owned()),
            ..HookInput::default()
        };
        assert_eq!(
            session_summary_check::execute(&pre, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        let mut payload = json!({
            "cwd": cwd,
            "session_id": "s-gen",
            "turn_id": "t-1",
            "hook_event_name": "UserPromptSubmit",
            "prompt": "Fix the summary check"
        });
        register_user_task_boundary(&mut payload);
        assert!(get_generation_path(cwd, "s-gen", "claude").is_some());
        assert!(get_generation_scope(&payload).is_some());
        assert!(get_generation_identity(&payload).is_some());
        assert!(get_generation_record(&payload).is_none());

        let first_fail = publish_generation_summary(&payload, false, &["check-a".to_owned()]);
        assert!(first_fail.published);
        assert!(!first_fail.already_published);
        assert!(first_fail.failure.contains("check-a"));
        assert!(get_generation_record(&payload).is_some());

        let replay = publish_generation_summary(&payload, false, &["check-a".to_owned()]);
        assert!(!replay.published);
        assert!(replay.already_published);
        assert!(!replay.revalidated);

        // Record a prior blocked gate marker for SessionStart pickup.
        let state_dir = root_path.join("HookMaker").join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let project_key = nhm_protocol::stop_ledger::get_local_project_key(cwd);
        fs::write(
            state_dir.join(format!("StopBlock-CustomGate-{project_key}.txt")),
            "s-gen\n",
        )
        .unwrap();
        let blocked = session_summary_check::get_blocked_gate_names(cwd, &project_key, "s-gen");
        assert!(blocked.contains(&"CustomGate".to_owned()));
        assert!(session_summary_check::get_blocked_gate_names(cwd, &project_key, " ").is_empty());

        let start = HookInput {
            hook_event_name: Some("SessionStart".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("s-gen".to_owned()),
            source: Some("compact".to_owned()),
            ..HookInput::default()
        };
        let out = session_summary_check::execute(&start, Some(ClientId::Claude));
        assert_eq!(out.kind, HookResultKind::Context);
        let msg = &out.message;
        assert!(msg.contains("Session-Summary-Check:"));
        assert!(msg.contains("CustomGate"));
        assert!(msg.contains("NOTED ONCE:"));

        // Failure is consumed once and no longer returned.
        assert!(read_generation_failure_once(&payload).is_empty());

        // Second SessionStart within cooldown is silent or context depending on delivery key.
        let dup = session_summary_check::execute(&start, Some(ClientId::Claude));
        assert_eq!(dup.kind, HookResultKind::Context);

        // UserPromptSubmit with injected prompt skips language line and respects cooldown.
        let ups_injected = HookInput {
            hook_event_name: Some("UserPromptSubmit".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("s-gen".to_owned()),
            prompt: Some("<system-reminder>internal</system-reminder>".to_owned()),
            ..HookInput::default()
        };
        let ups_out = session_summary_check::execute(&ups_injected, Some(ClientId::Claude));
        assert_eq!(ups_out.kind, HookResultKind::Silent);

        // SubagentStop observes silently.
        let sub_stop = HookInput {
            hook_event_name: Some("SubagentStop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("s-gen".to_owned()),
            ..HookInput::default()
        };
        assert_eq!(
            session_summary_check::execute(&sub_stop, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        return;
    }

    let root = tempdir().unwrap();
    run_isolated(
        "session_summary_generation_lifecycle_and_delivery_paths",
        CHILD,
        root.path(),
    );
}

#[test]
fn session_summary_text_handles_edge_cases_and_bilingual_labels() {
    assert!(!test_generation_summary_text("   "));
    assert!(!test_generation_summary_text("DONE: only done"));
    assert!(!test_generation_summary_text("DONE: ...\nREMAINING: none"));
    assert!(!test_generation_summary_text(
        "**DONE: fixed; REMAINING: none**\n\n\n**REMAINING: still open**"
    ));
    assert!(test_generation_summary_text(
        "**DONE: updated parser**\n\n\n**REMAINING: verify Linux CI**"
    ));
    assert!(test_generation_summary_text(
        "**چی شد: مشکل برطرف شد**\n\n\n**چی موند: بررسی نهایی**"
    ));
    assert!(test_generation_summary_text(
        "```rust\n**DONE: ignored**\n```\n\n**DONE: real change**\n\n\n**REMAINING: none**"
    ));
}

#[test]
fn writing_voice_helpers_parse_commands_files_comments_and_telegram_context() {
    assert_eq!(get_voice_language("   "), "");
    assert_eq!(get_voice_language("سلام دنیا تست"), "persian");
    assert_eq!(get_voice_language("Привет мир тест"), "russian");
    assert_eq!(get_voice_language("Hello world test"), "english");
    assert_eq!(get_voice_language("سلام hello سلام hello"), "");
    assert_eq!(
        get_voice_language("<system-reminder>Hello world</system-reminder>"),
        ""
    );
    assert_eq!(
        get_voice_language("WRITING VOICE CHECK: reply in English"),
        ""
    );
    assert_eq!(
        format_voice_keys(&["humanizer:humanizer"]),
        "`humanizer:humanizer`"
    );

    assert!(get_voice_command_prose("cargo fmt").is_empty());
    let heredoc_cmd = "git commit -m \"$(cat <<'EOF'\nFix parser state\nCo-Authored-By: Bot <bot@example.invalid>\nEOF\n)\"";
    let hprose = get_voice_command_prose(heredoc_cmd);
    assert!(hprose.contains("Fix parser state"));
    assert!(!hprose.contains("Co-Authored-By"));

    let gh_cmd = r#"gh pr create --title "Add feature" --body 'Detailed description'"#;
    let gprose = get_voice_command_prose(gh_cmd);
    assert!(gprose.contains("Add feature"));
    assert!(gprose.contains("Detailed description"));

    let dir = tempdir().unwrap();
    let md = dir.path().join("README.md");
    fs::write(
        &md,
        "Hello `code_sym` world\n```rust\nlet x = 1;\n```\n[docs](https://example.invalid)\n",
    )
    .unwrap();
    let fprose = get_voice_file_prose(&md);
    assert!(fprose.contains("Hello"));
    assert!(!fprose.contains("code_sym"));
    assert!(!fprose.contains("let x = 1"));
    assert!(get_voice_file_prose(&dir.path().join("data.json")).is_empty());
    assert!(get_voice_file_prose(&dir.path().join("missing.md")).is_empty());

    let code_comments =
        "#!/usr/bin/env bash\n# ! spaced comment\n/* block text */\n<# ps block #>\n-- sql note\n";
    let cprose = get_voice_comment_prose("script.sh", code_comments);
    assert!(!cprose.contains("/usr/bin/env"));
    assert!(cprose.contains("! spaced comment"));
    assert!(cprose.contains("block text"));
    assert!(cprose.contains("ps block"));
    assert!(cprose.contains("sql note"));
    assert!(get_voice_comment_prose("notes.txt", "# ignored").is_empty());
    assert!(get_voice_comment_prose("app.rs", "   ").is_empty());

    assert!(test_voice_telegram_bot_context(
        "Update the telegram bot menu",
        ""
    ));
    let bot_dir = dir.path().join("bot");
    fs::create_dir(&bot_dir).unwrap();
    fs::write(
        bot_dir.join("Cargo.toml"),
        "[dependencies]\nteloxide = \"0.13\"\n",
    )
    .unwrap();
    assert!(test_voice_telegram_bot_context(
        "refactor",
        bot_dir.to_str().unwrap()
    ));
    assert!(!test_voice_telegram_bot_context(
        "refactor",
        dir.path().join("absent").to_str().unwrap()
    ));

    let cs_dir = dir.path().join("csbot");
    fs::create_dir(&cs_dir).unwrap();
    fs::write(
        cs_dir.join("Bot.csproj"),
        "<PackageReference Include=\"Telegram.Bot\" />",
    )
    .unwrap();
    assert!(test_voice_telegram_bot_context(
        "check",
        cs_dir.to_str().unwrap()
    ));
}

#[test]
fn writing_voice_execute_covers_session_prompt_stop_comments_and_rtl() {
    const CHILD: &str = "NHM_COV_VOICE_ROOT";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);
        let project = root_path.join("project");
        fs::create_dir_all(&project).unwrap();
        let cwd = project.to_str().unwrap();

        let other = HookInput {
            hook_event_name: Some("PreToolUse".to_owned()),
            ..HookInput::default()
        };
        assert_eq!(
            writing_voice_check::execute(&other, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        let start = HookInput {
            hook_event_name: Some("SessionStart".to_owned()),
            source: Some("compact".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("vs-1".to_owned()),
            ..HookInput::default()
        };
        let s_out = writing_voice_check::execute(&start, Some(ClientId::Claude));
        assert_eq!(s_out.kind, HookResultKind::Context);
        assert!(s_out.message.contains("compacted"));
        for required in [
            "anthropic-skills:persian",
            "persian-writing:persian-writing",
            "anthropic-skills:great-russian",
            "humanizer:humanizer",
            "avoid-ai-writing:avoid-ai-writing",
            "ux-writing:ux-writing",
            "انجام شد:",
            "باقی‌مانده:",
        ] {
            assert!(
                s_out.message.contains(required),
                "SessionStart missing {required}: {}",
                s_out.message
            );
        }

        let start_resume = HookInput {
            source: Some("resume".to_owned()),
            ..start.clone()
        };
        assert!(
            writing_voice_check::execute(&start_resume, Some(ClientId::Claude))
                .message
                .contains("resumed")
        );

        // UserPromptSubmit emits once per language per session, with Persian note and Telegram hint.
        let ups_fa = HookInput {
            hook_event_name: Some("UserPromptSubmit".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("vs-1".to_owned()),
            prompt: Some("لطفا ربات تلگرام را بررسی کن telegram bot".to_owned()),
            ..HookInput::default()
        };
        let fa_out = writing_voice_check::execute(&ups_fa, Some(ClientId::Claude));
        assert_eq!(fa_out.kind, HookResultKind::Context);
        let fa_msg = &fa_out.message;
        assert!(fa_msg.contains("persian-writing"));
        assert!(fa_msg.contains("avoid-ai-writing:avoid-ai-writing"));
        assert!(fa_msg.contains("English-only"));
        // Dedup second Persian non-UI prompt in same session.
        assert_eq!(
            writing_voice_check::execute(&ups_fa, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        // UI prompt adds ux-writing reminder once per session.
        let ups_ui = HookInput {
            hook_event_name: Some("UserPromptSubmit".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("vs-1".to_owned()),
            prompt: Some("Update the button copy in our React website modal".to_owned()),
            ..HookInput::default()
        };
        let ui_out = writing_voice_check::execute(&ups_ui, Some(ClientId::Claude));
        assert_eq!(ui_out.kind, HookResultKind::Context);
        assert!(ui_out.message.contains("avoid-ai-writing:avoid-ai-writing"));
        assert!(ui_out.message.contains("ux-writing:ux-writing"));
        assert_eq!(
            writing_voice_check::execute(&ups_ui, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // PROMPT_REMINDER=0 silences UserPromptSubmit.
        write_hook_env(root_path, "Writing-Voice-Check", "PROMPT_REMINDER=0\n");
        let ups_en = HookInput {
            hook_event_name: Some("UserPromptSubmit".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("vs-1".to_owned()),
            prompt: Some("Fix this helper".to_owned()),
            ..HookInput::default()
        };
        assert_eq!(
            writing_voice_check::execute(&ups_en, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        fs::remove_file(root_path.join("hooks/Writing-Voice-Check/.env")).unwrap();

        // Stop blocks when reply language skill wasn't loaded since compaction.
        let t_missing = root_path.join("t-missing.jsonl");
        write_jsonl(
            &t_missing,
            &[
                tool_use_line("Skill", json!({"skill": "humanizer:humanizer"})),
                compact_line(),
                prompt_line("Explain how this parser works"),
            ],
        );
        let stop_miss = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("vs-stop-1".to_owned()),
            transcript_path: Some(t_missing.to_str().unwrap().to_owned()),
            ..HookInput::default()
        };
        let miss_out = writing_voice_check::execute(&stop_miss, Some(ClientId::Claude));
        assert_eq!(miss_out.kind, HookResultKind::Block);
        assert!(miss_out.message.contains("the last compaction"));

        // Stop blocks on code comments when Skills used omits humanizer.
        let t_comment = root_path.join("t-comment.jsonl");
        write_jsonl(
            &t_comment,
            &[
                prompt_line("Привет мир"),
                tool_use_line("Skill", json!({"skill": "great-russian"})),
                tool_use_line(
                    "Edit",
                    json!({"file_path": "src/app.rs", "new_string": "// Explain why this runs\nfn f() {}"}),
                ),
            ],
        );
        let stop_comment = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("vs-stop-2".to_owned()),
            transcript_path: Some(t_comment.to_str().unwrap().to_owned()),
            last_assistant_message: Some(json!("Готово.\nSkills used: great-russian")),
            has_last_assistant_message: true,
            ..HookInput::default()
        };
        let c_out = writing_voice_check::execute(&stop_comment, Some(ClientId::Claude));
        assert_eq!(c_out.kind, HookResultKind::Block);
        assert!(c_out.message.contains("humanizer:humanizer"));

        // Stop advises on corrupted Persian RTL in prose file and assistant reply.
        let bad_md = project.join("GUIDE.md");
        fs::write(&bad_md, "سلام [RLI] دنیا\n").unwrap();
        let t_rtl = root_path.join("t-rtl.jsonl");
        write_jsonl(
            &t_rtl,
            &[
                prompt_line("سلام چطوری"),
                tool_use_line("Skill", json!({"skill": "anthropic-skills:persian"})),
                tool_use_line(
                    "Read",
                    json!({"file_path": "/skills/persian-writing/SKILL.md"}),
                ),
                tool_use_line(
                    "Read",
                    json!({"file_path": "/skills/avoid-ai-writing/SKILL.md"}),
                ),
                tool_use_line("Write", json!({"file_path": "GUIDE.md", "content": "ok"})),
            ],
        );
        let stop_rtl = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("vs-stop-3".to_owned()),
            transcript_path: Some(t_rtl.to_str().unwrap().to_owned()),
            last_assistant_message: Some(json!("سلام \u{05D0} متن خراب \u{FFFD}")),
            has_last_assistant_message: true,
            ..HookInput::default()
        };
        let r_out = writing_voice_check::execute(&stop_rtl, Some(ClientId::Claude));
        assert_eq!(r_out.kind, HookResultKind::Advisory);
        let r_msg = &r_out.message;
        assert!(r_msg.contains("corrupted Persian RTL"));
        assert!(r_msg.contains("GUIDE.md"));

        // Direct API check for Persian doc with zero false positives.
        let valid_fa = "سلام دنیا\n```\n[RLI] \u{05D0}\n```\n";
        assert!(detect_corrupted_persian_rtl(valid_fa).is_empty());

        // Stop blocks once when avoid-ai-writing is missing on an English prose reply.
        let t_no_avoid = root_path.join("t-no-avoid.jsonl");
        write_jsonl(
            &t_no_avoid,
            &[
                prompt_line("Summarize our release changes"),
                tool_use_line("Skill", json!({"skill": "humanizer:humanizer"})),
            ],
        );
        let stop_no_avoid = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("vs-stop-avoid".to_owned()),
            transcript_path: Some(t_no_avoid.to_str().unwrap().to_owned()),
            ..HookInput::default()
        };
        let na_out = writing_voice_check::execute(&stop_no_avoid, Some(ClientId::Claude));
        assert_eq!(na_out.kind, HookResultKind::Block);
        assert!(na_out.message.contains("avoid-ai-writing:avoid-ai-writing"));
        // Repeat with same fingerprint stays silent.
        assert_eq!(
            writing_voice_check::execute(&stop_no_avoid, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Passes when avoid-ai-writing is loaded via Read of SKILL.md.
        let t_avoid_read = root_path.join("t-avoid-read.jsonl");
        write_jsonl(
            &t_avoid_read,
            &[
                prompt_line("Summarize our release changes"),
                tool_use_line("Skill", json!({"skill": "humanizer"})),
                tool_use_line(
                    "Read",
                    json!({"file_path": "/plugins/avoid-ai-writing/skills/avoid-ai-writing/SKILL.md"}),
                ),
            ],
        );
        let stop_avoid_read = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("vs-stop-avoid-read".to_owned()),
            transcript_path: Some(t_avoid_read.to_str().unwrap().to_owned()),
            ..HookInput::default()
        };
        assert_eq!(
            writing_voice_check::execute(&stop_avoid_read, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Stop blocks once when ux-writing is missing after editing UI/locale files.
        for ui_file in ["src/App.tsx", "web/index.html", "locales/en.json"] {
            let t_ui = root_path.join(format!("t-ui-{}.jsonl", ui_file.replace(['/', '.'], "-")));
            write_jsonl(
                &t_ui,
                &[
                    prompt_line("Update copy"),
                    tool_use_line("Skill", json!({"skill": "humanizer"})),
                    tool_use_line("Skill", json!({"skill": "avoid-ai-writing"})),
                    tool_use_line("Write", json!({"file_path": ui_file, "content": "ok"})),
                ],
            );
            let stop_ui = HookInput {
                hook_event_name: Some("Stop".to_owned()),
                cwd: Some(cwd.to_owned()),
                session_id: Some(format!("vs-stop-ui-{ui_file}")),
                transcript_path: Some(t_ui.to_str().unwrap().to_owned()),
                ..HookInput::default()
            };
            let ui_block = writing_voice_check::execute(&stop_ui, Some(ClientId::Claude));
            assert_eq!(ui_block.kind, HookResultKind::Block, "{ui_file}");
            assert!(
                ui_block.message.contains("ux-writing:ux-writing"),
                "{ui_file}: {}",
                ui_block.message
            );
        }

        // Passes when ux-writing is loaded via Read of SKILL.md.
        let t_ux_read = root_path.join("t-ux-read.jsonl");
        write_jsonl(
            &t_ux_read,
            &[
                prompt_line("Update copy"),
                tool_use_line("Skill", json!({"skill": "humanizer"})),
                tool_use_line("Skill", json!({"skill": "avoid-ai-writing"})),
                tool_use_line(
                    "Read",
                    json!({"file_path": "/plugins/ux-writing/skills/ux-writing/SKILL.md"}),
                ),
                tool_use_line(
                    "Write",
                    json!({"file_path": "src/App.tsx", "content": "ok"}),
                ),
            ],
        );
        let stop_ux_read = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("vs-stop-ux-read".to_owned()),
            transcript_path: Some(t_ux_read.to_str().unwrap().to_owned()),
            ..HookInput::default()
        };
        assert_eq!(
            writing_voice_check::execute(&stop_ux_read, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Pure non-UI backend .rs / .py writes do NOT trigger ux-writing.
        let t_backend = root_path.join("t-backend.jsonl");
        write_jsonl(
            &t_backend,
            &[
                prompt_line("Refactor parser logic"),
                tool_use_line("Skill", json!({"skill": "humanizer"})),
                tool_use_line("Skill", json!({"skill": "avoid-ai-writing"})),
                tool_use_line(
                    "Write",
                    json!({"file_path": "src/lib.rs", "content": "fn f() {}"}),
                ),
                tool_use_line(
                    "Write",
                    json!({"file_path": "scripts/tool.py", "content": "x = 1"}),
                ),
            ],
        );
        let stop_backend = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("vs-stop-backend".to_owned()),
            transcript_path: Some(t_backend.to_str().unwrap().to_owned()),
            ..HookInput::default()
        };
        assert_eq!(
            writing_voice_check::execute(&stop_backend, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        return;
    }

    let root = tempdir().unwrap();
    run_isolated(
        "writing_voice_execute_covers_session_prompt_stop_comments_and_rtl",
        CHILD,
        root.path(),
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
