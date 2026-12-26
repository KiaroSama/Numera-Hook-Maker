use crate::common::IsolatedEnv;
use serde_json::json;
use std::fs;

#[test]
fn writing_voice_emits_context_once_per_language_and_session() {
    let env = IsolatedEnv::new();
    let run = |event, prompt, source, session| {
        let input = json!({
            "cwd": env.project, "hook_event_name": event,
            "session_id": session, "prompt": prompt, "source": source
        });
        let result = env.run(
            &["hook", "Writing-Voice-Check", "--client", "claude"],
            &input.to_string(),
            None,
        );
        assert_eq!(result.code, 0, "{}", result.stderr);
        result.stdout
    };
    for (source, expected) in [
        ("compact", "Session compacted"),
        ("resume", "Session resumed"),
    ] {
        let output = run("SessionStart", "", source, "voice-fixture");
        assert!(output.contains(expected), "{output}");
        assert!(output.contains("Vazirmatn"), "{output}");
        assert!(
            output.contains("avoid-ai-writing:avoid-ai-writing"),
            "{output}"
        );
        assert!(output.contains("ux-writing:ux-writing"), "{output}");
        assert!(output.contains("انجام شد:"), "{output}");
    }
    let persian = "برای من یک یادداشت ساده بنویس";
    let english = "Please write a friendly Telegram bot welcome message.";
    let output = run("UserPromptSubmit", persian, "", "voice-fixture");
    assert!(output.contains("anthropic-skills:persian"), "{output}");
    assert!(
        output.contains("persian-writing:persian-writing"),
        "{output}"
    );
    assert!(
        run("UserPromptSubmit", persian, "", "voice-fixture")
            .trim()
            .is_empty()
    );
    let output = run("UserPromptSubmit", english, "", "voice-fixture");
    assert!(output.contains("humanizer:humanizer"), "{output}");
    assert!(
        output.contains("avoid-ai-writing:avoid-ai-writing"),
        "{output}"
    );
    assert!(
        output.contains("Telegram log channels stay English-only"),
        "{output}"
    );
    assert!(
        run("UserPromptSubmit", english, "", "voice-fixture")
            .trim()
            .is_empty()
    );
    assert!(run("UserPromptSubmit", persian, "", "new-session").contains("Vazirmatn"));
}

#[test]
fn writing_voice_distinguishes_public_prose_from_private_notes_in_recorded_events() {
    let env = IsolatedEnv::new();
    let transcript = env.project.join("fixture.jsonl");
    let prompt = json!({"type":"user","message":{"content":"Write a short description."}});
    let tool = |name, input| {
        json!({"type":"assistant","message":{"content":[
            {"type":"tool_use","id":"synthetic-fixture","name":name,"input":input}
        ]}})
    };
    let skill = tool("Skill", json!({"skill":"humanizer"}));
    let avoid_skill = tool("Skill", json!({"skill":"avoid-ai-writing"}));
    let event = |file_path| {
        tool(
            "Write",
            json!({
                "file_path": file_path, "content": "این یک متن فارسی برای راهنمای پروژه است."
            }),
        )
    };
    fs::create_dir(env.project.join(".ai")).unwrap();
    for path in [".ai/notes.md", "guide.md"] {
        fs::write(
            env.project.join(path),
            "این یک متن فارسی برای راهنمای پروژه است.",
        )
        .unwrap();
    }
    let run = |path, session| {
        fs::write(
            &transcript,
            [&prompt, &skill, &avoid_skill, &event(path)]
                .map(ToString::to_string)
                .join("\n"),
        )
        .unwrap();
        let input = json!({
            "cwd":env.project, "transcript_path":transcript,
            "hook_event_name":"Stop", "stop_hook_active":false,
            "session_id":session, "last_assistant_message":"The description is ready."
        });
        let result = env.run(
            &["hook", "Writing-Voice-Check", "--client", "claude"],
            &input.to_string(),
            None,
        );
        assert_eq!(result.code, 0, "{}", result.stderr);
        result.stdout
    };
    let private = run(".ai/notes.md", "voice-private");
    assert!(!private.contains("Persian"), "{private}");
    let public = run("guide.md", "voice-public");
    assert!(
        public.contains("Persian") && public.contains("persian-writing"),
        "{public}"
    );
    assert!(run("guide.md", "voice-public").trim().is_empty());
}

#[test]
fn speckit_prefers_named_local_feature_and_refreshes_when_task_counts_change() {
    let env = IsolatedEnv::new();
    let selected = env.project.join("specs/001-selected");
    let other = env.project.join("specs/002-other");
    for feature in [&selected, &other] {
        fs::create_dir_all(feature).unwrap();
        fs::write(feature.join("spec.md"), "# Specification").unwrap();
    }
    let tasks = selected.join("tasks.md");
    fs::write(&tasks, "- [ ] first\n- [x] second\n- [ ] third").unwrap();
    fs::write(other.join("tasks.md"), "- [ ] unrelated").unwrap();
    let specify = env.project.join(".specify");
    fs::create_dir_all(&specify).unwrap();
    fs::write(
        specify.join("feature.json"),
        r#"{"feature_directory":"specs/001-selected"}"#,
    )
    .unwrap();
    let run = |event, prompt| {
        let input = json!({
            "cwd":env.project, "hook_event_name":event,
            "session_id":"speckit-fixture", "prompt":prompt
        });
        let result = env.run(
            &["hook", "Speckit-Check", "--client", "claude"],
            &input.to_string(),
            None,
        );
        assert_eq!(result.code, 0, "{}", result.stderr);
        result.stdout
    };
    let initial = run("SessionStart", "");
    assert!(
        initial.contains("Active feature") && initial.contains("specs/001-selected"),
        "{initial}"
    );
    assert!(
        initial.contains("2 unchecked") && !initial.contains("002-other"),
        "{initial}"
    );
    assert!(run("SessionStart", "").trim().is_empty());
    fs::write(&tasks, "- [x] first\n- [x] second").unwrap();
    let updated = run("SessionStart", "");
    assert!(updated.contains("tasks checked"), "{updated}");
    assert!(
        run("UserPromptSubmit", "What does this project do?")
            .trim()
            .is_empty()
    );
}
