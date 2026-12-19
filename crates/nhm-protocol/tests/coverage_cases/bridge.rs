use super::*;
use uuid::Uuid;

#[test]
fn tool_name_mapping_and_upstream_payload_serde_cover_all_variants() {
    for (src, expected) in [
        ("run_command", "Bash"),
        ("edit_file", "Edit"),
        ("write_file", "Write"),
        ("read_file", "Read"),
        ("view_file", "Read"),
        ("search_web", "WebSearch"),
        ("grep_search", "Grep"),
        ("find_by_name", "Glob"),
        ("invoke_subagent", "Agent"),
        ("custom_tool", "custom_tool"),
    ] {
        assert_eq!(map_antigravity_tool_name(src), expected);
    }

    for (src, expected) in [
        ("Bash", "Bash"),
        ("edit", "Edit"),
        ("WRITE", "Write"),
        ("Read", "Read"),
        ("glob", "Glob"),
        ("grep", "Grep"),
        ("webfetch", "WebFetch"),
        ("websearch", "WebSearch"),
        ("task", "Agent"),
        ("subagent", "Agent"),
        ("Other", "Other"),
    ] {
        assert_eq!(map_opencode_tool_name(src), expected);
    }

    let agy_raw =
        json!({"client": "antigravity", "hookEventName": "Stop", "continuationActive": true});
    let agy_parsed: UpstreamBridgePayload = serde_json::from_value(agy_raw).unwrap();
    assert_eq!(
        serde_json::to_value(&agy_parsed).unwrap()["client"],
        "antigravity"
    );
    let oc_raw = json!({"client": "opencode", "hook": "session.idle", "sessionID": "s1"});
    let oc_parsed: UpstreamBridgePayload = serde_json::from_value(oc_raw).unwrap();
    assert_eq!(
        serde_json::to_value(&oc_parsed).unwrap()["client"],
        "opencode"
    );
}

#[test]
fn antigravity_translation_dedupe_and_tag_unwrapping() {
    let root = Path::new("proj");
    assert_eq!(
        unwrap_user_request_tags("  <USER_REQUEST>\nhello\n</USER_REQUEST>  "),
        "hello"
    );
    assert_eq!(unwrap_user_request_tags("plain prompt"), "plain prompt");
    assert_eq!(map_fields(None, &[("a", "b")]), json!({}));
    assert_eq!(
        map_fields(Some(&json!({"a": 1, "b": 2})), &[("a", "b")]),
        json!({"a": 1, "b": 2})
    );
    assert!(resolve_antigravity_transcript_path("").is_none());
    assert!(resolve_antigravity_transcript_path("bad/path").is_none());

    let sig1 = antigravity_prompt_signature(root, "one");
    let sig2 = antigravity_prompt_signature(root, "two");
    assert_eq!(sig1.len(), 64);
    assert_ne!(sig1, sig2);

    // Empty prompt with invocationNum > 0 dedupes immediately.
    assert!(should_dedupe_antigravity_pre_invocation(
        &json!({"conversationId": "c/bad", "lastUserInput": "", "invocationNum": 2}),
        root
    ));

    let conv = format!("nhm-cov-{}", Uuid::new_v4().simple());
    let stamp = std::env::temp_dir().join(format!("agy-proj-hook-prompt-{conv}.txt"));
    let pre = json!({
        "hookEventName": "PreInvocation",
        "conversationId": conv,
        "lastUserInput": "<USER_REQUEST>\ncheck\n</USER_REQUEST>",
        "transcriptPath": "/custom/tx.jsonl"
    });
    let first = translate_antigravity_to_claude(&pre, root).unwrap();
    assert_eq!(first.claude_event, "UserPromptSubmit");
    assert_eq!(first.payload["prompt"], "check");
    assert_eq!(first.payload["transcript_path"], "/custom/tx.jsonl");
    assert!(!first.deduped);
    let second = translate_antigravity_to_claude(&pre, root).unwrap();
    assert!(second.deduped);
    let _ = fs::remove_file(&stamp);

    let ss = translate_antigravity_to_claude(&json!({}), root).unwrap();
    assert_eq!(ss.claude_event, "SessionStart");
    assert_eq!(ss.match_target, "startup");

    let post_err = translate_antigravity_to_claude(
        &json!({
            "hookEventName": "PostToolUse",
            "toolCall": {"name": "edit_file", "id": "t2", "args": {"Path": "a.rs"}},
            "error": "boom"
        }),
        root,
    )
    .unwrap();
    assert_eq!(post_err.payload["tool_response"]["is_error"], true);

    let stop = translate_antigravity_to_claude(
        &json!({"hookEventName": "Stop", "continuationActive": true}),
        root,
    )
    .unwrap();
    assert_eq!(stop.payload["stop_hook_active"], true);
    assert!(translate_antigravity_to_claude(&json!({"hookEventName": "Unknown"}), root).is_none());
}

#[test]
fn claude_result_translators_cover_allow_ask_deny_terminate_and_truncation() {
    assert_eq!(
        translate_claude_results_to_antigravity("PreToolUse", &[])["decision"],
        "allow"
    );
    let ask = vec![ClaudeHookExecutionResult {
        exit_code: 0,
        stdout: r#"{"hookSpecificOutput":{"permissionDecision":"ask"}}"#.into(),
        stderr: String::new(),
    }];
    assert_eq!(
        translate_claude_results_to_antigravity("PreToolUse", &ask)["decision"],
        "ask"
    );
    let deny_empty = vec![ClaudeHookExecutionResult {
        exit_code: 2,
        stdout: String::new(),
        stderr: String::new(),
    }];
    let agy_deny = translate_claude_results_to_antigravity("PreToolUse", &deny_empty);
    assert_eq!(agy_deny["decision"], "deny");
    assert_eq!(agy_deny["reason"], "Blocked by project hook");

    assert_eq!(
        translate_claude_results_to_antigravity("PostToolUse", &deny_empty),
        json!({})
    );
    assert_eq!(
        translate_claude_results_to_antigravity("Stop", &[])["decision"],
        Value::Null
    );
    let stop_block = translate_claude_results_to_antigravity("Stop", &deny_empty);
    assert_eq!(stop_block["decision"], "continue");
    assert_eq!(stop_block["reason"], "Continue requested by project hook");

    let hard_stop = vec![ClaudeHookExecutionResult {
        exit_code: 0,
        stdout: r#"{"continue":false}"#.into(),
        stderr: String::new(),
    }];
    let term = translate_claude_results_to_antigravity("PreInvocation", &hard_stop);
    assert_eq!(term["decision"], "terminate");
    assert_eq!(term["reason"], "Terminated by project hook");

    let big = "m".repeat(MAX_CONTEXT_CHARS + 20);
    let ss_res = vec![
        ClaudeHookExecutionResult {
            exit_code: 0,
            stdout: json!({"systemMessage": "one", "additionalContext": "one", "reason": "r"})
                .to_string(),
            stderr: String::new(),
        },
        ClaudeHookExecutionResult {
            exit_code: 0,
            stdout: format!("plain {big}"),
            stderr: String::new(),
        },
        ClaudeHookExecutionResult {
            exit_code: 2,
            stdout: String::new(),
            stderr: "err fallback".into(),
        },
    ];
    let injected = translate_claude_results_to_antigravity("SessionStart", &ss_res);
    let msg = injected["injectSteps"][0]["systemMessage"]["systemMessage"]
        .as_str()
        .unwrap();
    assert!(msg.ends_with("...(truncated)"));
    assert_eq!(
        translate_claude_results_to_antigravity("SessionStart", &[]),
        json!({})
    );
    assert_eq!(
        translate_claude_results_to_antigravity("Other", &[]),
        json!({})
    );
}

#[test]
fn opencode_translation_and_standalone_handler_collection_cover_edge_cases() {
    let root = Path::new("proj");
    assert_eq!(
        translate_opencode_to_claude(&json!({}), root)
            .unwrap()
            .claude_event,
        "SessionStart"
    );
    assert_eq!(
        translate_opencode_to_claude(
            &json!({"hook": "session.prompt", "prompt": {"text": "hi"}}),
            root
        )
        .unwrap()
        .payload["prompt"],
        "hi"
    );
    assert_eq!(
        translate_opencode_to_claude(&json!({"hook": "prompt", "prompt": "str prompt"}), root)
            .unwrap()
            .payload["prompt"],
        "str prompt"
    );
    let after = translate_opencode_to_claude(
        &json!({"hook": "tool.execute.after", "tool": "bash", "error": "fail"}),
        root,
    )
    .unwrap();
    assert_eq!(after.claude_event, "PostToolUse");
    assert_eq!(after.payload["tool_response"]["is_error"], true);
    let after_ok =
        translate_opencode_to_claude(&json!({"hook": "execute.after", "tool": "bash"}), root)
            .unwrap();
    assert_eq!(after_ok.payload["tool_response"], json!({}));
    assert_eq!(
        translate_opencode_to_claude(&json!({"hook": "session.idle"}), root)
            .unwrap()
            .claude_event,
        "Stop"
    );
    assert!(translate_opencode_to_claude(&json!({"hook": "unknown"}), root).is_none());

    let oc_empty = translate_claude_results_to_opencode(&[]);
    assert!(oc_empty.system_prompt.is_none());
    assert!(oc_empty.block_reason.is_none());
    assert!(oc_empty.hard_stop_reason.is_none());

    let oc_term = translate_claude_results_to_opencode(&[ClaudeHookExecutionResult {
        exit_code: 0,
        stdout: r#"{"continue":false,"reason":"stop now"}"#.into(),
        stderr: String::new(),
    }]);
    assert_eq!(oc_term.block_reason.as_deref(), Some("stop now"));
    assert_eq!(oc_term.hard_stop_reason.as_deref(), Some("stop now"));

    let dir = tempfile::tempdir().unwrap();
    let oc_dir = dir.path().join(".opencode");
    fs::create_dir_all(&oc_dir).unwrap();
    fs::write(
        oc_dir.join("numera-hooks.json"),
        "\u{FEFF}".to_owned()
            + &json!({
                "hooks": {
                    "PreToolUse": [
                        {"matcher": "[invalid", "hooks": [{"type": "command", "command": "skip-bad-re"}]},
                        {"type": "prompt", "command": "skip-non-cmd"},
                        {"type": "command", "command": "   "},
                        {"type": "command", "command": "nhm hook Flat --client opencode", "timeout": 0}
                    ]
                }
            })
            .to_string(),
    )
    .unwrap();
    let found = collect_bridge_handlers(dir.path(), "opencode", "PreToolUse", "Bash");
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].command, "nhm hook Flat --client opencode");
    assert_eq!(found[0].timeout_sec, DEFAULT_HANDLER_TIMEOUT_SEC);
}
