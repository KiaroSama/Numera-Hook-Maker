use super::*;
use serde_json::json;
use uuid::Uuid;

struct StateCleanup(Vec<PathBuf>);

impl Drop for StateCleanup {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = fs::remove_file(p);
            let _ = fs::remove_file(format!("{}.lock", p.to_string_lossy()));
        }
    }
}

#[test]
fn additional_summary_label_handles_defaults_quotes_and_word_boundaries() {
    assert!(test_additional_summary_label("ok **DONE**: yes", ""));
    assert!(test_additional_summary_label(
        "REMAINING: none",
        "DONE|REMAINING"
    ));
    assert!(!test_additional_summary_label("UNDONE: nope", "DONE"));
    assert!(!test_additional_summary_label(
        "\"DONE:\" 'REMAINING:' \u{00ab}DONE:\u{00bb}",
        ""
    ));
    assert!(!test_additional_summary_label(
        "note __CUSTOM__ : val",
        "CUSTOM"
    ));
    assert!(test_additional_summary_label(
        "note **CUSTOM** : val",
        "CUSTOM"
    ));
    assert!(!test_additional_summary_label("value", "[unclosed"));
}

#[test]
fn closing_declaration_line_handles_summary_bidi_fences_and_escaped_newlines() {
    assert!(get_closing_declaration_line("   ", "DONE", true).is_none());

    let text = "\u{200f}\u{2067}DONE: finished\u{2069}\n    REMAINING: indented\n~~~\nSkills used: inside\n~~~\n> Skills used: quoted\nSkills used: real-skill";
    assert_eq!(
        get_closing_declaration_line(text, "DONE", true),
        Some(" finished".into())
    );
    assert!(get_closing_declaration_line(text, "REMAINING", true).is_none());
    assert_eq!(
        get_closing_declaration_line(text, r"Skills[ \t]+used", false),
        Some(" real-skill".into())
    );

    // Summary line containing a second summary label is skipped.
    assert!(get_closing_declaration_line("DONE: ok REMAINING: none", "DONE", true).is_none());
    // Escaped \n splits when summary_label is false.
    assert_eq!(
        get_closing_declaration_line(
            "first line\\n**MCP used:** Context7",
            r"MCP[ \t]+used",
            false
        ),
        Some("** Context7".into())
    );
    // Closing fence with trailing non-whitespace does not close the fence.
    let unclosed = "```\nSkills used: a\n```js\nSkills used: b";
    assert!(get_closing_declaration_line(unclosed, r"Skills[ \t]+used", false).is_none());
}

#[test]
fn test_closing_declaration_covers_all_reason_codes() {
    let absent = test_closing_declaration("no label here", "MCP used", true);
    assert!(!absent.present);
    assert_eq!(absent.reason, "absent");

    let empty = test_closing_declaration("MCP used:   ", "MCP used", true);
    assert!(empty.present);
    assert!(!empty.substantive);
    assert_eq!(empty.reason, "empty");

    for ph in ["TBD", "n/a", "<fill in>", "..."] {
        let res = test_closing_declaration(&format!("MCP used: {ph}"), "MCP used", true);
        assert_eq!(res.reason, "placeholder", "input={ph}");
        assert!(!res.substantive);
    }

    let disallowed = test_closing_declaration("MCP used: none - pure edit", "MCP used", false);
    assert_eq!(disallowed.reason, "none-without-reason");
    let short_rest = test_closing_declaration("MCP used: none - x", "MCP used", true);
    assert_eq!(short_rest.reason, "none-without-reason");
    let placeholder_rest = test_closing_declaration("MCP used: none - tbd", "MCP used", true);
    assert_eq!(placeholder_rest.reason, "none-without-reason");

    let ok = test_closing_declaration("MCP used: none - pure doc edit", "MCP used", true);
    assert!(ok.substantive);
    assert_eq!(ok.reason, "ok");
    assert_eq!(ok.value, "none - pure doc edit");
}

#[test]
fn task_closing_evidence_persists_truncated_summary_and_appends_on_followup() {
    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path().to_str().unwrap();
    let session = format!("s-ev-{}", Uuid::new_v4().simple());
    let mut cleanup = StateCleanup(Vec::new());

    let unknown = json!({"cwd": cwd, "session_id": session, "hook_event_name": "Stop"});
    assert!(!get_task_closing_evidence(&unknown).known);

    let big_body = "x".repeat(MAX_PUBLISHED_SUMMARY_CHARS + 100);
    let summary_text = format!("{big_body}\nDONE: shipped\nREMAINING: none - complete");
    let first_input = json!({
        "cwd": cwd,
        "session_id": session,
        "hook_event_name": "Stop",
        "last_assistant_message": summary_text,
    });
    let pub_path = get_published_summary_path(&first_input).unwrap();
    cleanup.0.push(pub_path.clone());
    if let Some(ledger) = get_stop_ledger_path(cwd) {
        cleanup.0.push(ledger);
    }

    let ev1 = get_task_closing_evidence(&first_input);
    assert!(ev1.known);
    assert_eq!(ev1.source, "event");
    let cached = fs::read_to_string(&pub_path).unwrap();
    assert_eq!(cached.chars().count(), MAX_PUBLISHED_SUMMARY_CHARS);

    // Mark summary published in ledger so follow-up correction combines with cached summary.
    crate::stop_ledger_closing::set_task_summary_published(&first_input);
    let followup = json!({
        "cwd": cwd,
        "session_id": session,
        "hook_event_name": "Stop",
        "last_assistant_message": "Fixed the typo.",
    });
    let ev2 = get_task_closing_evidence(&followup);
    assert!(ev2.known);
    assert_eq!(ev2.source, "event+published");
    assert!(ev2.text.contains("Fixed the typo."));
    assert!(ev2.text.contains("DONE: shipped"));
}

#[test]
fn transcript_tool_evidence_parses_all_event_kinds_and_guards_limits() {
    let dir = tempfile::tempdir().unwrap();
    assert!(!get_transcript_tool_evidence(&dir.path().join("missing.jsonl"), 1024).ok);
    assert!(!get_transcript_tool_evidence(dir.path(), 1024).ok);

    let file = dir.path().join("transcript.jsonl");
    let long_content = "c".repeat(MAX_ADDED_CHARS + 50);
    let lines = [
        json!({"isCompactSummary": true}).to_string(),
        "{bad json".to_owned(),
        json!({"type": "user", "message": {"content": "<system-reminder>hide</system-reminder>add a new dashboard screen"}}).to_string(),
        json!({"type": "user", "message": {"content": [{"type": "text", "text": "part one"}]}}).to_string(),
        json!({"type": "assistant", "message": {"content": "not-an-array"}}).to_string(),
        json!({"type": "assistant", "message": {"content": [
            {"type": "text", "text": "ignored"},
            {"type": "tool_use", "name": "Skill", "input": {"skill": "rust-review"}},
            {"type": "tool_use", "name": "Read", "input": {"file_path": "a.rs"}},
            {"type": "tool_use", "name": "Edit", "input": {"file_path": "b.rs", "new_string": "updated"}},
            {"type": "tool_use", "name": "Write", "input": {"file_path": "c.rs", "content": long_content}},
            {"type": "tool_use", "name": "NotebookEdit", "input": {"notebook_path": "d.ipynb", "new_string": "cell"}},
            {"type": "tool_use", "name": "Bash", "input": {"command": "echo hi"}},
            {"type": "tool_use", "name": "mcp__plugin_synapse__memory_write", "input": {"fact": "x"}},
            {"type": "tool_use", "name": "mcp__Codebase-Memory-mcp__index_repository", "input": {"path": "."}},
            {"type": "tool_use", "name": "UnknownTool", "input": {"foo": "bar"}},
            {"type": "tool_use", "name": "Read", "input": {}}
        ]}}).to_string(),
    ];
    fs::write(&file, format!("{}\n", lines.join("\n"))).unwrap();

    let partial = get_transcript_tool_evidence(&file, 10);
    assert!(partial.ok);
    assert!(partial.partial);
    assert!(partial.events.is_empty());

    let parsed = get_transcript_tool_evidence(&file, 1_000_000);
    assert!(parsed.ok);
    assert!(!parsed.partial);
    let kinds: Vec<TranscriptEventKind> = parsed.events.iter().map(|e| e.kind.clone()).collect();
    assert_eq!(
        kinds,
        vec![
            TranscriptEventKind::Compact,
            TranscriptEventKind::Prompt,
            TranscriptEventKind::Prompt,
            TranscriptEventKind::Skill,
            TranscriptEventKind::Read,
            TranscriptEventKind::Write,
            TranscriptEventKind::Write,
            TranscriptEventKind::Write,
            TranscriptEventKind::Shell,
            TranscriptEventKind::Synapse,
            TranscriptEventKind::Cbm,
        ]
    );
    assert_eq!(parsed.events[1].value, "add a new dashboard screen");
    assert_eq!(parsed.events[6].added.chars().count(), MAX_ADDED_CHARS);
    assert_eq!(parsed.events[7].value, "d.ipynb");
    assert_eq!(parsed.events[9].value, "write");
    assert_eq!(parsed.events[10].value, "index_repository");
}

#[test]
fn structural_refresh_finding_and_gate_fingerprint_work_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path().to_str().unwrap();
    let no_cwd = json!({"session_id": "s-sr"});
    assert!(
        get_structural_refresh_finding(
            &no_cwd,
            &[],
            &TranscriptEventKind::Cbm,
            "index_repository",
            "Graph",
            "IGNORE_ME",
        )
        .is_none()
    );

    let long_prompt = format!("add a new feature {}", "z".repeat(140));
    let outside = dir
        .path()
        .parent()
        .unwrap_or(dir.path())
        .join(format!("outside-{}.rs", Uuid::new_v4().simple()));
    let events = vec![
        TranscriptToolEvent {
            kind: TranscriptEventKind::Prompt,
            value: "IGNORE_ME add a new feature".into(),
            added: String::new(),
        },
        TranscriptToolEvent {
            kind: TranscriptEventKind::Prompt,
            value: long_prompt,
            added: String::new(),
        },
        TranscriptToolEvent {
            kind: TranscriptEventKind::Write,
            value: ".ai/memory.md".into(),
            added: String::new(),
        },
        TranscriptToolEvent {
            kind: TranscriptEventKind::Write,
            value: outside.to_string_lossy().into_owned(),
            added: String::new(),
        },
        TranscriptToolEvent {
            kind: TranscriptEventKind::Write,
            value: "src/a.rs".into(),
            added: String::new(),
        },
        TranscriptToolEvent {
            kind: TranscriptEventKind::Write,
            value: "src/b.rs".into(),
            added: String::new(),
        },
        TranscriptToolEvent {
            kind: TranscriptEventKind::Write,
            value: dir.path().join("src/c.rs").to_string_lossy().into_owned(),
            added: String::new(),
        },
    ];
    let input = json!({
        "cwd": cwd,
        "session_id": "s-sr",
        "last_assistant_message": "done",
    });
    let finding = get_structural_refresh_finding(
        &input,
        &events,
        &TranscriptEventKind::Cbm,
        "index_repository",
        "Codebase Memory",
        "IGNORE_ME",
    )
    .unwrap();
    assert_eq!(finding.edit_count, 3);
    assert!(finding.first_prompt.ends_with("..."));
    assert_eq!(finding.fingerprint.len(), 10);

    // Exempt declaration suppresses the finding.
    let exempt = json!({
        "cwd": cwd,
        "session_id": "s-sr",
        "last_assistant_message": "Codebase Memory: Not refreshed: offline test run",
    });
    assert!(
        get_structural_refresh_finding(
            &exempt,
            &events,
            &TranscriptEventKind::Cbm,
            "index_repository",
            "Codebase Memory",
            "IGNORE_ME",
        )
        .is_none()
    );

    // Refresh after last edit suppresses the finding.
    let mut refreshed = events;
    refreshed.push(TranscriptToolEvent {
        kind: TranscriptEventKind::Cbm,
        value: "index_repository".into(),
        added: String::new(),
    });
    assert!(
        get_structural_refresh_finding(
            &input,
            &refreshed,
            &TranscriptEventKind::Cbm,
            "index_repository",
            "Codebase Memory",
            "IGNORE_ME",
        )
        .is_none()
    );

    // Gate fingerprint dedupes identical fingerprints and admits new ones.
    let gate_name = format!("CovGate-{}", Uuid::new_v4().simple());
    let mut cleanup = StateCleanup(Vec::new());
    if let Some(sdir) = hookmaker_state_dir() {
        cleanup.0.push(sdir.join(format!(
            "{gate_name}-gate-{}.txt",
            crate::stop_ledger::get_local_project_key(cwd)
        )));
    }
    assert!(test_new_gate_fingerprint(&gate_name, cwd, "fp-1"));
    assert!(!test_new_gate_fingerprint(&gate_name, cwd, "fp-1"));
    assert!(test_new_gate_fingerprint(&gate_name, cwd, "fp-2"));
}
