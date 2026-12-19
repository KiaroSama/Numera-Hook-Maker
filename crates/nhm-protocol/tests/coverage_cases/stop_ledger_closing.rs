use super::*;
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use uuid::Uuid;

struct LedgerCleanup(Vec<PathBuf>);

impl Drop for LedgerCleanup {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = fs::remove_file(p);
            let _ = fs::remove_file(format!("{}.lock", p.to_string_lossy()));
        }
    }
}

#[test]
fn evidence_transcript_path_selects_field_by_event_name() {
    let stop = json!({"hook_event_name": "Stop", "transcript_path": "/t.jsonl", "agent_transcript_path": "/a.jsonl"});
    assert_eq!(get_evidence_transcript_path(&stop), "/t.jsonl");
    let sub = json!({"hook_event_name": "SubagentStop", "transcript_path": "/t.jsonl", "agent_transcript_path": "/a.jsonl"});
    assert_eq!(get_evidence_transcript_path(&sub), "/a.jsonl");
    let non_str = json!({"hook_event_name": "Stop", "transcript_path": 123});
    assert!(get_evidence_transcript_path(&non_str).is_empty());
}

#[test]
fn last_assistant_text_handles_all_record_types_and_truncation() {
    assert!(get_last_assistant_text_from_jsonl("   ", false).is_none());
    assert!(get_last_assistant_text_from_jsonl("partial-only", true).is_none());
    assert!(get_last_assistant_text_from_jsonl("not json", false).is_none());
    assert!(get_last_assistant_text_from_jsonl("[]", false).is_none());

    // Assistant with string content and trailing skippable records.
    let tail_str = [
        "partial-head",
        &format!(
            "\u{FEFF}{}",
            json!({"type": "assistant", "message": {"content": "hello world"}})
        ),
        &json!({"type": "progress"}).to_string(),
        &json!({"type": "file-history-snapshot"}).to_string(),
        &json!({"type": "queue-operation"}).to_string(),
    ]
    .join("\n");
    assert_eq!(
        get_last_assistant_text_from_jsonl(&tail_str, true),
        Some("hello world".into())
    );

    // Assistant with array content (string + text + output_text).
    let arr_line = json!({
        "type": "assistant",
        "message": {"content": [
            "s1",
            {"type": "text", "text": "s2"},
            {"type": "output_text", "text": "s3"},
            {"type": "thinking", "text": "ignored"}
        ]}
    })
    .to_string();
    assert_eq!(
        get_last_assistant_text_from_jsonl(&arr_line, false),
        Some("s1\ns2\ns3".into())
    );

    // Assistant with single object content; empty content returns None.
    let obj_line = json!({
        "type": "assistant",
        "message": {"content": {"type": "text", "text": "single"}}
    })
    .to_string();
    assert_eq!(
        get_last_assistant_text_from_jsonl(&obj_line, false),
        Some("single".into())
    );
    let empty_line = json!({"type": "assistant", "message": {"content": []}}).to_string();
    assert!(get_last_assistant_text_from_jsonl(&empty_line, false).is_none());

    // response_item message assistant vs wrong role; event_msg agent_message vs wrong type/empty.
    let resp_ok = json!({
        "type": "response_item",
        "payload": {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "resp ok"}]}
    })
    .to_string();
    assert_eq!(
        get_last_assistant_text_from_jsonl(&resp_ok, false),
        Some("resp ok".into())
    );
    let resp_user = json!({
        "type": "response_item",
        "payload": {"type": "message", "role": "user", "content": "nope"}
    })
    .to_string();
    assert!(get_last_assistant_text_from_jsonl(&resp_user, false).is_none());

    let ev_ok = json!({"type": "event_msg", "payload": {"type": "agent_message", "message": "codex reply"}}).to_string();
    assert_eq!(
        get_last_assistant_text_from_jsonl(&ev_ok, false),
        Some("codex reply".into())
    );
    let ev_empty =
        json!({"type": "event_msg", "payload": {"type": "agent_message", "message": "  "}})
            .to_string();
    assert!(get_last_assistant_text_from_jsonl(&ev_empty, false).is_none());
    let ev_wrong =
        json!({"type": "event_msg", "payload": {"type": "other", "message": "x"}}).to_string();
    assert!(get_last_assistant_text_from_jsonl(&ev_wrong, false).is_none());

    // user / unknown record stops scan returning None.
    let user_last = [
        json!({"type": "assistant", "message": {"content": "old"}}).to_string(),
        json!({"type": "user", "message": {"content": "new"}}).to_string(),
    ]
    .join("\n");
    assert!(get_last_assistant_text_from_jsonl(&user_last, false).is_none());
    let unknown = json!({"type": "mystery"}).to_string();
    assert!(get_last_assistant_text_from_jsonl(&unknown, false).is_none());
}

#[test]
fn closing_assistant_text_reads_event_and_transcript_tail_safely() {
    let direct_ok = json!({"last_assistant_message": "done"});
    assert_eq!(
        get_closing_assistant_text(&direct_ok, 1024),
        ClosingAssistantText {
            text: "done".into(),
            source: "event".into(),
            known: true,
        }
    );
    let direct_empty = json!({"last_assistant_message": "   "});
    assert!(!get_closing_assistant_text(&direct_empty, 1024).known);
    assert!(!get_closing_assistant_text(&json!({}), 0).known);
    assert!(!get_closing_assistant_text(&json!({}), MAX_TAIL_BYTES + 1).known);
    assert!(!get_closing_assistant_text(&json!({}), 1024).known);

    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.jsonl");
    assert!(!get_closing_assistant_text(&json!({"transcript_path": missing}), 1024).known);

    let empty = dir.path().join("empty.jsonl");
    fs::write(&empty, "").unwrap();
    assert!(!get_closing_assistant_text(&json!({"transcript_path": empty}), 1024).known);

    let tx = dir.path().join("tx.jsonl");
    let first = json!({"type": "assistant", "message": {"content": "a".repeat(200)}}).to_string();
    let second = json!({"type": "assistant", "message": {"content": "tail answer"}}).to_string();
    fs::write(&tx, format!("{first}\n{second}\n")).unwrap();
    let from_tail = get_closing_assistant_text(&json!({"transcript_path": tx}), 120);
    assert!(from_tail.known);
    assert_eq!(from_tail.source, "transcript");
    assert_eq!(from_tail.text, "tail answer");

    // Truncated window without a newline after offset yields unknown.
    let no_nl = get_closing_assistant_text(&json!({"transcript_path": tx}), 10);
    assert!(!no_nl.known);

    // Invalid UTF-8 yields unknown.
    let bad_utf8 = dir.path().join("bad.jsonl");
    fs::write(&bad_utf8, [0xff_u8, 0xfe, 0xfd]).unwrap();
    assert!(!get_closing_assistant_text(&json!({"transcript_path": bad_utf8}), 64).known);
}

#[test]
fn summary_published_detection_and_finalization_clause_round_trip() {
    assert!(!test_closing_summary_published("   "));
    assert!(!test_closing_summary_published("DONE: ok"));
    assert!(test_closing_summary_published(
        "\u{200f}\u{2067}**DONE**: ok\u{2069}\n- __REMAINING__: none"
    ));
    assert!(!test_closing_summary_published(
        "```\nDONE: ok\nREMAINING: none\n```"
    ));
    assert!(!test_closing_summary_published(
        "> DONE: ok\n    REMAINING: none"
    ));
    assert!(!test_closing_summary_published(
        "DONE: ok REMAINING: none\nREMAINING: none"
    ));
    assert!(test_closing_summary_published(
        "~~~\ncode\n~~~\nDONE: ok\nREMAINING: `none`"
    ));

    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path().to_str().unwrap();
    let session = format!("s-fin-{}", Uuid::new_v4().simple());
    let _cleanup = LedgerCleanup(get_stop_ledger_path(cwd).into_iter().collect());

    let unpub = json!({
        "cwd": cwd,
        "session_id": session,
        "hook_event_name": "Stop",
        "last_assistant_message": "still working"
    });
    assert!(!test_task_summary_already_published(&unpub));
    assert!(get_stop_finalization_clause(&unpub).contains("no DONE / REMAINING"));

    let pub_ev = json!({
        "cwd": cwd,
        "session_id": session,
        "hook_event_name": "Stop",
        "last_assistant_message": "DONE: done\nREMAINING: none"
    });
    assert!(get_stop_finalization_clause(&pub_ev).contains("CORRECTION only"));
    assert!(test_task_summary_already_published(&unpub));
    assert!(get_stop_finalization_clause(&unpub).contains("CORRECTION only"));
}
