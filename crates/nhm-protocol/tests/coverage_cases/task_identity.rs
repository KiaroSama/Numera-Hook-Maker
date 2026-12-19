use super::*;
use crate::client_override::push_hook_client_override;
use serde_json::json;

struct StateCleanup(Vec<PathBuf>);

impl Drop for StateCleanup {
    fn drop(&mut self) {
        for p in &self.0 {
            let _ = fs::remove_file(p);
            let _ = fs::remove_file(append_extension(p, ".lock"));
        }
    }
}

#[test]
fn fingerprint_and_scope_validate_inputs() {
    assert!(get_task_prompt_fingerprint("  \r\n").is_empty());
    assert_eq!(
        get_task_prompt_fingerprint("hello\r\n"),
        get_task_prompt_fingerprint("hello")
    );
    assert_eq!(get_task_prompt_fingerprint("hello").len(), 64);

    let _guard = push_hook_client_override(Some(ClientId::OpenCode));
    assert!(get_task_scope(None).is_none());
    assert!(get_task_scope(Some(&json!({"cwd": "/p"}))).is_none());
    assert!(get_task_scope(Some(&json!({"session_id": "s"}))).is_none());

    let scope = get_task_scope(Some(&json!({"cwd": "/proj", "session_id": "s1"}))).unwrap();
    assert_eq!(scope.client, "opencode");
    assert_eq!(scope.session, "s1");
    assert!(scope.path.contains("TaskIdentity-"));
}

#[test]
fn task_identity_state_classifies_corrupt_and_unsupported_records() {
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join("missing.json");
    assert_eq!(get_task_identity_state(&missing), RecordState::Absent);
    assert_eq!(RecordState::Absent.label(), "absent");
    assert_eq!(RecordState::Unsupported.label(), "unsupported");
    assert_eq!(RecordState::Corrupt.label(), "corrupt");
    assert!(read_task_identity_record(&missing).is_none());
    assert_eq!(get_task_identity_state(dir.path()), RecordState::Corrupt);

    let file = dir.path().join("rec.json");
    let valid = json!({
        "schema": 2,
        "sessionId": "s1",
        "client": "opencode",
        "taskId": "t1",
        "dispatchId": "d1",
        "promptFingerprint": "fp",
        "phase": "working",
        "blockFingerprints": [],
        "turnIds": ["d1"]
    });
    fs::write(&file, format!("\u{FEFF}{valid}")).unwrap();
    assert!(read_task_identity_record(&file).is_some());

    let unsup = json!({"schema": 99});
    fs::write(&file, unsup.to_string()).unwrap();
    assert_eq!(get_task_identity_state(&file), RecordState::Unsupported);

    let too_many: Vec<String> = (0..=TASK_IDENTITY_MAX_ARRAY_LEN)
        .map(|i| format!("t{i}"))
        .collect();
    let too_long = vec!["x".repeat(TASK_IDENTITY_MAX_ELEMENT_LEN + 1)];
    for bad in [
        "".to_owned(),
        "{bad".to_owned(),
        "[]".to_owned(),
        "{}".to_owned(),
        json!({"schema": 2, "sessionId": "s1"}).to_string(),
        json!({"schema": 2, "sessionId": "", "client": "opencode", "taskId": "t1", "dispatchId": "d1", "promptFingerprint": "fp", "phase": "working", "blockFingerprints": [], "turnIds": []}).to_string(),
        json!({"schema": 2, "sessionId": "s1", "client": "bogus", "taskId": "t1", "dispatchId": "d1", "promptFingerprint": "fp", "phase": "working", "blockFingerprints": [], "turnIds": []}).to_string(),
        json!({"schema": 2, "sessionId": "s1", "client": "opencode", "taskId": "t1", "dispatchId": "d1", "promptFingerprint": "fp", "phase": "invalid", "blockFingerprints": [], "turnIds": []}).to_string(),
        json!({"schema": 2, "sessionId": "s1", "client": "opencode", "taskId": "t1", "dispatchId": "d1", "promptFingerprint": "fp", "phase": "working", "blockFingerprints": too_many, "turnIds": []}).to_string(),
        json!({"schema": 2, "sessionId": "s1", "client": "opencode", "taskId": "t1", "dispatchId": "d1", "promptFingerprint": "fp", "phase": "working", "blockFingerprints": [], "turnIds": too_long}).to_string(),
    ] {
        fs::write(&file, bad).unwrap();
        assert_eq!(get_task_identity_state(&file), RecordState::Corrupt);
    }

    fs::write(&file, vec![b' '; (TASK_IDENTITY_MAX_BYTES + 1) as usize]).unwrap();
    assert_eq!(get_task_identity_state(&file), RecordState::Corrupt);
}

#[test]
fn task_boundary_continuation_token_stop_phase_and_capacity_limits() {
    let _guard = push_hook_client_override(Some(ClientId::OpenCode));
    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path().to_str().unwrap();
    let session = format!("s-tid-{}", Uuid::new_v4().simple());
    let scope = get_task_scope(Some(&json!({"cwd": cwd, "session_id": session}))).unwrap();
    let rec_path = PathBuf::from(&scope.path);
    let _cleanup = StateCleanup(vec![rec_path.clone()]);

    // Non-boundary event and Stop on absent record do nothing.
    let mut ignored =
        json!({"cwd": cwd, "session_id": session, "hook_event_name": "PreToolUse", "prompt": "hi"});
    register_user_task_boundary(&mut ignored);
    assert!(!rec_path.exists());

    let mut stop_absent = json!({"cwd": cwd, "session_id": session, "hook_event_name": "Stop"});
    register_user_task_boundary(&mut stop_absent);
    assert!(!rec_path.exists());

    // Empty prompt and oversized turn_id are ignored.
    let mut empty_prompt = json!({"cwd": cwd, "session_id": session, "hook_event_name": "UserPromptSubmit", "prompt": "   "});
    register_user_task_boundary(&mut empty_prompt);
    assert!(!rec_path.exists());
    let mut huge_turn = json!({"cwd": cwd, "session_id": session, "hook_event_name": "UserPromptSubmit", "prompt": "hi", "turn_id": "t".repeat(TASK_IDENTITY_MAX_ELEMENT_LEN + 1)});
    register_user_task_boundary(&mut huge_turn);
    assert!(!rec_path.exists());

    // Mint task via user_prompt fallback.
    let mut submit = json!({"cwd": cwd, "session_id": session, "hook_event_name": "UserPromptSubmit", "user_prompt": "build feature", "turn_id": "turn-1"});
    register_user_task_boundary(&mut submit);
    let id1 = get_current_user_task_identity(&submit);
    assert!(!id1.degraded);
    assert!(!id1.task_id.is_empty());

    // Unknown turn_id degrades lookup; duplicate turn_id is idempotent.
    let wrong_turn = json!({"cwd": cwd, "session_id": session, "turn_id": "turn-unknown"});
    assert!(get_current_user_task_identity(&wrong_turn).degraded);
    register_user_task_boundary(&mut submit);
    assert_eq!(get_current_user_task_identity(&submit).task_id, id1.task_id);

    // Continuation with header mints token and preserves task_id on replay.
    let cont = register_task_continuation(&submit, "fix lint", true);
    assert!(cont.ok);
    let cont_text = cont.text.unwrap();
    assert!(cont_text.starts_with("[HOOKMAKER-CORRECTION:"));
    let mut replay = json!({"cwd": cwd, "session_id": session, "hook_event_name": "UserPromptSubmit", "prompt": cont_text, "turn_id": "turn-2"});
    register_user_task_boundary(&mut replay);
    assert_eq!(get_current_user_task_identity(&replay).task_id, id1.task_id);

    // Legacy block fingerprint registration without header.
    add_task_block_fingerprint(&replay, "legacy block");
    let rec = read_task_identity_record(&rec_path).unwrap();
    assert_eq!(rec.block_fingerprints.len(), 1);

    // Stop updates phase to stopped.
    let mut stop =
        json!({"cwd": cwd, "session_id": session, "hook_event_name": "Stop", "turn_id": "turn-2"});
    register_user_task_boundary(&mut stop);
    assert_eq!(
        read_task_identity_record(&rec_path).unwrap().phase,
        "stopped"
    );

    // Exhaust receipt capacity (16) and verify capacity failure.
    for i in 0..(TASK_IDENTITY_MAX_BLOCK_FINGERPRINTS - 1) {
        assert!(register_task_continuation(&replay, &format!("reason-{i}"), false).ok);
    }
    let over = register_task_continuation(&replay, "reason-overflow", false);
    assert!(!over.ok);
    assert_eq!(over.state, "capacity");

    // Corrupt file sets hookmaker_identity_error on submit.
    fs::write(&rec_path, "{corrupt").unwrap();
    let mut submit_corrupt = json!({"cwd": cwd, "session_id": session, "hook_event_name": "UserPromptSubmit", "prompt": "new", "turn_id": "turn-3"});
    register_user_task_boundary(&mut submit_corrupt);
    assert_eq!(submit_corrupt["hookmaker_identity_error"], "corrupt");
    assert!(!register_task_continuation(&submit_corrupt, "x", false).ok);
}
