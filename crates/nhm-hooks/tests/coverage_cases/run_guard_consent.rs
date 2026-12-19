use std::fs;
use std::path::PathBuf;

use nhm_core::paths::normalize_path;
use nhm_protocol::client::{ClientId, HookInput};
use nhm_protocol::client_override::push_hook_client_override;
use nhm_protocol::task_identity::{get_task_prompt_fingerprint, get_task_scope};
use serde_json::json;
use tempfile::tempdir;

use super::{get_local_ci_consent, unwrap_antigravity_user_request};

struct TaskFileGuard {
    path: PathBuf,
}

impl Drop for TaskFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn write_task(
    input: &HookInput,
    phase: &str,
    client: &str,
    session_id: &str,
    dispatch_id: &str,
    prompt_fp: &str,
) -> Option<TaskFileGuard> {
    let val = input.to_value();
    let scope = get_task_scope(Some(&val))?;
    let path = PathBuf::from(&scope.path);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).ok()?;
    }
    let doc = json!({
        "schema": 2,
        "sessionId": session_id,
        "client": client,
        "taskId": "task-1",
        "dispatchId": dispatch_id,
        "promptFingerprint": prompt_fp,
        "phase": phase,
        "blockFingerprints": [],
        "turnIds": [],
    });
    fs::write(&path, doc.to_string()).ok()?;
    Some(TaskFileGuard { path })
}

#[test]
fn unwrap_antigravity_user_request_extracts_body_only_when_wrapped() {
    assert_eq!(
        unwrap_antigravity_user_request("<USER_REQUEST>\nhello world\n</USER_REQUEST>"),
        "hello world"
    );
    assert_eq!(unwrap_antigravity_user_request("plain text"), "plain text");
}

#[test]
fn local_consent_validates_claude_antigravity_and_codex_transcript_turns() {
    let dir = tempdir().unwrap();
    let root = normalize_path(&dir.path().to_string_lossy());
    let tx = dir.path().join("transcript.jsonl");

    assert_eq!(get_local_ci_consent(None, &root), "");

    let _claude_guard = push_hook_client_override(Some(ClientId::Claude));
    let prompt_all = format!("::allow-local-ci \"{root}\" all");
    let fp_all = get_task_prompt_fingerprint(&prompt_all);

    let input = HookInput::from_value(json!({
        "session_id": "cov-consent-claude",
        "cwd": root,
        "transcript_path": tx.to_string_lossy(),
    }))
    .unwrap();

    // Missing task record -> denied.
    assert_eq!(get_local_ci_consent(Some(&input), &root), "");

    // Non-working phase -> denied.
    let _t = write_task(&input, "idle", "claude", "cov-consent-claude", "", &fp_all).unwrap();
    assert_eq!(get_local_ci_consent(Some(&input), &root), "");

    // Working task + relative/missing/empty transcript -> denied.
    let _t = write_task(
        &input,
        "working",
        "claude",
        "cov-consent-claude",
        "",
        &fp_all,
    )
    .unwrap();
    let rel_in = HookInput::from_value(json!({
        "session_id": "cov-consent-claude",
        "cwd": root,
        "transcript_path": "relative.jsonl",
    }))
    .unwrap();
    assert_eq!(get_local_ci_consent(Some(&rel_in), &root), "");
    assert_eq!(get_local_ci_consent(Some(&input), &root), "");
    fs::write(&tx, "").unwrap();
    assert_eq!(get_local_ci_consent(Some(&input), &root), "");

    // Invalid JSON tail line -> denied.
    fs::write(&tx, "{not-json").unwrap();
    assert_eq!(get_local_ci_consent(Some(&input), &root), "");

    // Valid Claude string user turn with `all` -> normalized to `ci`.
    let tool_skip = json!({"type":"user","toolUseResult":{"ok":true},"message":{"role":"user","content":"ignored"}});
    let valid_claude = json!({
        "type":"user","sessionId":"cov-consent-claude","cwd":root,
        "message":{"role":"user","content":prompt_all}
    });
    fs::write(&tx, format!("{valid_claude}\n{tool_skip}\n")).unwrap();
    assert_eq!(get_local_ci_consent(Some(&input), &root), "ci");

    // Claude single-element text array with `test`.
    let prompt_test = format!("::allow-local-ci \"{root}\" test");
    let fp_test = get_task_prompt_fingerprint(&prompt_test);
    let _t = write_task(
        &input,
        "working",
        "claude",
        "cov-consent-claude",
        "",
        &fp_test,
    )
    .unwrap();
    fs::write(
        &tx,
        json!({
            "type":"user","sessionId":"cov-consent-claude","cwd":root,
            "message":{"role":"user","content":[{"type":"text","text":prompt_test}]}
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(get_local_ci_consent(Some(&input), &root), "test");

    // Wrong cwd inside transcript -> denied.
    fs::write(
        &tx,
        json!({
            "type":"user","sessionId":"cov-consent-claude","cwd":"/other/root",
            "message":{"role":"user","content":prompt_test}
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(get_local_ci_consent(Some(&input), &root), "");

    // Annotated text part -> denied.
    fs::write(
        &tx,
        json!({
            "type":"user","sessionId":"cov-consent-claude","cwd":root,
            "message":{"role":"user","content":[{"type":"text","text":prompt_test,"annotations":["a"]}]}
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(get_local_ci_consent(Some(&input), &root), "");

    // Antigravity USER_INPUT with USER_EXPLICIT + <USER_REQUEST> wrapper.
    let prompt_build = format!("::allow-local-ci \"{root}\" build");
    let fp_build = get_task_prompt_fingerprint(&prompt_build);
    let _t = write_task(
        &input,
        "working",
        "claude",
        "cov-consent-claude",
        "",
        &fp_build,
    )
    .unwrap();
    let wrapped = format!("<USER_REQUEST>\n{prompt_build}\n</USER_REQUEST>");
    let skip_non_explicit = json!({"type":"USER_INPUT","source":"SYSTEM","content":"ignored"});
    fs::write(
        &tx,
        format!(
            "{}\n{}\n",
            json!({"type":"USER_INPUT","source":"USER_EXPLICIT","content":wrapped}),
            skip_non_explicit
        ),
    )
    .unwrap();
    assert_eq!(get_local_ci_consent(Some(&input), &root), "build");

    // Codex client checks turn_id == dispatch_id and reads event_msg/user_message.
    drop(_claude_guard);
    let _codex_guard = push_hook_client_override(Some(ClientId::Codex));
    let codex_in = HookInput::from_value(json!({
        "session_id": "cov-consent-codex",
        "turn_id": "turn-42",
        "cwd": root,
        "transcript_path": tx.to_string_lossy(),
    }))
    .unwrap();
    let _tc = write_task(
        &codex_in,
        "working",
        "codex",
        "cov-consent-codex",
        "turn-wrong",
        &fp_build,
    )
    .unwrap();
    assert_eq!(get_local_ci_consent(Some(&codex_in), &root), "");

    let _tc = write_task(
        &codex_in,
        "working",
        "codex",
        "cov-consent-codex",
        "turn-42",
        &fp_build,
    )
    .unwrap();
    fs::write(
        &tx,
        format!(
            "{}\n{}\n",
            json!({"type":"event_msg","payload":{"type":"user_message","message":prompt_build}}),
            json!({"type":"event_msg","payload":{"type":"agent_message","message":"skip"}})
        ),
    )
    .unwrap();
    assert_eq!(get_local_ci_consent(Some(&codex_in), &root), "build");

    // Prompt fingerprint mismatch -> denied.
    let _tc = write_task(
        &codex_in,
        "working",
        "codex",
        "cov-consent-codex",
        "turn-42",
        "mismatch-fp",
    )
    .unwrap();
    assert_eq!(get_local_ci_consent(Some(&codex_in), &root), "");
}
