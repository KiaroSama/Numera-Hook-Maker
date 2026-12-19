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

#[test]
fn local_consent_supports_multiline_antigravity_case_and_multipart_text() {
    let dir = tempdir().unwrap();
    let root = normalize_path(&dir.path().to_string_lossy());
    let sub = dir.path().join("crates/app");
    fs::create_dir_all(&sub).unwrap();
    let sub_root = normalize_path(&sub.to_string_lossy());
    let tx = dir.path().join("tx-multi.jsonl");

    // Helper checks for unwrap with leading <CONTEXT_SUMMARY>.
    assert_eq!(
        unwrap_antigravity_user_request(
            "<CONTEXT_SUMMARY>old</CONTEXT_SUMMARY>\n<USER_REQUEST>\n::allow-local-ci \"/repo\" all\nwhy?\n</USER_REQUEST>"
        ),
        "::allow-local-ci \"/repo\" all\nwhy?"
    );

    // Multi-line prompt with follow-up question, single quotes, uppercase ALL, @[file] suffix, and line-2 consent.
    let _agy_guard = push_hook_client_override(Some(ClientId::Antigravity));
    let agy_prompt = format!("::allow-local-ci \"{root}\" all\nچرا cargo run خطا میده؟");
    let agy_in = HookInput::from_value(json!({
        "session_id": "cov-consent-agy",
        "cwd": sub_root,
        "transcript_path": tx.to_string_lossy(),
    }))
    .unwrap();
    let _ta = write_task(
        &agy_in,
        "working",
        "antigravity",
        "cov-consent-agy",
        "",
        &get_task_prompt_fingerprint(&agy_prompt),
    )
    .unwrap();
    let wrapped = format!(
        "<CONTEXT_SUMMARY>prior</CONTEXT_SUMMARY>\n<USER_REQUEST>\n{agy_prompt}\n</USER_REQUEST>"
    );
    fs::write(
        &tx,
        format!(
            "{}\n",
            json!({"type":"USER_INPUT","source":"USER_EXPLICIT","content":wrapped})
        ),
    )
    .unwrap();
    assert_eq!(get_local_ci_consent(Some(&agy_in), &sub_root), "ci");

    // Drive-letter / casing variation on Windows + @[file] suffix + line-2 single-quoted consent.
    #[cfg(windows)]
    {
        let lowered_root = format!("{}{}", root[..1].to_ascii_lowercase(), &root[1..]);
        let suffix_prompt = format!("first line\n::allow-local-ci '{lowered_root}' ALL@[notes.md]");
        let _tb = write_task(
            &agy_in,
            "working",
            "antigravity",
            "cov-consent-agy",
            "",
            &get_task_prompt_fingerprint(&suffix_prompt),
        )
        .unwrap();
        let wrapped_suf = format!("<USER_REQUEST>\n{suffix_prompt}\n</USER_REQUEST>");
        fs::write(
            &tx,
            format!(
                "{}\n",
                json!({"type":"USER_INPUT","source":"USER_EXPLICIT","content":wrapped_suf})
            ),
        )
        .unwrap();
        assert_eq!(get_local_ci_consent(Some(&agy_in), &root), "ci");
    }

    // Prose mid-sentence mention and filesystem root consent are rejected.
    let prose_prompt = format!("Please do not run ::allow-local-ci \"{root}\" all");
    assert_eq!(super::extract_consent_for_root(&prose_prompt, &root), "");
    assert_eq!(
        super::extract_consent_for_root("::allow-local-ci \"/\" all", &root),
        ""
    );
    assert_eq!(
        super::extract_consent_for_root(r#"::allow-local-ci "C:\" all"#, &root),
        ""
    );

    // Multi-part Claude content array succeeds without annotations, fails with annotations.
    drop(_agy_guard);
    let _claude_guard = push_hook_client_override(Some(ClientId::Claude));
    let part1 = format!("::allow-local-ci \"{root}\" build");
    let combined = format!("{part1}\nfollow-up");
    let claude_in = HookInput::from_value(json!({
        "session_id": "cov-consent-multi",
        "cwd": root,
        "transcript_path": tx.to_string_lossy(),
    }))
    .unwrap();
    let _tm = write_task(
        &claude_in,
        "working",
        "claude",
        "cov-consent-multi",
        "",
        &get_task_prompt_fingerprint(&combined),
    )
    .unwrap();
    fs::write(
        &tx,
        format!(
            "{}\n",
            json!({
                "type":"user","sessionId":"cov-consent-multi","cwd":root,
                "message":{"role":"user","content":[
                    {"type":"text","text":part1},
                    {"type":"text","text":"follow-up"}
                ]}
            })
        ),
    )
    .unwrap();
    assert_eq!(get_local_ci_consent(Some(&claude_in), &root), "build");

    fs::write(
        &tx,
        format!(
            "{}\n",
            json!({
                "type":"user","sessionId":"cov-consent-multi","cwd":root,
                "message":{"role":"user","content":[
                    {"type":"text","text":part1,"annotations":["x"]},
                    {"type":"text","text":"follow-up"}
                ]}
            })
        ),
    )
    .unwrap();
    assert_eq!(get_local_ci_consent(Some(&claude_in), &root), "");
}
