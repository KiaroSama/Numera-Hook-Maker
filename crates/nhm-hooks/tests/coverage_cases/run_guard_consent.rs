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
        let lock_path = PathBuf::from(format!("{}.lock", self.path.to_string_lossy()));
        let _ = fs::remove_file(&lock_path);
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

#[test]
fn antigravity_separate_consent_messages_authorize_dashboard_build_and_scope_to_session() {
    use nhm_protocol::client::HookResultKind;
    use uuid::Uuid;

    let dir = tempdir().unwrap();
    let root = normalize_path(&dir.path().to_string_lossy());
    let alt_root = if cfg!(windows) {
        format!("{}\\", root.replace('/', "\\").to_lowercase())
    } else {
        format!("{root}/")
    };
    let sid = format!("agy-sep-{}", Uuid::new_v4().simple());
    let other_sid = format!("agy-other-{}", Uuid::new_v4().simple());
    let _agy_guard = push_hook_client_override(Some(ClientId::Antigravity));
    let _consent_cleanup = TaskFileGuard {
        path: super::consent_state_path(ClientId::Antigravity, &sid),
    };

    for scope in ["test", "build"] {
        let prompt =
            format!("<USER_REQUEST>\n::allow-local-ci \"{alt_root}\" {scope}\n</USER_REQUEST>");
        let ups = HookInput::from_value(json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": sid,
            "cwd": root,
            "prompt": prompt,
        }))
        .unwrap();
        let out = super::super::execute(&ups, Some(ClientId::Antigravity));
        assert_eq!(out.kind, HookResultKind::Silent);
    }

    let pre = HookInput::from_value(json!({
        "hook_event_name": "PreToolUse",
        "session_id": sid,
        "cwd": root,
        "tool_name": "Bash",
        "tool_input": {
            "command": "cargo run --locked --manifest-path dashboard/Cargo.toml --bin dashboard-build"
        }
    }))
    .unwrap();
    let out = super::super::execute(&pre, Some(ClientId::Antigravity));
    assert_eq!(out.kind, HookResultKind::Silent, "{}", out.message);

    // Escaping --manifest-path outside the consented project root must stay denied.
    let pre_escape = HookInput::from_value(json!({
        "hook_event_name": "PreToolUse",
        "session_id": sid,
        "cwd": root,
        "tool_name": "Bash",
        "tool_input": {
            "command": "cargo run --locked --manifest-path ../outside/Cargo.toml --bin dashboard-build"
        }
    }))
    .unwrap();
    assert_eq!(
        super::super::execute(&pre_escape, Some(ClientId::Antigravity)).kind,
        HookResultKind::Deny
    );

    // Different conversation must stay denied.
    let pre_other = HookInput::from_value(json!({
        "hook_event_name": "PreToolUse",
        "session_id": other_sid,
        "cwd": root,
        "tool_name": "Bash",
        "tool_input": {
            "command": "cargo run --locked --manifest-path dashboard/Cargo.toml --bin dashboard-build"
        }
    }))
    .unwrap();
    assert_eq!(
        super::super::execute(&pre_other, Some(ClientId::Antigravity)).kind,
        HookResultKind::Deny
    );
}

#[test]
fn antigravity_combined_persian_conjunction_message_authorizes_build_and_test() {
    use nhm_protocol::client::HookResultKind;
    use uuid::Uuid;

    let dir = tempdir().unwrap();
    let root = normalize_path(&dir.path().to_string_lossy());
    let sid = format!("agy-comb-{}", Uuid::new_v4().simple());
    let _agy_guard = push_hook_client_override(Some(ClientId::Antigravity));
    let _consent_cleanup = TaskFileGuard {
        path: super::consent_state_path(ClientId::Antigravity, &sid),
    };

    let ups = HookInput::from_value(json!({
        "hook_event_name": "UserPromptSubmit",
        "session_id": sid,
        "cwd": root,
        "prompt": format!(
            "<USER_REQUEST>\n::allow-local-ci \"{root}\" build و ::allow-local-ci \"{root}\" test\n</USER_REQUEST>"
        ),
    }))
    .unwrap();
    assert_eq!(
        super::super::execute(&ups, Some(ClientId::Antigravity)).kind,
        HookResultKind::Silent
    );

    let pre_build = HookInput::from_value(json!({
        "hook_event_name": "PreToolUse",
        "session_id": sid,
        "cwd": root,
        "tool_name": "Bash",
        "tool_input": {
            "command": "cargo run --locked --manifest-path dashboard/Cargo.toml --bin dashboard-build"
        }
    }))
    .unwrap();
    let out_build = super::super::execute(&pre_build, Some(ClientId::Antigravity));
    assert_eq!(
        out_build.kind,
        HookResultKind::Silent,
        "{}",
        out_build.message
    );

    let pre_test = HookInput::from_value(json!({
        "hook_event_name": "PreToolUse",
        "session_id": sid,
        "cwd": root,
        "tool_name": "Bash",
        "tool_input": { "command": "cargo test --workspace" }
    }))
    .unwrap();
    let out_test = super::super::execute(&pre_test, Some(ClientId::Antigravity));
    assert_ne!(
        out_test.kind,
        HookResultKind::Deny,
        "test consent should bypass local-ci deny gate: {}",
        out_test.message
    );
}

#[test]
fn stale_project_fingerprint_reports_files_changed_since_test_run() {
    use nhm_protocol::client::HookResultKind;
    use uuid::Uuid;

    let dir = tempdir().unwrap();
    let root = normalize_path(&dir.path().to_string_lossy());
    let state_fp = super::super::get_state_fingerprint_for(&root);
    let project_key = nhm_protocol::stop_ledger::get_local_project_key(&root);
    let run_id = Uuid::new_v4().simple().to_string();
    let result_path = super::super::state_io::guard_state_dir()
        .join(format!("TestRunGuard-result-{project_key}-{run_id}.json"));
    let report_path = super::super::state_io::guard_state_dir()
        .join(format!("TestRunGuard-report-{project_key}.txt"));
    let _result_cleanup = TaskFileGuard {
        path: result_path.clone(),
    };
    let _report_cleanup = TaskFileGuard { path: report_path };
    let exe = "cargo";
    let args_json = r#"["test","-p","demo"]"#;
    let cmd_fp = super::super::get_command_fingerprint(
        exe,
        &["test".to_owned(), "-p".to_owned(), "demo".to_owned()],
    );
    fs::write(
        &result_path,
        json!({
            "runId": run_id,
            "projectKey": project_key,
            "commandFingerprint": cmd_fp,
            "projectFingerprint": "stale-fp-000",
            "overall": "pass",
            "exitCode": 0,
        })
        .to_string(),
    )
    .unwrap();
    let cmd = format!(
        "\"Numera Hook Maker.exe\" run-tests-guarded --file-path {exe} --arguments-json '{args_json}' --run-id {run_id} --project-fingerprint {state_fp} --working-directory \"{root}\" --result-path \"{}\"",
        result_path.to_string_lossy()
    );
    let post = HookInput::from_value(json!({
        "hook_event_name": "PostToolUse",
        "session_id": format!("stale-fp-{run_id}"),
        "cwd": root,
        "tool_name": "Bash",
        "tool_input": { "command": cmd }
    }))
    .unwrap();
    let out = super::super::execute(&post, Some(ClientId::Claude));
    assert_eq!(out.kind, HookResultKind::Advisory);
    assert!(
        out.message
            .contains("files changed since test run (stale projectFingerprint)"),
        "{}",
        out.message
    );
}
