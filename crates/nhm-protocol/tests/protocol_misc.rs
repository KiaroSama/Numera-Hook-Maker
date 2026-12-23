use std::fs;
use std::path::Path;
use std::str::FromStr;

use nhm_core::clock::{Duration, Utc};
use nhm_protocol::client::{
    ClientId, HookInput, HookOutput, HookResultKind, HookRole, client_label, format_hook_result,
    normalize_hook_prose, resolve_hook_client_id,
};
use nhm_protocol::client_override::{current_hook_client_override, push_hook_client_override};
use nhm_protocol::delivery::{get_delivery_hash, get_delivery_identity, invoke_delivery_claim};
use nhm_protocol::reply_lang::{
    REPLY_LANGUAGE_LINE, get_reply_language_line, get_typed_prompt_language, read_reply_language,
    update_reply_language,
};
use serde_json::json;
use uuid::Uuid;

#[test]
fn client_override_restores_previous_value_on_drop() {
    let outer = push_hook_client_override(Some(ClientId::Antigravity));
    assert_eq!(current_hook_client_override(), Some(ClientId::Antigravity));
    {
        let _inner = push_hook_client_override(Some(ClientId::OpenCode));
        assert_eq!(current_hook_client_override(), Some(ClientId::OpenCode));
    }
    assert_eq!(current_hook_client_override(), Some(ClientId::Antigravity));
    drop(outer);
}

#[test]
fn client_enums_input_accessors_prose_normalization_and_output_shapes() {
    for (raw, expected) in [
        ("claude", ClientId::Claude),
        ("CODEX", ClientId::Codex),
        ("antigravity", ClientId::Antigravity),
        ("opencode", ClientId::OpenCode),
    ] {
        let parsed = ClientId::from_str(raw).unwrap();
        assert_eq!(parsed, expected);
        assert_eq!(parsed.to_string(), expected.as_str());
        assert_eq!(client_label(Some(parsed)), expected.as_str());
        assert!(parsed.can_block_event("Stop"));
        assert!(parsed.uses_system_message_for_event("Stop"));
    }
    assert!(ClientId::from_str("bogus").is_err());
    assert_eq!(client_label(None), "unknown");
    assert_eq!(resolve_hook_client_id(Some("unknown-client")), None);
    assert!(!ClientId::Codex.can_block_event("PostToolUse"));

    for (role, label) in [
        (HookRole::Detector, "Detector"),
        (HookRole::Advisory, "Advisory"),
        (HookRole::Gate, "Gate"),
        (HookRole::Executor, "Executor"),
        (HookRole::Coordinator, "Coordinator"),
    ] {
        assert_eq!(role.to_string(), label);
    }

    assert_eq!(HookResultKind::Context.as_str(), "context");
    assert_eq!(HookResultKind::Advisory.as_str(), "advisory");
    assert_eq!(HookResultKind::Block.as_str(), "block");
    assert_eq!(HookResultKind::Silent.as_str(), "silent");
    assert_eq!(HookResultKind::Deny.as_str(), "deny");
    assert_eq!(HookResultKind::Allow.as_str(), "allow");

    assert!(HookInput::from_json_str("not-json").is_none());
    let inp = HookInput::from_json_str(
        "\u{FEFF}{\"session_id\":\"s1\",\"cwd\":\"/w\",\"hook_event_name\":\"Stop\",\"prompt\":\"p\",\"transcript_path\":\"/t\",\"agent_transcript_path\":\"/at\",\"agent_id\":\"a1\",\"custom\":\"v\"}",
    )
    .unwrap();
    assert_eq!(inp.session_id_str(), "s1");
    assert_eq!(inp.cwd_str(), "/w");
    assert_eq!(inp.event_name_str(), "Stop");
    assert_eq!(inp.prompt_str(), "p");
    assert_eq!(inp.transcript_path_str(), "/t");
    assert_eq!(inp.agent_transcript_path_str(), "/at");
    assert_eq!(inp.agent_id_str(), "a1");
    assert_eq!(inp.field_str("custom"), Some("v"));
    assert!(inp.has_field("custom"));
    assert!(!inp.has_field("missing"));

    let norm = normalize_hook_prose(
        "First line\n\n\n\nSecond line",
        HookResultKind::Advisory,
        "Test-Hook",
    );
    assert!(!norm.contains("\n\n\n"));

    let silent = format_hook_result(&HookOutput::new("Stop", HookResultKind::Silent), None);
    assert!(!silent.emitted);
    assert_eq!(silent.shape, "none");

    let mut unknown_client = HookOutput::new("Stop", HookResultKind::Advisory).with_message("hi");
    unknown_client.explicit_client_unknown = true;
    let unk = format_hook_result(&unknown_client, None);
    assert!(unk.degraded);
    assert!(!unk.emitted);

    let empty_msg = HookOutput::new("Stop", HookResultKind::Advisory).with_client(ClientId::Claude);
    assert!(format_hook_result(&empty_msg, None).degraded);

    let allow_claude = HookOutput::new("PreToolUse", HookResultKind::Allow)
        .with_client(ClientId::Claude)
        .with_message("ok")
        .with_hook_name("Guard")
        .with_condition("advisory");
    let allow_out = format_hook_result(&allow_claude, None);
    assert!(allow_out.emitted);
    assert_eq!(allow_out.shape, "claudePermissionallow");
    assert_eq!(allow_out.exit_code, 0);

    let deny_codex = HookOutput::new("PreToolUse", HookResultKind::Deny)
        .with_client(ClientId::Codex)
        .with_reason("nope");
    let deny_out = format_hook_result(&deny_codex, None);
    assert_eq!(deny_out.exit_code, 2);
    assert_eq!(deny_out.stderr_line.as_deref(), Some("nope"));

    let degraded_block = HookOutput::new("PostToolUse", HookResultKind::Block)
        .with_client(ClientId::Codex)
        .with_reason("cannot block post");
    let deg_out = format_hook_result(&degraded_block, None);
    assert!(deg_out.degraded);
    assert_eq!(deg_out.shape, "codexContext");
}

#[test]
fn delivery_claims_handle_cooldowns_force_expiry_and_invalid_state() {
    let _guard = push_hook_client_override(Some(ClientId::OpenCode));
    assert_eq!(get_delivery_hash("abc").len(), 64);
    assert!(get_delivery_identity(&json!({})).is_empty());
    assert!(get_delivery_identity(&json!({"session_id": "  "})).is_empty());
    assert!(get_delivery_identity(&json!({"session_id": "s1"})).contains("opencode"));

    let dir = tempfile::tempdir().unwrap();
    let claim_path = dir.path().join("claims.json");

    assert!(invoke_delivery_claim(&claim_path, "id", "fp", -2, false).is_err());
    assert!(invoke_delivery_claim(&claim_path, "id", "fp", 1441, false).is_err());
    assert_eq!(
        invoke_delivery_claim(&claim_path, " ", "fp", 0, false)
            .unwrap()
            .reason,
        "identity-unavailable"
    );
    assert_eq!(
        invoke_delivery_claim(Path::new("bare.json"), "id", "fp", 0, false)
            .unwrap()
            .reason,
        "state-unavailable"
    );

    let first = invoke_delivery_claim(&claim_path, "actor-1", "fp-1", 10, false).unwrap();
    assert!(first.ok && first.admitted);
    let dup = invoke_delivery_claim(&claim_path, "actor-1", "fp-1", 10, false).unwrap();
    assert!(dup.ok && !dup.admitted);
    assert_eq!(dup.reason, "already-reserved");

    // force=true and cooldown=0 re-admit.
    assert!(
        invoke_delivery_claim(&claim_path, "actor-1", "fp-1", 10, true)
            .unwrap()
            .admitted
    );
    assert!(
        invoke_delivery_claim(&claim_path, "actor-1", "fp-1", 0, false)
            .unwrap()
            .admitted
    );

    // Corrupt / wrong-schema / invalid-entry state files fail closed.
    let mut bad_fp_entries = serde_json::Map::new();
    bad_fp_entries.insert(
        get_delivery_hash("actor-1"),
        json!({"fingerprint": "bad", "reservedTicks": "1", "expiresTicks": "0"}),
    );
    for bad in [
        "{bad".to_owned(),
        "[]".to_owned(),
        json!({"schema": 2, "entries": {}}).to_string(),
        json!({"schema": 1, "entries": {"not-hex": {}}}).to_string(),
        json!({"schema": 1, "entries": bad_fp_entries}).to_string(),
    ] {
        fs::write(&claim_path, bad).unwrap();
        let out = invoke_delivery_claim(&claim_path, "actor-1", "fp-1", 10, false).unwrap();
        assert!(!out.ok);
        assert_eq!(out.reason, "invalid-state");
    }

    // Expired entry is pruned before checking suppression.
    let expired_ticks = 621_355_968_000_000_000_i64
        + (Utc::now() - Duration::from_hours(2)).timestamp() * 10_000_000;
    let key = get_delivery_hash("actor-exp");
    let fp = get_delivery_hash("fp-exp");
    let mut expired_entries = serde_json::Map::new();
    expired_entries.insert(
        key,
        json!({
            "fingerprint": fp,
            "reservedTicks": expired_ticks.to_string(),
            "expiresTicks": (expired_ticks + 10_000_000).to_string()
        }),
    );
    fs::write(
        &claim_path,
        json!({"schema": 1, "entries": expired_entries}).to_string(),
    )
    .unwrap();
    let re = invoke_delivery_claim(&claim_path, "actor-exp", "fp-exp", 5, false).unwrap();
    assert!(re.ok && re.admitted);
}

#[test]
fn reply_language_detection_and_persistence_switch_cleanly() {
    const CHILD: &str = "NHM_REPLY_LANGUAGE_FIXTURE";
    if child_root::resolve(CHILD).is_none() {
        let root = tempfile::tempdir().unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "reply_language_detection_and_persistence_switch_cleanly",
            ])
            .current_dir(root.path())
            .env(CHILD, root.path())
            .env("LOCALAPPDATA", root.path())
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stdout)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return;
    }
    assert_eq!(get_typed_prompt_language("   "), "");
    assert_eq!(
        get_typed_prompt_language("<system-reminder>سلام</system-reminder>"),
        ""
    );
    assert_eq!(get_typed_prompt_language("hello world"), "english");
    assert_eq!(get_typed_prompt_language("سلام خوبی چطوری"), "persian");
    assert_eq!(get_typed_prompt_language("سلام hello world"), "");

    assert!(read_reply_language(None).is_empty());
    assert!(get_reply_language_line(None, "\n").is_empty());

    let session = format!("s-rl-{}", Uuid::new_v4().simple());
    let fa_input = json!({"session_id": session, "prompt": "این فایل را بررسی کن"});
    let en_input = json!({"session_id": session, "prompt": "switch back to english please"});

    assert_eq!(update_reply_language(Some(&fa_input)), "persian");
    assert_eq!(read_reply_language(Some(&fa_input)), "persian");
    assert_eq!(
        get_reply_language_line(Some(&fa_input), "> "),
        format!("> {REPLY_LANGUAGE_LINE}")
    );
    // Repeated Persian prompt is a no-op returning persian.
    assert_eq!(update_reply_language(Some(&fa_input)), "persian");
    assert_eq!(update_reply_language(Some(&en_input)), "english");
    assert_eq!(read_reply_language(Some(&en_input)), "english");
}

#[test]
fn opencode_bridge_treats_false_error_as_non_blocking_and_strings_as_errors() {
    use nhm_protocol::bridge::translate_opencode_to_claude;
    let cwd = std::path::Path::new(".");
    let benign = translate_opencode_to_claude(
        &json!({
            "hook": "tool.execute.after",
            "tool": "bash",
            "error": false
        }),
        cwd,
    )
    .unwrap();
    assert_eq!(benign.payload["tool_response"], json!({}));

    let err_str = translate_opencode_to_claude(
        &json!({
            "hook": "tool.execute.after",
            "tool": "bash",
            "error": "boom"
        }),
        cwd,
    )
    .unwrap();
    assert_eq!(
        err_str.payload["tool_response"],
        json!({ "error": "boom", "is_error": true })
    );

    let err_true = translate_opencode_to_claude(
        &json!({
            "hook": "tool.execute.after",
            "tool": "bash",
            "error": true
        }),
        cwd,
    )
    .unwrap();
    assert_eq!(err_true.payload["tool_response"]["is_error"], json!(true));
}

#[test]
fn degraded_block_rewrites_advisory_terminology_and_preserves_verdict() {
    use nhm_protocol::client::{HookOutput, HookResultKind, format_hook_result};
    let out = HookOutput::new("SessionStart", HookResultKind::Block)
        .with_hook_name("Demo-Hook")
        .with_client(ClientId::Codex)
        .with_reason("blocked by rule; DEEP DEBUG: blocked")
        .with_message("blocked by rule; DEEP DEBUG: blocked");
    let formatted = format_hook_result(&out, None);
    assert!(formatted.degraded);
    let body = formatted.stdout_json.unwrap();
    assert!(body.contains("unverified by rule"), "{body}");
    assert!(body.contains("DEEP DEBUG: blocked"), "{body}");
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
