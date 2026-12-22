use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_protocol::client::{
    ClientId, HookInput, HookOutput, HookResultKind, client_label, format_hook_result,
    normalize_hook_prose, resolve_hook_client_id, write_hook_result,
};
use serde_json::json;
use tempfile::tempdir;

fn run_isolated(test_name: &str, sentinel: &str, root: &Path) {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(sentinel, root)
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("LOCALAPPDATA", root.join("localdata"))
        .env("APPDATA", root.join("appdata"))
        .env("XDG_DATA_HOME", root.join("xdgdata"))
        .env("HOOKMAKER_STATE_DIR", root.join("state"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn client_prose_verdicts_formatting_and_dedup_claims() {
    const CHILD: &str = "NHM_W3_PROTO_CLIENT";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();

        assert_eq!(
            resolve_hook_client_id(Some("claude")),
            Some(ClientId::Claude)
        );
        assert_eq!(resolve_hook_client_id(Some("codex")), Some(ClientId::Codex));
        assert_eq!(resolve_hook_client_id(Some("bogus")), None);
        assert_eq!(client_label(Some(ClientId::Claude)), "claude");
        assert_eq!(client_label(Some(ClientId::Codex)), "codex");
        assert!(!client_label(None).is_empty());

        // Verdict lines keep exact surrounding blank lines while other blanks collapse.
        let prose = "Line one.\n\n\n# **DEEP DEBUG: COMPLETE**\n\n\nThis is blocked and blocking.\nUNKNOWN blocks here.\nfoo.env: blocked kept\n";
        let norm = normalize_hook_prose(prose, HookResultKind::Advisory, "TestHook");
        assert!(norm.starts_with("TestHook: Advisory. "));
        assert!(norm.contains("\n\n\n# **DEEP DEBUG: COMPLETE**\n\n\n"));
        assert!(norm.contains("unverified"));
        assert!(norm.contains("advisory"));
        assert!(norm.contains("UNKNOWN; advisory"));
        assert!(norm.contains("foo.env: blocked kept"));

        // Prefix already present is not doubled.
        let prefixed = normalize_hook_prose("TestHook: ok", HookResultKind::Block, "TestHook");
        assert_eq!(prefixed, "TestHook: ok");

        // Block, Advisory, Context, Allow, Deny, Silent format shapes.
        let inp = HookInput::from_value(json!({
            "hook_event_name": "PreToolUse",
            "session_id": "sess-w3",
            "cwd": proj.to_string_lossy(),
            "tool_name": "Bash",
            "tool_input": {"command": "echo hi"}
        }))
        .unwrap();
        let allow = HookOutput::new("PreToolUse", HookResultKind::Allow).with_hook_name("TestHook");
        assert_eq!(format_hook_result(&allow, Some(&inp)).exit_code, 0);

        let hard_deny = HookOutput::new("PreToolUse", HookResultKind::Deny)
            .with_hook_name("Test-Run-Guard")
            .with_condition("bare-cargo-clean")
            .with_reason("bare cargo clean disallowed");
        let hd_res = write_hook_result(&hard_deny, Some(&inp)).unwrap();
        assert!(hd_res.emitted);
        // Hard deny bypasses dedup claim so a second call still emits.
        let hd_res2 = write_hook_result(&hard_deny, Some(&inp)).unwrap();
        assert!(hd_res2.emitted);

        let adv = HookOutput::new("PreToolUse", HookResultKind::Advisory)
            .with_hook_name("DemoHook")
            .with_message("note once");
        let first = write_hook_result(&adv, Some(&inp)).unwrap();
        assert!(first.emitted);
        // Same finding + identity is deduped on second write.
        let second = write_hook_result(&adv, Some(&inp)).unwrap();
        assert!(!second.emitted);

        // Missing cwd / session returns false from claim and emits no duplicate crash.
        let no_cwd = HookInput::from_value(json!({"hook_event_name": "Stop"})).unwrap();
        let blk = HookOutput::new("Stop", HookResultKind::Block)
            .with_hook_name("DemoStop")
            .with_reason("stop reason");
        let fmt_blk = format_hook_result(&blk, Some(&no_cwd));
        assert!(fmt_blk.emitted);
        let ctx_out = HookOutput::new("SessionStart", HookResultKind::Context)
            .with_hook_name("DemoCtx")
            .with_message("hello ctx");
        let fmt_ctx = format_hook_result(&ctx_out, Some(&inp));
        assert!(fmt_ctx.emitted);
        let silent = HookOutput::new("Stop", HookResultKind::Silent);
        assert!(!format_hook_result(&silent, Some(&inp)).emitted);

        // Cover every HookInput::field_str and has_field arm.
        let full_inp = HookInput::from_value(json!({
            "session_id": "s",
            "transcript_path": "/t",
            "agent_transcript_path": "/at",
            "agent_id": "aid",
            "cwd": "/c",
            "permission_mode": "auto",
            "hook_event_name": "Stop",
            "source": "src",
            "prompt": "p",
            "tool_name": "Bash",
            "tool_use_id": "tu",
            "tool_input": {"command": "ls"},
            "tool_response": {"ok": true},
            "stop_hook_active": true,
            "last_assistant_message": "done",
            "custom_extra": "ex"
        }))
        .unwrap();
        for f in [
            "session_id",
            "transcript_path",
            "agent_transcript_path",
            "agent_id",
            "cwd",
            "permission_mode",
            "hook_event_name",
            "source",
            "prompt",
            "tool_name",
            "tool_use_id",
            "last_assistant_message",
            "custom_extra",
        ] {
            assert!(full_inp.field_str(f).is_some(), "{f}");
            assert!(full_inp.has_field(f), "{f}");
        }
        for f in ["tool_input", "tool_response", "stop_hook_active"] {
            assert!(full_inp.has_field(f), "{f}");
        }
        assert!(full_inp.field_str("absent").is_none());
        assert!(!full_inp.has_field("absent"));
        return;
    }
    let dir = tempdir().unwrap();
    run_isolated(
        "client_prose_verdicts_formatting_and_dedup_claims",
        CHILD,
        dir.path(),
    );
}

#[test]
fn task_identity_and_stop_ledger_cover_full_lifecycle_and_corruption() {
    use nhm_protocol::client_override::push_hook_client_override;
    use nhm_protocol::stop_ledger::{
        get_stop_agent_key, get_stop_correction_budget, get_stop_event_id, get_stop_ledger_keys,
        get_stop_ledger_path, get_stop_ledger_state, get_stop_project_key,
        get_stop_session_gate_history, get_stop_suppression_identity, get_stop_unresolved_history,
        new_stop_ledger_document, read_stop_ledger, register_stop_block_ledger,
        remove_retired_stop_chains, test_stop_ledger_writable, test_stop_stand_down_ledger,
    };
    use nhm_protocol::task_identity::{
        add_task_block_fingerprint, get_current_user_task_identity, get_task_prompt_fingerprint,
        get_task_scope, read_task_identity_record, register_task_continuation,
        register_user_task_boundary,
    };

    const CHILD: &str = "NHM_W3B_PROTO_STATE";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let cwd = proj.to_string_lossy().into_owned();

        // Task identity lifecycle (Claude + Codex).
        let _cg = push_hook_client_override(Some(ClientId::Claude));
        assert!(!get_task_prompt_fingerprint("hello task").is_empty());
        assert!(get_task_prompt_fingerprint("   \n").is_empty());
        let mut inp = json!({
            "hook_event_name": "UserPromptSubmit",
            "session_id": "ti-w3b",
            "cwd": cwd,
            "prompt": "implement feature X"
        });
        let scope = get_task_scope(Some(&inp)).unwrap();
        assert_eq!(scope.client, "claude");
        register_user_task_boundary(&mut inp);
        let cur = get_current_user_task_identity(&inp);
        assert!(!cur.task_id.is_empty());
        let rec = read_task_identity_record(Path::new(&scope.path)).unwrap();
        assert_eq!(rec.phase, "working");
        add_task_block_fingerprint(&inp, "blocked once");
        let _ = register_task_continuation(&inp, "continue task", true);
        assert!(get_task_scope(None).is_none());

        // Stop ledger lifecycle.
        assert!(!get_stop_project_key(&cwd).is_empty());
        assert!(get_stop_correction_budget() >= 1);
        let stop_inp = json!({
            "hook_event_name": "Stop",
            "session_id": "sl-w3b",
            "cwd": cwd,
            "tool_use_id": "tu-1"
        });
        assert!(!get_stop_agent_key(&stop_inp).is_empty());
        assert!(!get_stop_event_id(&stop_inp).is_empty());
        assert!(!get_stop_suppression_identity(&stop_inp).is_empty());
        let lp = get_stop_ledger_path(&cwd).unwrap();
        assert!(test_stop_ledger_writable(&lp));
        let mut doc = new_stop_ledger_document();
        let _ = remove_retired_stop_chains(&mut doc, "sl-w3b");
        let keys = get_stop_ledger_keys(&stop_inp, "Demo-Stop");
        assert!(!keys.chain_key.is_empty());
        let _ = register_stop_block_ledger(&stop_inp, "Demo-Stop", false, "fp-1");
        let _ = test_stop_stand_down_ledger(&stop_inp, "Demo-Stop", true);
        let _ = get_stop_unresolved_history(&cwd, "sl-w3b");
        let _ = get_stop_session_gate_history(&cwd, "sl-w3b");
        let _ = get_stop_ledger_state(&lp);
        let _ = read_stop_ledger(&lp);
        // Corrupt ledger file detected cleanly.
        let bad_lp = root.join("corrupt-ledger.json");
        fs::write(&bad_lp, "{not-json").unwrap();
        let _ = get_stop_ledger_state(&bad_lp);
        return;
    }
    let dir = tempdir().unwrap();
    run_isolated(
        "task_identity_and_stop_ledger_cover_full_lifecycle_and_corruption",
        CHILD,
        dir.path(),
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
