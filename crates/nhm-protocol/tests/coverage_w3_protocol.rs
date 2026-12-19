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
    if let Some(sb) = std::env::var_os(CHILD) {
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
        return;
    }
    let dir = tempdir().unwrap();
    run_isolated(
        "client_prose_verdicts_formatting_and_dedup_claims",
        CHILD,
        dir.path(),
    );
}
