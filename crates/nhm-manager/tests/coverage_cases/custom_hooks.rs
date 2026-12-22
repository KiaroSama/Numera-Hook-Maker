use super::*;
use serde_json::json;
use std::fs;

fn write_custom(root: &Path, slug: &str, value: serde_json::Value) {
    let dir = root.join("state/custom-hooks");
    fs::create_dir_all(&dir).unwrap();
    fs::write(
        dir.join(format!("{slug}.json")),
        serde_json::to_vec(&value).unwrap(),
    )
    .unwrap();
}

#[test]
fn load_validates_prefix_identifier_size_schema_and_template() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    assert!(CustomHook::load(root, "Secrets-Check").is_err());
    for bad in [
        "custom-",
        "custom-Bad",
        "custom-a_b",
        &format!("custom-{}", "a".repeat(81)),
    ] {
        assert!(CustomHook::load(root, bad).is_err(), "{bad}");
    }
    assert!(CustomHook::load(root, "custom-missing").is_err());

    let dir = root.join("state/custom-hooks");
    fs::create_dir_all(&dir).unwrap();
    fs::create_dir_all(dir.join("is-dir.json")).unwrap();
    assert!(CustomHook::load(root, "custom-is-dir").is_err());

    fs::write(dir.join("huge.json"), vec![b' '; 65_537]).unwrap();
    assert!(CustomHook::load(root, "custom-huge").is_err());

    fs::write(dir.join("badjson.json"), b"{oops").unwrap();
    assert!(CustomHook::load(root, "custom-badjson").is_err());

    write_custom(
        root,
        "bad-schema",
        json!({"schema":2,"slug":"bad-schema","template":"Context note","note":"hi"}),
    );
    assert!(CustomHook::load(root, "custom-bad-schema").is_err());

    write_custom(
        root,
        "slug-mismatch",
        json!({"schema":1,"slug":"other","template":"Context note","note":"hi"}),
    );
    assert!(CustomHook::load(root, "custom-slug-mismatch").is_err());

    write_custom(
        root,
        "bad-tmpl",
        json!({"schema":1,"slug":"bad-tmpl","template":"Unknown","note":"hi"}),
    );
    assert!(CustomHook::load(root, "custom-bad-tmpl").is_err());

    write_custom(
        root,
        "z-note",
        json!({"schema":1,"slug":"z-note","template":"Context note","note":"hello"}),
    );
    write_custom(
        root,
        "a-git",
        json!({"schema":1,"slug":"a-git","template":"Git sync check","note":""}),
    );
    fs::write(dir.join("skip.txt"), b"not json").unwrap();

    let found = names(root);
    assert_eq!(
        found,
        vec!["custom-a-git".to_owned(), "custom-z-note".to_owned()]
    );
    let (_, diagnostics) = discover_names(root);
    assert!(diagnostics.iter().any(|line| line.contains("badjson.json")));
    assert!(diagnostics.iter().any(|line| line.contains("huge.json")));
    assert!(
        CustomHook::load(root, "custom-a-git")
            .unwrap()
            .uses_git_sync()
    );
    assert!(
        !CustomHook::load(root, "custom-z-note")
            .unwrap()
            .uses_git_sync()
    );
}

#[test]
fn output_handles_context_note_prompt_guard_tool_logger_and_other_templates() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    write_custom(
        root,
        "note-1",
        json!({"schema":1,"slug":"note-1","template":"Context note","note":"Remember tests"}),
    );
    let note_hook = CustomHook::load(root, "custom-note-1").unwrap();
    assert_eq!(note_hook.events(), &["SessionStart", "UserPromptSubmit"]);
    let mut input = HookInput {
        hook_event_name: Some("SessionStart".to_owned()),
        ..HookInput::default()
    };
    let out = note_hook
        .output(root, &input, Some(ClientId::Claude))
        .unwrap();
    assert_eq!(out.kind, HookResultKind::Context);
    assert_eq!(out.client, Some(ClientId::Claude));
    assert_eq!(out.message, "Remember tests");

    write_custom(
        root,
        "guard-1",
        json!({"schema":1,"slug":"guard-1","template":"Prompt guard","note":"secret, forbidden"}),
    );
    let guard = CustomHook::load(root, "custom-guard-1").unwrap();
    input.hook_event_name = Some("UserPromptSubmit".to_owned());
    input.prompt = Some("contains FORBIDDEN token".to_owned());
    let blocked = guard.output(root, &input, None).unwrap();
    assert_eq!(blocked.kind, HookResultKind::Block);
    assert!(blocked.reason.contains("forbidden"));

    input.prompt = None;
    input
        .extra
        .insert("user_prompt".to_owned(), json!("safe prompt"));
    let allowed = guard.output(root, &input, None).unwrap();
    assert_eq!(allowed.kind, HookResultKind::Silent);

    write_custom(
        root,
        "log-1",
        json!({"schema":1,"slug":"log-1","template":"Tool logger","note":""}),
    );
    let logger = CustomHook::load(root, "custom-log-1").unwrap();
    input.hook_event_name = Some("PreToolUse".to_owned());
    input.tool_name = Some("Read".to_owned());
    let logged = logger.output(root, &input, Some(ClientId::Codex)).unwrap();
    assert_eq!(logged.kind, HookResultKind::Silent);
    assert_eq!(logged.client, Some(ClientId::Codex));
    let log_path = root.join("state/custom-hooks/log-1.log");
    let text = fs::read_to_string(&log_path).unwrap();
    assert!(text.contains("\"tool\":\"Read\""));

    fs::OpenOptions::new()
        .write(true)
        .open(&log_path)
        .unwrap()
        .set_len(16 * 1024 * 1024)
        .unwrap();
    assert!(
        logger
            .output(root, &input, None)
            .unwrap_err()
            .contains("limit")
    );
    assert_eq!(fs::metadata(&log_path).unwrap().len(), 16 * 1024 * 1024);

    // Non-file log path is refused
    fs::remove_file(&log_path).unwrap();
    fs::create_dir_all(&log_path).unwrap();
    assert!(logger.output(root, &input, None).is_err());

    // Non-matching event falls through to silent
    input.hook_event_name = Some("Stop".to_owned());
    assert_eq!(
        logger.output(root, &input, None).unwrap().kind,
        HookResultKind::Silent
    );
}
