use std::{collections::BTreeMap, fs};

use nhm_protocol::{
    client::{ClientId, HookInput},
    client_override::push_hook_client_override,
};
use serde_json::json;
use tempfile::tempdir;

use super::{
    get_language_choice_reminder, get_language_decision_category, get_telegram_bot_reminder,
    get_typescript_first_advice,
};

#[test]
fn typescript_advice_applies_only_to_first_party_js_and_is_once_per_client_session() {
    let dir = tempdir().unwrap();
    let root = dir.path().to_str().unwrap();
    fs::write(dir.path().join("package.json"), "{}").unwrap();
    let event = |name, path| {
        HookInput::from_json_str(
            &json!({
                "hook_event_name": "PreToolUse",
                "session_id": "rules-fixture",
                "tool_name": name,
                "tool_input": {"file_path": path}
            })
            .to_string(),
        )
        .unwrap()
    };
    let advise = |input: &HookInput, client| {
        get_typescript_first_advice(input, root, "PreToolUse", Some(dir.path()), client)
    };
    for (name, path) in [
        ("Read", "src/index.js"),
        ("Edit", "src/index.ts"),
        ("Write", "vendor/example/index.js"),
        ("MultiEdit", "vite.config.js"),
        ("Write", "src/main.bundle.js"),
    ] {
        assert!(advise(&event(name, path), "claude").is_empty(), "{path}");
    }
    let input = event("Edit", "src/index.js");
    assert!(advise(&input, "claude").contains("TypeScript-First"));
    assert!(advise(&input, "claude").is_empty());
    assert!(advise(&input, "codex").contains("TypeScript-First"));
}

#[test]
fn language_reminder_prioritizes_migration_and_reappears_for_changed_policy() {
    let _client = push_hook_client_override(Some(ClientId::Claude));
    assert_eq!(
        get_language_decision_category("Choose a language for the rewrite to Rust"),
        "migration"
    );
    assert_eq!(get_language_decision_category("انتخاب زبان"), "language");
    assert_eq!(
        get_language_decision_category("Start a new service"),
        "new-project"
    );
    assert_eq!(
        get_language_decision_category("Build a cross-platform tool"),
        "platform-boundary"
    );
    assert_eq!(get_language_decision_category("Fix this typo"), "");

    let dir = tempdir().unwrap();
    let value = json!({
        "session_id":"fixture",
        "hook_event_name":"UserPromptSubmit",
        "prompt":"Choose the language for this tool"
    });
    let input = HookInput::from_json_str(&value.to_string()).unwrap();
    let advise = |policy: &BTreeMap<String, String>, state: Option<&std::path::Path>| {
        get_language_choice_reminder(
            &input,
            &value,
            "claude",
            dir.path().to_str().unwrap(),
            state,
            policy,
        )
    };
    let mut policy = BTreeMap::from([("global-architecture-rules.md".into(), "v1".into())]);
    assert!(advise(&policy, None).contains("unverified"));
    assert!(advise(&policy, Some(dir.path())).contains("global-architecture-rules.md"));
    assert!(advise(&policy, Some(dir.path())).is_empty());
    policy.insert("unrelated.md".into(), "new".into());
    assert!(advise(&policy, Some(dir.path())).is_empty());
    policy.insert("global-architecture-rules.md".into(), "v2".into());
    assert!(advise(&policy, Some(dir.path())).contains("global-architecture-rules.md"));
}

#[test]
fn telegram_reminder_uses_local_project_manifest_without_contacting_telegram() {
    let _client = push_hook_client_override(Some(ClientId::Claude));
    let dir = tempdir().unwrap();
    let value = json!({
        "session_id":"fixture",
        "hook_event_name":"UserPromptSubmit",
        "prompt":"Improve the welcome message"
    });
    let input = HookInput::from_json_str(&value.to_string()).unwrap();
    let advise = || {
        get_telegram_bot_reminder(
            &input,
            &value,
            "claude",
            dir.path().to_str().unwrap(),
            Some(dir.path()),
        )
    };
    assert!(advise().is_empty());
    fs::write(
        dir.path().join("fixture.csproj"),
        "<PackageReference Include=\"Telegram.Bot\"/>",
    )
    .unwrap();
    assert!(advise().contains("/language"));
    assert!(advise().is_empty());
}
