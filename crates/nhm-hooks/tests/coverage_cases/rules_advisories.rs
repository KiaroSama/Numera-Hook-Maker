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
    fs::write(
        dir.path().join("fixture.csproj"),
        "<PackageReference Include=\"Telegram.Bot\"/>",
    )
    .unwrap();
    assert!(advise().contains("/language"));
    assert!(advise().is_empty());
}

#[test]
fn typescript_first_advice_handles_prompt_stop_missing_session_and_non_workspace() {
    use super::resolve_under_root;
    let dir = tempdir().unwrap();
    let root = dir.path().to_str().unwrap();
    assert_eq!(
        resolve_under_root(root, "src/a.js"),
        dir.path().join("src/a.js").to_string_lossy()
    );
    let abs = dir.path().join("abs.js").to_string_lossy().into_owned();
    assert_eq!(resolve_under_root(root, &abs), abs);

    // Non-workspace returns empty.
    let prompt_in = HookInput::from_value(json!({
        "hook_event_name": "UserPromptSubmit",
        "session_id": "ts-sess",
        "prompt": "Write a JavaScript helper script"
    }))
    .unwrap();
    assert!(
        get_typescript_first_advice(
            &prompt_in,
            root,
            "UserPromptSubmit",
            Some(dir.path()),
            "claude"
        )
        .is_empty()
    );

    // Empty session_id returns empty even in JS workspace.
    fs::write(dir.path().join("package.json"), "{}").unwrap();
    let no_sess = HookInput::from_value(
        json!({"hook_event_name": "UserPromptSubmit", "prompt": "Add app.js"}),
    )
    .unwrap();
    assert!(
        get_typescript_first_advice(
            &no_sess,
            root,
            "UserPromptSubmit",
            Some(dir.path()),
            "claude"
        )
        .is_empty()
    );

    // Stop event reads transcript Write event.
    let tx = dir.path().join("transcript.jsonl");
    let target = dir
        .path()
        .join("src/index.js")
        .to_string_lossy()
        .into_owned();
    fs::write(
        &tx,
        format!(
            "{}\n",
            json!({"type":"assistant","message":{"content":[{"type":"tool_use","name":"Write","input":{"file_path": target}}]}})
        ),
    )
    .unwrap();
    let stop_in = HookInput::from_value(json!({
        "hook_event_name": "Stop",
        "session_id": "ts-stop",
        "transcript_path": tx.to_string_lossy(),
    }))
    .unwrap();
    let advice = get_typescript_first_advice(&stop_in, root, "Stop", Some(dir.path()), "claude");
    assert!(advice.contains("TypeScript-First"), "{advice}");
    // State dir None returns empty.
    let prompt_ok =
        get_typescript_first_advice(&prompt_in, root, "UserPromptSubmit", None, "claude");
    assert!(prompt_ok.is_empty());
    // UserPromptSubmit with state dir emits once then deduplicates.
    assert!(
        get_typescript_first_advice(
            &prompt_in,
            root,
            "UserPromptSubmit",
            Some(dir.path()),
            "claude"
        )
        .contains("TypeScript-First")
    );
    assert!(
        get_typescript_first_advice(
            &prompt_in,
            root,
            "UserPromptSubmit",
            Some(dir.path()),
            "claude"
        )
        .is_empty()
    );
}

#[test]
fn unread_claimed_rules_and_closing_dedupe_check_source_and_transcript() {
    use super::{get_unread_claimed_rules, should_report_closing, test_telegram_bot_context};
    use std::collections::HashMap;

    let _client = push_hook_client_override(Some(ClientId::Claude));
    let dir = tempdir().unwrap();
    let rules_src = dir.path().join("rules-src");
    fs::create_dir(&rules_src).unwrap();
    fs::write(rules_src.join("alpha.md"), "# Alpha").unwrap();
    fs::write(rules_src.join("beta.md"), "# Beta").unwrap();
    fs::write(rules_src.join("loaded.md"), "# Loaded").unwrap();
    let tx = dir.path().join("tx.jsonl");
    fs::write(
        &tx,
        format!(
            "{}\n",
            json!({"type":"assistant","message":{"content":[{"type":"tool_use","name":"Read","input":{"file_path": rules_src.join("beta.md").to_string_lossy()}}]}})
        ),
    )
    .unwrap();
    let val = json!({"transcript_path": tx.to_string_lossy(), "session_id": "rc-1"});
    let cfg = HashMap::from([(
        "RULES_SOURCE_DIR".to_owned(),
        rules_src.to_string_lossy().into_owned(),
    )]);
    let loaded = BTreeMap::from([(
        rules_src.join("loaded.md").to_string_lossy().into_owned(),
        "v1".to_owned(),
    )]);

    // Non-claude or "none" or no .md returns empty.
    assert!(get_unread_claimed_rules("alpha.md", "codex", "", &cfg, &loaded, &val).is_empty());
    assert!(
        get_unread_claimed_rules("none - read-only", "claude", "", &cfg, &loaded, &val).is_empty()
    );
    assert!(
        get_unread_claimed_rules("no files mentioned", "claude", "", &cfg, &loaded, &val)
            .is_empty()
    );

    // alpha.md unread; beta.md read in transcript; loaded.md auto-loaded; unknown.md not in source dir.
    let unread = get_unread_claimed_rules(
        "alpha.md, beta.md, loaded.md, unknown.md",
        "claude",
        "",
        &cfg,
        &loaded,
        &val,
    );
    assert_eq!(unread, ["alpha.md"]);

    // Telegram prompt trigger + Cargo.toml dependency check.
    assert!(test_telegram_bot_context(
        "add a telegram bot menu",
        dir.path().to_str().unwrap()
    ));
    fs::write(
        dir.path().join("Cargo.toml"),
        "[dependencies]\nteloxide = \"0.13\"\n",
    )
    .unwrap();
    assert!(test_telegram_bot_context(
        "update greeting",
        dir.path().to_str().unwrap()
    ));

    // should_report_closing with None allows, with Some deduplicates.
    let input = HookInput::from_value(val).unwrap();
    assert!(should_report_closing(&input, None, "Stop", "tok"));
    let gate = dir.path().join("gate.txt");
    assert!(should_report_closing(&input, Some(&gate), "Stop", "tok"));
    assert!(!should_report_closing(&input, Some(&gate), "Stop", "tok"));
}
