use super::*;

#[test]
fn settings_pruning_preserves_unrecognized_groups_and_rejects_malformed_events() {
    let mut hooks = Map::from_iter([
        (
            "Stop".into(),
            json!([17,{"matcher":"unrecognized"},{"hooks":[{"command":"\"/bin/Numera Hook Maker\" hook Secrets-Check --client claude"},{"command":"external"}]}]),
        ),
        ("Invalid".into(), json!(42)),
    ]);
    assert_eq!(
        prune_event_handlers(&mut hooks, "Missing", "Secrets-Check", "", ""),
        0
    );
    assert_eq!(
        prune_event_handlers(&mut hooks, "Invalid", "Secrets-Check", "", ""),
        0
    );
    assert_eq!(
        prune_event_handlers(&mut hooks, "Stop", "Secrets-Check", "", ""),
        1
    );
    assert_eq!(
        hooks["Stop"],
        json!([17,{"matcher":"unrecognized"},{"hooks":[{"command":"external"}]}])
    );
    let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let path = temp.path().join("settings.json");
    fs::write(&path, "[]").unwrap();
    assert!(read_or_create_settings_object(&path).is_err());
    fs::write(&path, "\n").unwrap();
    assert!(read_or_create_settings_object(&path).unwrap().is_empty());
    assert_eq!(
        canonical_timeout_or_default(None),
        DEFAULT_HOOK_TIMEOUT_SECONDS
    );
    assert_eq!(
        canonical_timeout_or_default(Some(0)),
        DEFAULT_HOOK_TIMEOUT_SECONDS
    );
    assert_eq!(canonical_timeout_or_default(Some(18)), 18);
    assert!(parse_nhm_command(" ").is_none());
    assert!(parse_nhm_command("echo /Hook-Maker/Sync/Sync.ps1").is_none());
    assert!(
        parse_nhm_command(
            "\"/bin/Numera Hook Maker\" hook Secrets-Check --client claude --bogus 42"
        )
        .is_none()
    );
    assert_eq!(
        build_status_message("Cross-Project-.ai-Knowledge-Sync", ""),
        "Checking configured project sync hooks"
    );
}

#[test]
fn settings_activity_keeps_unknown_bridges_and_honors_disabled_hooks() {
    let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let project = temp.path();
    let path = project.join(".opencode/numera-hooks.json");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    assert!(!checked_client_hooks(project, "codex").unwrap());
    assert!(!checked_client_hooks(project, "opencode").unwrap());
    for content in [
        "",
        "[]",
        "{\"disableAllHooks\":3}",
        "{\"hooks\":42}",
        "{\"hooks\":{\"Stop\":3}}",
    ] {
        fs::write(&path, content).unwrap();
        assert!(
            checked_client_hooks(project, "opencode").is_err(),
            "{content}"
        );
        assert!(project_has_active_client_hooks(project, "opencode"));
    }
    fs::write(&path, "{\"notHooks\":true}").unwrap();
    assert!(!checked_client_hooks(project, "opencode").unwrap());
    fs::write(
        &path,
        "{\"disableAllHooks\":true,\"hooks\":{\"Stop\":[{}]}}",
    )
    .unwrap();
    assert!(!checked_client_hooks(project, "opencode").unwrap());
    fs::write(&path, "{\"hooks\":{\"Stop\":[{}]}}").unwrap();
    assert!(checked_client_hooks(project, "opencode").unwrap());
    migrate_legacy_user_env(project, "unsupported", "Session-Summary-Check");
    assert!(!project.join(".claude").exists());
}
