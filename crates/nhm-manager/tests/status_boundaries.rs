use nhm_manager::installer::native_git::{LEGACY_PRE_PUSH_MARKER, PRE_PUSH_MARKER};
use nhm_manager::status::scan::{
    WalkState, find_upward_context, invoke_scan_walk, read_settings_registrations,
};
use serde_json::json;
use std::fs;
use std::process::Command;

#[test]
fn invalid_settings_are_incomplete_but_other_handlers_remain_visible() {
    let root = tempfile::tempdir().unwrap();
    let mut state = WalkState::default();
    let inputs = [
        vec![0xff],
        b"[]".to_vec(),
        br#"{"hooks":[]}"#.to_vec(),
        br#"{"hooks":{"Stop":true}}"#.to_vec(),
        br#"{"theme":"dark"}"#.to_vec(),
    ];
    for (i, data) in inputs.iter().enumerate() {
        let path = root.path().join(format!("{i}.json"));
        fs::write(&path, data).unwrap();
        read_settings_registrations(&path, "claude", "project", "fixture", &mut state);
        assert_eq!(fs::read(&path).unwrap(), *data);
    }
    assert_eq!(state.inaccessible.len(), 4);
    assert_eq!(state.warnings.len(), 1);
    let settings = root.path().join("valid.json");
    let doc = json!({"hooks":{"Stop":[{},{"hooks":[
        {"commandWindows":r#"pwsh -File "C:/Hook Maker/checks/Example.ps1" -Profile "my profile""#},
        {"command":"pwsh -File external.ps1"},
        {"type":"prompt","prompt":"review"}
    ]}]}});
    fs::write(&settings, doc.to_string()).unwrap();
    for _ in 0..2 {
        read_settings_registrations(&settings, "claude", "project", "fixture", &mut state);
    }
    assert_eq!(state.settings_files_seen, 6);
    let [owned, external, prompt] = state.registrations.as_slice() else {
        panic!("unexpected registration count")
    };
    assert_eq!(owned.friendly_name, "Example");
    assert_eq!(owned.command_field, "commandWindows");
    assert_eq!(owned.profile, "my profile");
    assert!(owned.is_nhm_managed);
    assert!(!external.is_nhm_managed);
    assert_eq!(prompt.friendly_name, "external-hook");
    assert!(!prompt.is_nhm_managed);
}

#[test]
fn custom_git_hook_directories_keep_legacy_stages_and_skip_samples() {
    let repo = tempfile::tempdir().unwrap();
    let git = |args: &[&str]| {
        assert!(
            Command::new("git")
                .current_dir(repo.path())
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    };
    git(&["init", "-q"]);
    let hooks = repo.path().join("local hooks");
    fs::create_dir(&hooks).unwrap();
    fs::write(hooks.join("commit-msg.sample"), "ignored").unwrap();
    for (dir, marker) in [
        ("local hooks", LEGACY_PRE_PUSH_MARKER),
        (hooks.to_str().unwrap(), PRE_PUSH_MARKER),
    ] {
        git(&["config", "--local", "core.hooksPath", dir]);
        fs::write(hooks.join("pre-push"), format!("{marker}\nSecrets-Check\n")).unwrap();
        let mut state = WalkState::default();
        find_upward_context(&repo.path().join(".git"), &mut state);
        invoke_scan_walk(repo.path(), 1, &mut state);
        assert_eq!(state.git_repositories_seen, 1);
        assert_eq!(state.natives.len(), 1);
        assert_eq!(
            state.natives[0].managed_stages,
            ["Ignore-Rules-Check", "Secrets-Check"]
        );
    }
}

#[test]
fn broken_settings_paths_are_reported_without_following_them() {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join(".claude"), "file").unwrap();
    fs::create_dir_all(root.path().join(".codex/hooks.json")).unwrap();
    fs::create_dir_all(root.path().join("nested/.claude/settings.json")).unwrap();
    let mut state = WalkState::default();
    invoke_scan_walk(root.path(), 1, &mut state);
    assert_eq!(state.inaccessible.len(), 3, "{:?}", state.inaccessible);
    assert_eq!(state.settings_files_seen, 0);
    let missing = root.path().join("absent");
    invoke_scan_walk(&missing, 1, &mut state);
    assert_eq!(state.inaccessible.len(), 4);
    assert_eq!(state.warnings.len(), 1);
}
