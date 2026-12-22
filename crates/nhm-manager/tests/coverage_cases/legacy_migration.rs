use super::*;
use crate::registry::storage::{read_install_registry, save_install_registry};
use std::fs;

thread_local! {
    pub(super) static OLD_ID: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

#[test]
fn regression_legacy_migration_rollback() {
    let temp = tempfile::Builder::new()
        .prefix("migration-rollback-")
        .tempdir_in(env!("CARGO_MANIFEST_DIR"))
        .unwrap();
    let project = temp.path().join("project");
    let tool = temp.path().join("tool");
    fs::create_dir_all(&project).unwrap();
    fs::create_dir_all(tool.join("bin")).unwrap();
    let bin = if cfg!(windows) {
        "Numera Hook Maker.exe"
    } else {
        "Numera Hook Maker"
    };
    fs::write(tool.join("bin").join(bin), "synthetic test path").unwrap();
    let req = InstallRequest {
        tool_root: tool.clone(),
        hook_name: "Session-Summary-Check".into(),
        scope: "project".into(),
        target_project: project.to_string_lossy().into_owned(),
        events: vec!["Stop".into()],
        clients: vec!["claude".into(), "codex".into()],
        timeout: Some(90),
        profile: String::new(),
        config_path: String::new(),
        result_path: None,
        batch_backup_stamp: "seed".into(),
        skip_registry_write: false,
    };
    let initial = install_hook(&req);
    assert_eq!(initial.overall, OverallResult::Ok, "{initial:?}");
    let id = initial.record.unwrap().id;
    let old_id = short_hash("synthetic migration legacy id");
    assert_ne!(id, old_id);
    let mut registry = read_install_registry(&tool);
    let crate::registry::model::RegistryRecord::Managed(old) = &mut registry.installs[0] else {
        panic!("managed record")
    };
    old.id = old_id.clone();
    let paths = [
        project.join(".claude/settings.local.json"),
        project.join(".codex/hooks.json"),
    ];
    for sub in old.clients.values_mut().flatten() {
        sub.command = sub.command.replace(&id, &old_id);
        sub.command_windows = sub.command_windows.replace(&id, &old_id);
    }
    for path in &paths {
        let original = fs::read_to_string(path).unwrap().replace(&id, &old_id);
        // Formatting is intentionally distinct from atomic JSON, so rollback must restore exact bytes.
        fs::write(path, format!("\n{original}\n")).unwrap();
    }
    save_install_registry(&tool, &registry).unwrap();
    let original = paths.each_ref().map(|path| fs::read(path).unwrap());
    OLD_ID.set(Some(old_id.clone()));
    let mut reinstall = req.clone();
    reinstall.batch_backup_stamp = "migration".into();
    let mut redirected = registry.clone();
    let crate::registry::model::RegistryRecord::Managed(row) = &mut redirected.installs[0] else {
        panic!("managed")
    };
    row.clients
        .get_mut("codex")
        .unwrap()
        .as_mut()
        .unwrap()
        .settings_path = tool.join("other.json").to_string_lossy().into_owned();
    save_install_registry(&tool, &redirected).unwrap();
    let displaced = install_hook(&reinstall);
    assert!(displaced.error.unwrap().contains("scope changed"));
    assert_eq!(fs::read(&paths[0]).unwrap(), original[0]);
    let crate::registry::model::RegistryRecord::Managed(row) = &mut redirected.installs[0] else {
        panic!("managed")
    };
    row.schema = 1;
    save_install_registry(&tool, &redirected).unwrap();
    let obsolete = install_hook(&reinstall);
    assert!(obsolete.error.unwrap().contains("needs review"));
    save_install_registry(&tool, &registry).unwrap();
    let mut publish_failure = reinstall.clone();
    publish_failure.batch_backup_stamp = "blocked".into();
    let blocked_backup = paths[1].with_file_name("hooks.json.bak-blocked");
    fs::create_dir(&blocked_backup).unwrap();
    let partial_write = install_hook(&publish_failure);
    assert_ne!(partial_write.overall, OverallResult::Ok);
    assert!(partial_write.error.is_some());
    assert_eq!(fs::read(&paths[0]).unwrap(), original[0]);
    assert_eq!(fs::read(&paths[1]).unwrap(), original[1]);
    assert!(get_install_record_by_id(&tool, &old_id).is_some());
    fs::remove_dir(blocked_backup).unwrap();
    fs::write(&paths[1], r#"{"hooks": {"Stop": 7}}"#).unwrap();
    let malformed = install_hook(&reinstall);
    assert_ne!(malformed.overall, OverallResult::Ok);
    assert_eq!(fs::read(&paths[0]).unwrap(), original[0]);
    assert_eq!(
        fs::read_to_string(&paths[1]).unwrap(),
        r#"{"hooks": {"Stop": 7}}"#
    );
    assert!(get_install_record_by_id(&tool, &old_id).is_some());
    assert!(get_install_record_by_id(&tool, &id).is_none());
    fs::write(&paths[1], &original[1]).unwrap();
    crate::registry::storage::interrupt_next_migration_commit();
    let interrupted = install_hook(&reinstall);
    assert_ne!(interrupted.overall, OverallResult::Ok, "{interrupted:?}");
    let restored = paths
        .each_ref()
        .map(|path| nhm_core::verified_file::read_regular_single_link(path, 1_048_576).unwrap());
    assert_eq!(restored, original);
    assert!(get_install_record_by_id(&tool, &old_id).is_some());
    assert!(get_install_record_by_id(&tool, &id).is_none());
    let mut partial = reinstall.clone();
    partial.clients = vec!["claude".into()];
    let retained = install_hook(&partial);
    assert_eq!(retained.overall, OverallResult::Ok, "{retained:?}");
    assert_eq!(retained.record.unwrap().id, old_id);
    assert!(get_install_record_by_id(&tool, &id).is_none());
    let success = install_hook(&reinstall);
    OLD_ID.set(None);
    assert_eq!(success.overall, OverallResult::Ok, "{success:?}");
    assert!(get_install_record_by_id(&tool, &old_id).is_none());
    assert_eq!(
        get_install_record_by_id(&tool, &id)
            .unwrap()
            .installed_client_names()
            .len(),
        2
    );
}

#[test]
fn regression_legacy_migration_preserves_concurrent_edit() {
    let temp = tempfile::Builder::new()
        .prefix("migration-concurrent-")
        .tempdir_in(env!("CARGO_MANIFEST_DIR"))
        .unwrap();
    let settings = temp.path().join("settings.json");
    fs::write(&settings, "{}\n").unwrap();
    let events = vec!["Stop".to_owned()];
    let spec = SettingsRegistrationSpec {
        settings_path: &settings,
        client_id: "claude",
        friendly_name: "Session-Summary-Check",
        source_name: "Session-Summary-Check",
        profile_id: "",
        config_path: "",
        record_id: "migration",
        events: &events,
        binary_path: "/bin/Numera Hook Maker",
        timeout: 90,
        backup_stamp: "test",
    };
    let mut prepared = MigrationRegistration::prepare(&spec).unwrap();
    prepared.publish("test").unwrap();
    fs::write(&settings, "{\"external\":true}\n").unwrap();
    let mut conflicting = BTreeMap::from([("claude".into(), prepared)]);
    let error = rollback_migration(&mut conflicting, "commit interrupted".into());
    assert!(error.contains("manual recovery"));
    assert_eq!(
        fs::read_to_string(settings).unwrap(),
        "{\"external\":true}\n"
    );
}

#[test]
fn migration_prepared_settings_preserve_changes_before_publish_and_remove_own_new_file() {
    let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let settings = temp.path().join("new.json");
    let events = vec!["Stop".to_owned()];
    let spec = SettingsRegistrationSpec {
        settings_path: &settings,
        client_id: "claude",
        friendly_name: "Session-Summary-Check",
        source_name: "Session-Summary-Check",
        profile_id: "",
        config_path: "",
        record_id: "migration",
        events: &events,
        binary_path: "/bin/Numera Hook Maker",
        timeout: 90,
        backup_stamp: "test",
    };
    let mut prepared = MigrationRegistration::prepare(&spec).unwrap();
    prepared.rollback().unwrap();
    fs::write(&settings, "{\"external\":true}").unwrap();
    assert!(prepared.publish("test").unwrap_err().contains("changed"));
    assert_eq!(
        fs::read_to_string(&settings).unwrap(),
        "{\"external\":true}"
    );
    drop(prepared);
    fs::remove_file(&settings).unwrap();
    let mut prepared = MigrationRegistration::prepare(&spec).unwrap();
    prepared.publish("test").unwrap();
    assert!(settings.is_file());
    prepared.rollback().unwrap();
    assert!(!settings.exists());
    drop(prepared);
    fs::create_dir(&settings).unwrap();
    assert!(MigrationRegistration::prepare(&spec).is_err());
    assert!(settings.is_dir());
}
