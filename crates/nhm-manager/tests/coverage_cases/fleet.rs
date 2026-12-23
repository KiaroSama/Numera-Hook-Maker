use super::*;
use crate::registry::model::{ClientSubrecord, InstallRegistry};
use crate::registry::storage::{get_install_registry_dir, save_install_registry};
use std::fs;

#[test]
fn preview_and_update_report_unreachable_current_and_corrupt_states() {
    let tmp = tempfile::tempdir().unwrap();
    let tool = tmp.path().join("tool");
    fs::create_dir_all(&tool).unwrap();

    // Empty registry
    let empty = preview_fleet_update(&tool);
    assert_eq!(empty.total_managed, 0);
    assert_eq!(empty.failed, 0);

    // One unreachable managed record
    let missing_proj = tmp.path().join("gone");
    let mut rec = InstallRecord {
        id: "gone1".to_owned(),
        schema: 2,
        friendly_name: "Secrets-Check".to_owned(),
        scope: "project".to_owned(),
        target_project_root: missing_proj.to_string_lossy().into_owned(),
        ..InstallRecord::default()
    };
    rec.clients.insert(
        "codex".to_owned(),
        Some(ClientSubrecord {
            installed: true,
            settings_path: missing_proj
                .join(".codex/hooks.json")
                .to_string_lossy()
                .into_owned(),
            events: vec!["PreToolUse".to_owned()],
            ..ClientSubrecord::default()
        }),
    );
    let mut reg = InstallRegistry::default();
    reg.installs.push(RegistryRecord::Managed(rec));
    save_install_registry(&tool, &reg).unwrap();

    let preview = preview_fleet_update(&tool);
    assert_eq!(preview.total_managed, 1);
    assert_eq!(preview.unreachable, 1);
    assert_eq!(preview.failed, 0);

    // Corrupt registry blocks fleet update without touching files
    let dir = get_install_registry_dir(&tool);
    fs::write(dir.join("broken.json"), b"{bad").unwrap();
    let blocked = run_fleet_update(&tool, None);
    assert_eq!(blocked.failed, 1);
    assert!(blocked.errors[0].contains("Install registry needs attention"));
    assert_eq!(evaluate_fleet(&tool).len(), 1);
}

#[test]
fn registry_cache_is_read_only_on_preview_and_refreshed_on_save() {
    let tmp = tempfile::tempdir().unwrap();
    let tool = tmp.path().join("tool");
    let proj = tmp.path().join("proj");
    fs::create_dir_all(&tool).unwrap();
    fs::create_dir_all(&proj).unwrap();

    let cache_file = tool.join("state").join("install-registry.cache.json");
    let rec = InstallRecord {
        id: "cache1".to_owned(),
        schema: 2,
        friendly_name: "Secrets-Check".to_owned(),
        scope: "project".to_owned(),
        target_project_root: proj.to_string_lossy().into_owned(),
        ..InstallRecord::default()
    };
    let mut reg = InstallRegistry::default();
    reg.installs.push(RegistryRecord::Managed(rec));
    save_install_registry(&tool, &reg).unwrap();
    assert!(cache_file.is_file(), "save must populate registry cache");

    // Removing cache and running read-only preview must NOT recreate it.
    fs::remove_file(&cache_file).unwrap();
    let p1 = preview_fleet_update(&tool);
    assert_eq!(p1.total_managed, 1);
    assert!(!cache_file.exists(), "preview must not create cache");

    // Re-save refreshes cache, then mutating record invalidates via fingerprint.
    save_install_registry(&tool, &reg).unwrap();
    let rec_path = get_install_registry_dir(&tool).join("cache1.json");
    let updated_raw = fs::read_to_string(&rec_path)
        .unwrap()
        .replace("Secrets-Check", "Ignore-Rules-Check");
    fs::write(&rec_path, updated_raw).unwrap();
    let before_bytes = fs::read(&cache_file).unwrap();
    let loaded = crate::registry::storage::read_install_registry(&tool);
    assert_eq!(
        loaded.installs[0].as_managed().unwrap().friendly_name,
        "Ignore-Rules-Check"
    );
    assert_eq!(
        fs::read(&cache_file).unwrap(),
        before_bytes,
        "read path must not overwrite or delete stale cache"
    );

    // C-08: unchanged bridge write reports false.
    let bin = "G:\\bin\\nhm.exe";
    assert!(crate::installer::bridges::write_antigravity_bridge(&proj, bin).unwrap());
    assert!(!crate::installer::bridges::write_antigravity_bridge(&proj, bin).unwrap());

    // C-10: POSIX pre-push wrapper escapes `$` and backticks inside binary path.
    let body = crate::installer::native_git::build_pre_push_wrapper_body(r"/tmp/$HOME/`id`/nhm");
    assert!(body.contains(r"/tmp/\$HOME/\`id\`/nhm"), "{body}");
}
