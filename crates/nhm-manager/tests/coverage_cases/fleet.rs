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
