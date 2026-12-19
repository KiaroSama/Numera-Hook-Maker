use super::*;
use crate::registry::model::{InstallRegistry, RegistryRecord};
use crate::registry::storage::save_install_registry;
use std::fs;

#[test]
fn repair_hook_by_id_rejects_missing_unreachable_and_clientless_records() {
    let tmp = tempfile::tempdir().unwrap();
    let tool = tmp.path().join("tool");
    let proj = tmp.path().join("proj");
    fs::create_dir_all(&tool).unwrap();
    fs::create_dir_all(&proj).unwrap();

    assert!(
        repair_hook_by_id(&tool, "nope")
            .unwrap_err()
            .contains("not found")
    );

    let unreachable = InstallRecord {
        id: "unr1".to_owned(),
        schema: 2,
        friendly_name: "Secrets-Check".to_owned(),
        scope: "project".to_owned(),
        target_project_root: tmp.path().join("gone").to_string_lossy().into_owned(),
        ..InstallRecord::default()
    };
    let clientless = InstallRecord {
        id: "noc1".to_owned(),
        schema: 2,
        friendly_name: "Secrets-Check".to_owned(),
        scope: "project".to_owned(),
        target_project_root: proj.to_string_lossy().into_owned(),
        ..InstallRecord::default()
    };
    let mut reg = InstallRegistry::default();
    reg.installs.push(RegistryRecord::Managed(unreachable));
    reg.installs.push(RegistryRecord::Managed(clientless));
    save_install_registry(&tool, &reg).unwrap();

    assert!(
        repair_hook_by_id(&tool, "unr1")
            .unwrap_err()
            .contains("project root missing")
    );
    assert!(
        repair_hook_by_id(&tool, "noc1")
            .unwrap_err()
            .contains("no installed clients")
    );
}
