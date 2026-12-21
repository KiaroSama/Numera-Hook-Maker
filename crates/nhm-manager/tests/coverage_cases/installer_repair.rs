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

#[test]
fn batch_defers_bridges_but_direct_repair_and_fleet_finish_publish_them() {
    use crate::fleet::{preview_fleet_update, run_fleet_update};
    use crate::installer::install::install_hook;
    use crate::results::OverallResult;

    let tmp = tempfile::tempdir().unwrap();
    let tool = tmp.path().join("tool");
    let project = tmp.path().join("project");
    fs::create_dir_all(tool.join("bin")).unwrap();
    fs::create_dir_all(&project).unwrap();
    let binary = if cfg!(windows) {
        "Numera Hook Maker.exe"
    } else {
        "Numera Hook Maker"
    };
    fs::write(tool.join("bin").join(binary), b"fixture").unwrap();
    let mut records = Vec::new();
    for (hook, timeout) in [("Session-Summary-Check", 112), ("Secrets-Check", 128)] {
        let report = install_hook(&InstallRequest {
            tool_root: tool.clone(),
            hook_name: hook.into(),
            scope: "project".into(),
            target_project: project.to_string_lossy().into_owned(),
            events: vec!["Stop".into()],
            clients: vec!["claude".into()],
            timeout: Some(timeout),
            profile: String::new(),
            config_path: String::new(),
            result_path: None,
            batch_backup_stamp: String::new(),
            skip_registry_write: false,
        });
        assert_eq!(report.overall, OverallResult::Ok);
        records.push(report.record.unwrap());
    }
    let ag = project.join(".agents/hooks.json");
    let oc = project.join(".opencode/plugins/numera-hook-maker-bridge/index.js");
    let settings = project.join(".claude/settings.local.json");
    let clear = || {
        fs::remove_file(&ag).unwrap();
        fs::remove_file(&oc).unwrap();
        fs::write(&settings, b"{}").unwrap();
    };
    clear();
    let rec = &records[0];
    let eval = evaluate_record_update_state(rec, &tool);
    let deferred =
        repair_client_bindings(&tool, rec, &eval, &eval.clients_to_repair, "batch", true);
    assert_eq!(deferred.overall, OverallResult::Ok);
    assert!(!ag.exists() && !oc.exists());
    let direct = repair_hook_by_id(&tool, &records[1].id).unwrap();
    assert_eq!(direct.overall, OverallResult::Ok);
    assert!(ag.is_file() && oc.is_file());
    clear();
    let summary = run_fleet_update(&tool, None);
    assert_eq!(
        (summary.updated, summary.failed, summary.bridges_synced),
        (2, 0, 1)
    );
    assert!(ag.is_file() && oc.is_file());
    let doc: serde_json::Value = serde_json::from_slice(&fs::read(settings).unwrap()).unwrap();
    let mut timeouts: Vec<_> = doc["hooks"]["Stop"]
        .as_array()
        .unwrap()
        .iter()
        .map(|group| group["hooks"][0]["timeout"].as_u64().unwrap())
        .collect();
    timeouts.sort_unstable();
    assert_eq!(timeouts, [112, 128]);
    assert_eq!(preview_fleet_update(&tool).current, 2);
}
