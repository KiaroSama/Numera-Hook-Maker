use nhm_manager::installer::repair::repair_selected;
use nhm_manager::installer::{InstallRequest, install_hook};
use nhm_manager::registry::model::RegistryRecord;
use nhm_manager::registry::storage::{
    get_install_record_by_id, get_install_registry_dir, get_install_state_dir,
    read_install_registry, save_install_registry,
};
use nhm_manager::results::OverallResult;
use nhm_manager::uninstaller::uninstall::{RemovalMode, UninstallRequest, uninstall_with_options};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};

fn fixture() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let temp = tempfile::Builder::new()
        .prefix("manager-boundary-")
        .tempdir_in(env!("CARGO_MANIFEST_DIR"))
        .unwrap();
    let tool = temp.path().join("tool");
    let project = temp.path().join("project");
    fs::create_dir_all(tool.join("bin")).unwrap();
    fs::create_dir(&project).unwrap();
    let bin = if cfg!(windows) {
        "Numera Hook Maker.exe"
    } else {
        "Numera Hook Maker"
    };
    fs::write(tool.join("bin").join(bin), "synthetic binary path").unwrap();
    (temp, tool, project)
}

fn install_request(tool: &Path, project: &Path, clients: &[&str]) -> InstallRequest {
    InstallRequest {
        tool_root: tool.into(),
        hook_name: "Session-Summary-Check".into(),
        scope: "project".into(),
        target_project: project.to_string_lossy().into_owned(),
        events: vec!["Stop".into()],
        clients: clients.iter().map(|c| (*c).into()).collect(),
        timeout: Some(90),
        profile: String::new(),
        config_path: String::new(),
        result_path: None,
        batch_backup_stamp: "boundary".into(),
        skip_registry_write: false,
    }
}

fn removal(tool: &Path, id: &str, clients: &[&str]) -> UninstallRequest {
    UninstallRequest {
        tool_root: tool.into(),
        record_id: id.into(),
        clients: clients.iter().map(|c| (*c).into()).collect(),
        retire_sync_routes: true,
        result_path: None,
        batch_backup_stamp: "remove".into(),
        skip_registry_write: false,
    }
}

#[test]
fn installer_refuses_lifecycle_and_binding_path_conflicts_without_settings_writes() {
    let (_temp, tool, project) = fixture();
    let req = install_request(&tool, &project, &["codex"]);
    let state = get_install_state_dir(&tool);
    fs::write(&state, "unrelated state contents").unwrap();
    let rejected = install_hook(&req);
    assert_ne!(rejected.overall, OverallResult::Ok);
    assert!(rejected.record.is_none());
    assert!(!project.join(".codex/hooks.json").exists());
    assert_eq!(
        fs::read_to_string(&state).unwrap(),
        "unrelated state contents"
    );
    fs::remove_file(&state).unwrap();
    fs::create_dir(&state).unwrap();
    let root = nhm_manager::path_canonical::resolve_real_directory_path(&project.to_string_lossy());
    let key = nhm_core::hash::short_hash(&format!(
        "session-summary-check|{}|",
        root.to_ascii_lowercase()
    ));
    let blocker = state.join(format!("binding-{key}.lock"));
    fs::create_dir(&blocker).unwrap();
    let failed_binding = install_hook(&req);
    assert_ne!(failed_binding.overall, OverallResult::Ok);
    assert!(failed_binding.record.is_none());
    assert!(!project.join(".codex/hooks.json").exists());
    assert!(blocker.is_dir());
}

#[test]
fn installer_reports_registry_and_bridge_failures_and_preserves_corrupt_inputs() {
    let (_temp, tool, project) = fixture();
    let registry = get_install_registry_dir(&tool);
    fs::create_dir_all(&registry).unwrap();
    let metadata = registry.join("_meta.json");
    fs::write(&metadata, "{\"version\":999}").unwrap();
    let failed = install_hook(&install_request(&tool, &project, &["codex"]));
    assert_ne!(failed.overall, OverallResult::Ok);
    assert!(
        failed
            .acc
            .entries()
            .iter()
            .any(|row| row.reason == "registryWriteFailed")
    );
    assert_eq!(fs::read_to_string(&metadata).unwrap(), "{\"version\":999}");
    fs::remove_file(&metadata).unwrap();
    let blocker = project.join(".agents");
    fs::write(&blocker, "user content").unwrap();
    let bridge_failure = install_hook(&install_request(&tool, &project, &["claude"]));
    assert_ne!(bridge_failure.overall, OverallResult::Ok);
    assert!(
        bridge_failure
            .acc
            .entries()
            .iter()
            .any(|row| row.reason == "bridgeWriteFailed")
    );
    assert_eq!(fs::read_to_string(&blocker).unwrap(), "user content");
    let id = bridge_failure.record.unwrap().id;
    assert!(get_install_record_by_id(&tool, &id).is_some());
    assert!(
        repair_selected(&tool, &id, Some("claude"), true)
            .unwrap_err()
            .contains("verification")
    );
    assert_eq!(fs::read_to_string(&blocker).unwrap(), "user content");
}

#[test]
fn managed_uninstall_handles_missing_peer_settings_and_standalone_last_binding() {
    let (_temp, tool, project) = fixture();
    let report = install_hook(&install_request(&tool, &project, &["codex", "opencode"]));
    assert_eq!(report.overall, OverallResult::Ok, "{report:?}");
    let id = report.record.unwrap().id;
    let rejected = uninstall_with_options(
        &removal(&tool, &id, &["codex"]),
        RemovalMode::Complete,
        true,
    );
    assert!(rejected.error.unwrap().contains("Incompatible"));
    let codex = project.join(".codex/hooks.json");
    let original = fs::read(&codex).unwrap();
    let skip = uninstall_with_options(
        &removal(&tool, &id, &["antigravity"]),
        RemovalMode::Ordinary,
        false,
    );
    assert!(skip.error.is_none());
    assert_eq!(fs::read(&codex).unwrap(), original);
    assert!(get_install_record_by_id(&tool, &id).is_some());
    let oc = project.join(".opencode/numera-hooks.json");
    let plugin = project.join(".opencode/plugins/numera-hook-maker-bridge/index.js");
    assert!(oc.is_file() && plugin.is_file());
    let removed = uninstall_with_options(
        &removal(&tool, &id, &["opencode"]),
        RemovalMode::Ordinary,
        false,
    );
    assert!(removed.error.is_none(), "{removed:?}");
    assert!(!oc.exists() && !plugin.exists());
    assert_eq!(fs::read(&codex).unwrap(), original);
    let mut document: Value = serde_json::from_slice(&original).unwrap();
    document["hooks"]["Stop"][0]["hooks"][0]["command_windows"] = json!("external changed command");
    fs::write(&codex, document.to_string()).unwrap();
    let conflict = uninstall_with_options(&removal(&tool, &id, &[]), RemovalMode::Ordinary, true);
    assert!(conflict.error.unwrap().contains("changed"));
    fs::write(&codex, "{\"other\":true}").unwrap();
    let empty_hooks =
        uninstall_with_options(&removal(&tool, &id, &[]), RemovalMode::Ordinary, false);
    assert!(empty_hooks.error.is_none());
    assert!(empty_hooks.record_removed);
    assert_eq!(fs::read_to_string(&codex).unwrap(), "{\"other\":true}");
    let again = install_hook(&install_request(&tool, &project, &["codex"]));
    assert_eq!(again.overall, OverallResult::Ok);
    fs::remove_file(codex).unwrap();
    let missing = uninstall_with_options(
        &removal(&tool, &again.record.unwrap().id, &[]),
        RemovalMode::Ordinary,
        false,
    );
    assert!(missing.record_removed);
}

#[test]
fn complete_sync_removal_refuses_shared_profile_membership() {
    let (_temp, tool, project) = fixture();
    let source = project.join("source");
    fs::create_dir(&source).unwrap();
    let config = tool.join("sync.json");
    let route = json!({"id":"route","source":{"root":source,"name":"source"},"destination":{"root":project,"name":"project"}});
    fs::write(
        &config,
        json!({"profiles":[{"id":"Main","name":"Main","routes":[route]}]}).to_string(),
    )
    .unwrap();
    let mut install = install_request(&tool, &project, &["codex"]);
    install.hook_name = "Cross-Project-.ai-Knowledge-Sync".into();
    install.profile = "Main".into();
    install.config_path = config.to_string_lossy().into_owned();
    // Preserve the exact installed record and create independent registry evidence for the same membership.
    let installed = install_hook(&install);
    assert_eq!(installed.overall, OverallResult::Ok, "{installed:?}");
    let record = installed.record.unwrap();
    let mut registry = read_install_registry(&tool);
    let mut peer = registry.installs[0].as_managed().unwrap().clone();
    peer.id = "shared-binding".into();
    registry.installs.push(RegistryRecord::Managed(peer));
    save_install_registry(&tool, &registry).unwrap();
    let before = fs::read(&config).unwrap();
    let req = removal(&tool, &record.id, &[]);
    let refused = uninstall_with_options(&req, RemovalMode::Ordinary, true);
    assert!(refused.error.unwrap().contains("Shared route membership"));
    assert_eq!(fs::read(&config).unwrap(), before);
    assert!(get_install_record_by_id(&tool, &record.id).is_some());
}
