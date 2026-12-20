use super::*;
use crate::installer::install::{InstallRequest, install_hook};
use crate::installer::settings::build_hook_command_with_profile;
use crate::registry::model::{InstallRegistry, RegistryRecord};
use crate::registry::storage::save_install_registry;
use std::fs;

#[test]
fn evaluate_distinguishes_unreachable_current_stale_and_missing_settings() {
    assert_eq!(RecordUpdateState::Current.as_str(), "current");
    assert_eq!(RecordUpdateState::Stale.as_str(), "stale");
    assert_eq!(
        RecordUpdateState::PendingMigration.as_str(),
        "pending-migration"
    );
    assert_eq!(RecordUpdateState::Unreachable.as_str(), "unreachable");
    assert_eq!(RecordUpdateState::Skipped.as_str(), "skipped");

    let tmp = tempfile::tempdir().unwrap();
    let tool = tmp.path().join("tool");
    let proj = tmp.path().join("proj");
    fs::create_dir_all(tool.join("bin")).unwrap();
    #[cfg(windows)]
    fs::write(tool.join("bin").join("Numera Hook Maker.exe"), b"").unwrap();
    #[cfg(not(windows))]
    fs::write(tool.join("bin").join("Numera Hook Maker"), b"").unwrap();
    fs::create_dir_all(&proj).unwrap();

    // Missing project root -> Unreachable
    let missing_rec = InstallRecord {
        id: "miss1".to_owned(),
        schema: 2,
        friendly_name: "Secrets-Check".to_owned(),
        scope: "project".to_owned(),
        target_project_root: tmp.path().join("nope").to_string_lossy().into_owned(),
        ..InstallRecord::default()
    };
    let ev = evaluate_record_update_state(&missing_rec, &tool);
    assert_eq!(ev.state, RecordUpdateState::Unreachable);
    assert!(ev.detail.contains("project root missing"));

    // Fresh codex install -> Current
    let report = install_hook(&InstallRequest {
        tool_root: tool.clone(),
        hook_name: "Secrets-Check".to_owned(),
        scope: "project".to_owned(),
        target_project: proj.to_string_lossy().into_owned(),
        events: vec!["PreToolUse".to_owned()],
        clients: vec!["codex".to_owned()],
        timeout: None,
        profile: String::new(),
        config_path: String::new(),
        result_path: None,
        batch_backup_stamp: String::new(),
        skip_registry_write: false,
    });
    let mut rec = report.record.unwrap();
    assert_eq!(
        evaluate_record_update_state(&rec, &tool).state,
        RecordUpdateState::Current
    );

    // Legacy runtimeRoot path triggers drift
    if let Some(Some(sub)) = rec.clients.get_mut("codex") {
        sub.runtime_root = "/tmp/Hook-Maker/Secrets-Check".to_owned();
    }
    let stale_root = evaluate_record_update_state(&rec, &tool);
    assert_eq!(stale_root.state, RecordUpdateState::Stale);
    assert!(stale_root.detail.contains("legacy runtimeRoot"));

    // Drifted command triggers drift
    if let Some(Some(sub)) = rec.clients.get_mut("codex") {
        sub.runtime_root = proj.to_string_lossy().into_owned();
        sub.command = "echo legacy".to_owned();
    }
    let stale_cmd = evaluate_record_update_state(&rec, &tool);
    assert_eq!(stale_cmd.state, RecordUpdateState::Stale);
    assert!(
        stale_cmd
            .detail
            .contains("legacy or drifted command/timeout")
    );

    // Missing settings file triggers drift
    let settings = proj.join(".codex/hooks.json");
    let orig = fs::read(&settings).unwrap();
    fs::remove_file(&settings).unwrap();
    if let Some(Some(sub)) = rec.clients.get_mut("codex") {
        sub.command = build_hook_command_with_profile(
            &resolve_binary_command_path(Some(&tool)),
            "Secrets-Check",
            "codex",
            "",
        );
    }
    let stale_missing = evaluate_record_update_state(&rec, &tool);
    assert_eq!(stale_missing.state, RecordUpdateState::Stale);
    assert!(stale_missing.detail.contains("settings file missing"));

    // Empty hooks object triggers drift
    fs::write(&settings, b"{}").unwrap();
    let stale_no_hooks = evaluate_record_update_state(&rec, &tool);
    assert_eq!(stale_no_hooks.state, RecordUpdateState::Stale);
    assert!(stale_no_hooks.detail.contains("hooks section missing"));

    // Save and verify empty event array triggers drift
    fs::write(&settings, br#"{"hooks":{}}"#).unwrap();
    let stale_ev = evaluate_record_update_state(&rec, &tool);
    assert_eq!(stale_ev.state, RecordUpdateState::Stale);
    assert!(stale_ev.detail.contains("missing event"));

    // Missing bridge check for claude record
    fs::write(&settings, &orig).unwrap();
    let claude_rep = install_hook(&InstallRequest {
        tool_root: tool.clone(),
        hook_name: "Secrets-Check".to_owned(),
        scope: "project".to_owned(),
        target_project: proj.to_string_lossy().into_owned(),
        events: vec!["PreToolUse".to_owned()],
        clients: vec!["claude".to_owned()],
        timeout: None,
        profile: String::new(),
        config_path: String::new(),
        result_path: None,
        batch_backup_stamp: String::new(),
        skip_registry_write: false,
    });
    let claude_rec = claude_rep.record.unwrap();
    let agy_bridge = proj.join(".agents/hooks.json");
    if agy_bridge.is_file() {
        fs::remove_file(&agy_bridge).unwrap();
    }
    let bridge_ev = evaluate_record_update_state(&claude_rec, &tool);
    assert!(bridge_ev.missing_bridges);
    assert_eq!(bridge_ev.state, RecordUpdateState::Stale);
    assert!(bridge_ev.detail.contains("bridge"));

    let mut reg = InstallRegistry::default();
    reg.installs.push(RegistryRecord::Managed(claude_rec));
    save_install_registry(&tool, &reg).unwrap();
}
