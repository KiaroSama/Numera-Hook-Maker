//! Repair workflow for managed installations (`Repair-Hook` Rust equivalent).

use crate::catalog::{effective_timeout_seconds, find_catalog_entry};
use crate::installer::evaluate::{RecordUpdateState, evaluate_record_update_state};
use crate::installer::install::{InstallReport, InstallRequest, install_hook};
use crate::registry::storage::read_install_registry;
use std::path::Path;

pub fn repair_hook_by_id(tool_root: &Path, record_id: &str) -> Result<InstallReport, String> {
    let reg = read_install_registry(tool_root);
    let managed = reg
        .installs
        .into_iter()
        .filter_map(|r| r.into_managed())
        .find(|m| m.id == record_id)
        .ok_or_else(|| format!("Managed install record '{record_id}' not found."))?;

    let eval = evaluate_record_update_state(&managed, tool_root);
    if eval.state == RecordUpdateState::Unreachable {
        return Err(eval.detail);
    }

    let entry = find_catalog_entry(&managed.friendly_name);
    let events = eval.migrated_events.unwrap_or_else(|| {
        managed
            .clients
            .values()
            .flatten()
            .find_map(|s| (!s.events.is_empty()).then(|| s.events.clone()))
            .unwrap_or_default()
    });
    let clients = if eval.clients_to_repair.is_empty() {
        managed.installed_client_names()
    } else {
        eval.clients_to_repair
    };
    let max_timeout = managed.clients.values().flatten().map(|s| s.timeout).max();

    let req = InstallRequest {
        tool_root: tool_root.to_path_buf(),
        hook_name: managed.friendly_name.clone(),
        scope: managed.scope.clone(),
        target_project: managed.target_project_root.clone(),
        events,
        clients,
        timeout: Some(effective_timeout_seconds(entry, max_timeout)),
        profile: managed.profile.clone(),
        config_path: managed.config_path.clone(),
        result_path: None,
        batch_backup_stamp: String::new(),
        skip_registry_write: false,
    };
    Ok(install_hook(&req))
}
