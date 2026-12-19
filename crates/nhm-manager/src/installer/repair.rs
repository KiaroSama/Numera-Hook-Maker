//! Repair workflow for managed installations (`Repair-Hook` Rust equivalent).

use crate::installer::evaluate::{
    RecordEvaluation, RecordUpdateState, evaluate_record_update_state,
};
use crate::installer::install::{
    ClientRepairBinding, InstallReport, InstallRequest, install_hook_for_repair,
};
use crate::registry::model::InstallRecord;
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

    let clients = if eval.clients_to_repair.is_empty() {
        managed.installed_client_names()
    } else {
        eval.clients_to_repair.clone()
    };
    if clients.is_empty() {
        return Err(format!(
            "Managed install record '{record_id}' has no installed clients."
        ));
    }
    Ok(repair_client_bindings(
        tool_root, &managed, &eval, &clients, "", false,
    ))
}

/// Reinstall selected managed bindings without deriving one client's choices from another.
pub(crate) fn repair_client_bindings(
    tool_root: &Path,
    record: &InstallRecord,
    evaluation: &RecordEvaluation,
    clients: &[String],
    backup_stamp: &str,
    skip_registry_write: bool,
) -> InstallReport {
    let bindings = clients
        .iter()
        .filter_map(|id| {
            let saved = record.clients.get(id)?.as_ref()?;
            let events = evaluation.migrated_events.get(id).unwrap_or(&saved.events);
            Some((
                id.as_str(),
                ClientRepairBinding {
                    events,
                    timeout: saved.timeout,
                },
            ))
        })
        .collect();
    let req = InstallRequest {
        tool_root: tool_root.to_path_buf(),
        hook_name: record.friendly_name.clone(),
        scope: record.scope.clone(),
        target_project: record.target_project_root.clone(),
        events: Vec::new(),
        clients: clients.to_vec(),
        timeout: None,
        profile: record.profile.clone(),
        config_path: record.config_path.clone(),
        result_path: None,
        batch_backup_stamp: backup_stamp.to_owned(),
        skip_registry_write,
    };
    install_hook_for_repair(&req, &bindings)
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/installer_repair.rs"]
mod coverage_installer_repair;
