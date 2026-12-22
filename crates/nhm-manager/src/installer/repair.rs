//! Repair workflow for managed installations (`Repair-Hook` Rust equivalent).

use crate::installer::evaluate::{
    RecordEvaluation, RecordUpdateState, evaluate_record_update_state,
};
use crate::installer::install::{
    ClientRepairBinding, InstallReport, InstallRequest, install_hook_for_repair,
};
use crate::registry::model::{InstallRecord, RegistryStateKind};
use crate::registry::storage::read_install_registry_state;
use std::path::Path;

pub fn repair_hook_by_id(tool_root: &Path, record_id: &str) -> Result<InstallReport, String> {
    repair_selected(tool_root, record_id, None, true)?
        .ok_or_else(|| "Repair was not applied".to_owned())
}

pub fn repair_selected(
    tool_root: &Path,
    record_id: &str,
    client: Option<&str>,
    apply: bool,
) -> Result<Option<InstallReport>, String> {
    let reg_state = read_install_registry_state(tool_root);
    if reg_state.state == RegistryStateKind::Corrupt {
        return Err(format!(
            "Install registry is corrupt: {}",
            reg_state.warning
        ));
    }
    let managed = reg_state
        .registry
        .installs
        .into_iter()
        .filter_map(|r| r.into_managed())
        .find(|m| m.id == record_id)
        .ok_or_else(|| format!("Managed install record '{record_id}' not found."))?;

    let eval = evaluate_record_update_state(&managed, tool_root);
    if eval.state == RecordUpdateState::Unreachable {
        return Err(eval.detail);
    }

    let clients = if let Some(client) = client {
        let client = client.to_ascii_lowercase();
        let sub = managed
            .clients
            .get(&client)
            .and_then(Option::as_ref)
            .filter(|s| s.installed && s.enabled)
            .ok_or("Selected client is not installed or is disabled")?;
        let expected = crate::registry::validate::get_canonical_client_settings_path(
            &client,
            &managed.scope,
            &managed.target_project_root,
        )
        .ok_or("Cannot resolve client settings")?;
        let path = Path::new(&expected);
        if !crate::registry::validate::validate_managed_record(&managed).ok
            || !crate::path_canonical::paths_equal_platform(
                &sub.settings_path,
                &expected.replace('\\', "/"),
            )
            || crate::path_canonical::path_has_reparse_component(path)
            || path.is_symlink()
            || (path.exists() && !path.is_file())
        {
            return Err("Selected client settings no longer match the saved binding".into());
        }
        vec![client]
    } else if eval.clients_to_repair.is_empty() {
        managed.installed_client_names()
    } else {
        eval.clients_to_repair.clone()
    };
    if clients.is_empty() {
        return Err(format!(
            "Managed install record '{record_id}' has no installed clients."
        ));
    }
    if !apply {
        return Ok(None);
    }
    let report = repair_client_bindings(tool_root, &managed, &eval, &clients, "", false);
    if let Some(client) = client {
        let fresh = crate::registry::storage::get_install_record_by_id(tool_root, record_id)
            .ok_or("Repaired record is missing")?;
        let checked = evaluate_record_update_state(&fresh, tool_root);
        if report.overall != crate::results::OverallResult::Ok
            || checked.state == RecordUpdateState::Unreachable
            || checked
                .clients_to_repair
                .iter()
                .any(|id| id.eq_ignore_ascii_case(client))
        {
            return Err(format!(
                "Selected client repair failed verification: {}",
                checked.detail
            ));
        }
    }
    Ok(Some(report))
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
