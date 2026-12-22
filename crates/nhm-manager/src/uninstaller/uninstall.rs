//! Managed removal. Inspect all selected targets before changing any registration.
use super::{checked_file, checked_registry, residue};
use crate::audit::ManagementAuditSession;
use crate::installer::bridges::{
    remove_antigravity_bridge_if_unused, remove_opencode_bridge_if_unused,
};
use crate::installer::native_git::{
    build_stage_wrapper, compare_pre_push_wrapper_body, project_hooks_dir,
};
use crate::installer::settings::{
    backup_settings_file, handler_belongs_to_install, normalize_client_ids,
    project_has_active_claude_hooks, project_has_active_client_hooks, prune_event_handlers,
    read_or_create_settings_object,
};
use crate::path_canonical::{canonical_physical_dir, is_path_alias_of, paths_equal_platform};
use crate::registry::model::{InstallRecord, InstallRegistry, RegistryRecord};
use crate::registry::storage::{
    enter_install_lifecycle, save_install_registry_unlocked, with_install_registry_lock,
};
use crate::registry::validate::{get_canonical_client_settings_path, validate_managed_record};
use crate::results::{ComponentStatus, OverallResult, ResultAccumulator};
use nhm_core::json_io::{acquire_file_lock, write_json_file_atomic};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct UninstallRequest {
    pub tool_root: PathBuf,
    pub record_id: String,
    pub clients: Vec<String>,
    pub retire_sync_routes: bool,
    pub result_path: Option<PathBuf>,
    pub batch_backup_stamp: String,
    pub skip_registry_write: bool,
}

#[derive(Debug, Clone)]
pub struct UninstallReport {
    pub overall: OverallResult,
    pub record_removed: bool,
    pub updated_record: Option<InstallRecord>,
    pub acc: ResultAccumulator,
    pub messages: Vec<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemovalMode {
    Ordinary,
    Complete,
    ForgetUnreadable,
    ForgetAlias,
}

pub fn uninstall_hook(req: &UninstallRequest) -> UninstallReport {
    uninstall_with_options(req, RemovalMode::Ordinary, false)
}

pub fn uninstall_with_options(
    req: &UninstallRequest,
    mode: RemovalMode,
    preview: bool,
) -> UninstallReport {
    let mut report = UninstallReport {
        overall: OverallResult::Ok,
        record_removed: false,
        updated_record: None,
        acc: ResultAccumulator::default(),
        messages: Vec::new(),
        error: None,
    };
    if let Err(e) = execute(req, mode, preview, &mut report) {
        report
            .acc
            .set("removal", ComponentStatus::Failed, "removeError", &e);
        report.error = Some(e);
    }
    report.overall =
        report
            .acc
            .write_uninstall(req.result_path.as_deref(), &req.record_id, preview);
    report
}

fn execute(
    req: &UninstallRequest,
    mode: RemovalMode,
    preview: bool,
    report: &mut UninstallReport,
) -> Result<(), String> {
    let tool = &req.tool_root;
    let id = &req.record_id;
    if mode != RemovalMode::Ordinary
        && (!req.clients.is_empty() || req.skip_registry_write || !req.retire_sync_routes)
    {
        return Err("Incompatible removal options.".into());
    }
    let mut reg = checked_registry(tool, id)?;
    if !reg.installs.iter().any(|r| r.id() == id) {
        if !req.clients.is_empty() {
            return Err(format!("Managed record '{id}' not found."));
        }
        report.acc.set(
            "registry",
            ComponentStatus::Ok,
            "notFound",
            "Already removed.",
        );
        report
            .messages
            .push(format!("Record '{id}' already absent."));
        return Ok(());
    }
    let _guard = if preview || req.skip_registry_write {
        None
    } else {
        let guard = enter_install_lifecycle(tool)?;
        reg = checked_registry(tool, id)?;
        Some(guard)
    };
    let record = reg
        .installs
        .iter()
        .find(|r| r.id() == id)
        .and_then(RegistryRecord::as_managed)
        .ok_or("Expected a managed record.")?;
    if matches!(
        mode,
        RemovalMode::ForgetAlias | RemovalMode::ForgetUnreadable
    ) {
        check_forget(record, &reg, mode)?;
        if !preview {
            persist(tool, record, None, mode)?;
            report.record_removed = true;
        }
        let reason = if preview {
            "wouldForget"
        } else if mode == RemovalMode::ForgetAlias {
            "aliasForgotten"
        } else {
            "forgotten"
        };
        report
            .acc
            .set("registry", ComponentStatus::Ok, reason, "Registry only");
        report
            .messages
            .push(format!("{reason} '{id}' (registry only)"));
        return Ok(());
    }
    let verdict = validate_managed_record(record);
    if !verdict.ok {
        return Err(verdict.reason);
    }
    let names = record.installed_client_names();
    let targets = if req.clients.is_empty() {
        names.clone()
    } else {
        normalize_client_ids(&req.clients)?
    };
    let removing_all = names.iter().all(|n| targets.contains(n));
    let mut next = record.clone();
    let mut selected = Vec::new();
    for client in targets {
        if !names.contains(&client) {
            report
                .acc
                .set(&client, ComponentStatus::Skipped, "notInstalled", "");
            continue;
        }
        edit_client(record, &client, &req.batch_backup_stamp, true)?;
        next.clients.remove(&client);
        selected.push(client);
    }
    let companion = removing_all
        && !req.skip_registry_write
        && (record.friendly_name == "Utf8-Encoding-Check"
            || (mode == RemovalMode::Complete && record.friendly_name == "Secrets-Check"))
        && !reg
            .installs
            .iter()
            .filter_map(RegistryRecord::as_managed)
            .any(|r| {
                r.id != record.id
                    && r.friendly_name == record.friendly_name
                    && paths_equal_platform(&r.target_project_root, &record.target_project_root)
                    && !r.installed_client_names().is_empty()
            })
        && crate::installer::companion::update(tool, &reg, record, false, true)?;
    let complete = mode == RemovalMode::Complete;
    let cleanup_signal = removing_all
        && record.scope == "project"
        && record.friendly_name == "Test-Temp-Cleanup"
        && !req.skip_registry_write;
    let markers = if complete || cleanup_signal {
        residue::plan(record, &reg, companion, complete)?
    } else {
        vec![]
    };
    let native = removing_all && record.native_git.as_ref().is_some_and(|n| n.installed);
    if native {
        restore_pre_push(record, true)?;
    }
    if complete
        && record.hook_type == "Engine"
        && (record.profile.is_empty() || record.config_path.is_empty())
    {
        return Err("Complete sync removal requires a saved profile and config.".into());
    }
    let sync = removing_all
        && req.retire_sync_routes
        && record.hook_type == "Engine"
        && !record.profile.is_empty()
        && !record.config_path.is_empty();
    if sync
        && reg
            .installs
            .iter()
            .filter_map(RegistryRecord::as_managed)
            .any(|r| {
                r.id != record.id
                    && r.hook_type == "Engine"
                    && r.profile == record.profile
                    && paths_equal_platform(&r.target_project_root, &record.target_project_root)
                    && !r.installed_client_names().is_empty()
            })
    {
        return Err("Shared route membership requires review.".into());
    }
    if sync {
        super::sync::retire(record, mode == RemovalMode::Complete, true)?;
    }
    let mut audit = (!preview).then(|| ManagementAuditSession::start(tool, "Uninstall-Hook", None));
    for client in &selected {
        if let Some(log) = audit.as_mut() {
            edit_client(record, client, &req.batch_backup_stamp, false)?;
            log.write_component(client, "ok", "");
        }
        let action = if preview { "Would remove" } else { "Removed" };
        report.acc.set(
            client,
            ComponentStatus::Ok,
            if preview { "wouldRemove" } else { "removed" },
            "",
        );
        report
            .messages
            .push(format!("{action} {} for {client}", record.friendly_name));
    }
    if companion {
        if !preview {
            crate::installer::companion::update(tool, &reg, record, false, false)?;
        }
        report
            .acc
            .set("chainStage", ComponentStatus::Ok, "retireCompanion", "");
    }
    if native {
        if !preview {
            restore_pre_push(record, false)?;
        }
        report
            .acc
            .set("nativeGit", ComponentStatus::Ok, "prePush", "");
    }
    if sync {
        if !preview {
            super::sync::retire(record, mode == RemovalMode::Complete, false)?;
        }
        report
            .acc
            .set("sync", ComponentStatus::Ok, "retireRoutes", "");
    }
    if complete || cleanup_signal {
        for path in &markers {
            if !preview && checked_file(path)? {
                let _lock = acquire_file_lock(path, 2000)?;
                if checked_file(path)? {
                    fs::remove_file(path).map_err(|e| e.to_string())?;
                }
            }
        }
        let msg = format!("{} unshared operational marker(s)", markers.len());
        report
            .acc
            .set("state", ComponentStatus::Ok, "complete", &msg);
        report.messages.push(msg);
    }
    if !preview && !selected.is_empty() && record.scope == "project" {
        cleanup_bridges(Path::new(&record.target_project_root), &selected)?;
    }
    if !req.skip_registry_write {
        if !preview {
            persist(tool, record, (!removing_all).then_some(&next), mode)?;
            report.record_removed = removing_all;
            report.updated_record = (!removing_all).then_some(next);
        }
        report.acc.set(
            "registry",
            ComponentStatus::Ok,
            if preview { "wouldUpdate" } else { "updated" },
            "",
        );
    }
    if let Some(mut log) = audit {
        log.write_event(
            "uninstall-outcome",
            json!({"overall":report.acc.overall().as_str(),"recordRemoved":report.record_removed}),
        );
    }
    Ok(())
}

fn check_forget(r: &InstallRecord, reg: &InstallRegistry, mode: RemovalMode) -> Result<(), String> {
    let valid = validate_managed_record(r).ok;
    if mode == RemovalMode::ForgetUnreadable {
        return if valid {
            Err("Readable record. Use normal removal.".into())
        } else {
            Ok(())
        };
    }
    let root = &r.target_project_root;
    let real = canonical_physical_dir(root);
    let clients = r.installed_client_names();
    if valid
        && r.scope == "project"
        && Path::new(root).is_dir()
        && is_path_alias_of(root, &real)
        && !clients.is_empty()
        && reg
            .installs
            .iter()
            .filter_map(RegistryRecord::as_managed)
            .any(|other| {
                other.id != r.id
                    && other.scope == "project"
                    && paths_equal_platform(&other.target_project_root, &real)
                    && validate_managed_record(other).ok
                    && r.profile == other.profile
                    && r.friendly_name == other.friendly_name
                    && clients
                        .iter()
                        .all(|client| other.installed_client_names().contains(client))
                    && (r.native_git.is_none()
                        || other.native_git.as_ref().is_some_and(|n| n.installed))
            })
    {
        Ok(())
    } else {
        Err("Alias has no proven replacement at the physical project root.".into())
    }
}

fn edit_client(
    record: &InstallRecord,
    client: &str,
    stamp: &str,
    preview: bool,
) -> Result<(), String> {
    let sub = record.clients[client].as_ref().ok_or("Missing client.")?;
    let settings =
        get_canonical_client_settings_path(client, &record.scope, &record.target_project_root)
            .filter(|s| paths_equal_platform(s, &sub.settings_path))
            .ok_or("Unexpected client settings path.")?;
    let path = Path::new(&settings);
    if !checked_file(path)? {
        return Ok(());
    }
    let lock = (!preview)
        .then(|| acquire_file_lock(path, 2000))
        .transpose()?;
    let mut doc = read_or_create_settings_object(path)?;
    let Some(hooks) = doc.get_mut("hooks") else {
        return Ok(());
    };
    let hooks = hooks.as_object_mut().ok_or("Invalid hooks object.")?;
    let name = &record.friendly_name;
    let source = &record.internal_name;
    let profile = &record.profile;
    let registered = nhm_core::tokens::tokenize_command(&sub.command);
    for (ev, event) in hooks.iter() {
        for group in event.as_array().ok_or("Invalid event groups.")? {
            for handler in group
                .get("hooks")
                .and_then(Value::as_array)
                .ok_or("Invalid handler group.")?
            {
                // Reject ambiguous native registrations before pruning any verified siblings.
                for field in ["command", "commandWindows", "command_windows"] {
                    let Some(command) = handler.get(field).and_then(Value::as_str) else {
                        continue;
                    };
                    if registered.len() >= 3
                        && registered[1] == "hook"
                        && nhm_core::tokens::tokenize_command(command).starts_with(&registered[..3])
                        && nhm_protocol::receipts::parse_native_hook_command(command).is_err()
                    {
                        return Err(format!(
                            "Registration for {name} has changed. Review {client} settings."
                        ));
                    }
                }
                if handler_belongs_to_install(handler, name, source, profile)
                    && (!sub.events.contains(ev)
                        || (client == "codex"
                            && !sub.status_message.is_empty()
                            && handler["statusMessage"] != sub.status_message)
                        || handler["type"] != "command"
                        || handler["timeout"].as_u64() != Some(sub.timeout)
                        || group.get("matcher").and_then(Value::as_str).unwrap_or("")
                            != crate::catalog::expected_matcher(ev, client, name)
                        || handler["command"].as_str() != Some(sub.command.as_str())
                        || ["commandWindows", "command_windows"].iter().any(|key| {
                            handler
                                .get(key)
                                .is_some_and(|v| v.as_str() != Some(sub.command_windows.as_str()))
                        }))
                {
                    return Err(format!(
                        "Registration for {name} has changed. Review {client} settings."
                    ));
                }
            }
        }
    }
    if let Some(lock) = lock {
        let events: Vec<_> = hooks.keys().cloned().collect();
        let count: usize = events
            .iter()
            .map(|event| prune_event_handlers(hooks, event, name, source, profile))
            .sum();
        if count > 0 {
            backup_settings_file(path, stamp)?;
            lock.write_json_atomic(Value::Object(doc))?;
        }
    }
    // The native runtime is one shared binary. Client directories hold user configuration.
    Ok(())
}

fn cleanup_bridges(root: &Path, clients: &[String]) -> Result<(), String> {
    if project_has_active_claude_hooks(root) {
        return Ok(());
    }
    for (client, dir) in [("antigravity", ".agents"), ("opencode", ".opencode")] {
        if project_has_active_client_hooks(root, client) {
            continue;
        }
        let manifest = root.join(dir).join("numera-hooks.json");
        if crate::path_canonical::path_has_reparse_component(&manifest) {
            continue;
        }
        if clients.iter().any(|c| c == client) && checked_file(&manifest)? {
            let doc = read_or_create_settings_object(&manifest)?;
            if doc.keys().all(|k| k == "hooks")
                && doc
                    .get("hooks")
                    .is_none_or(|v| v.as_object().is_some_and(|o| o.is_empty()))
            {
                fs::remove_file(&manifest).map_err(|e| e.to_string())?;
            }
        }
        if client == "antigravity" {
            remove_antigravity_bridge_if_unused(root)?;
        } else {
            remove_opencode_bridge_if_unused(root)?;
        }
    }
    Ok(())
}

fn restore_pre_push(record: &InstallRecord, preview: bool) -> Result<(), String> {
    let native = record
        .native_git
        .as_ref()
        .ok_or("Missing native installation.")?;
    let dir = project_hooks_dir(Path::new(&record.target_project_root))
        .ok_or("Cannot verify repository hooks directory.")?;
    let path = dir.join("pre-push");
    let previous = dir.join("pre-push.hookmaker-existing");
    if !paths_equal_platform(&native.wrapper_path, &path.to_string_lossy()) {
        return Err("Unexpected pre-push location.".into());
    }
    let _guard = (!preview && dir.is_dir())
        .then(|| acquire_file_lock(&path, 2000))
        .transpose()?;
    let prior = crate::installer::native_git::preserved_hook_state(&path, native)?;
    if checked_file(&path)? {
        let body = fs::read_to_string(&path).map_err(|e| e.to_string())?;
        if !record.clients.values().flatten().any(|s| {
            compare_pre_push_wrapper_body(
                &build_stage_wrapper(&s.runtime_script, &native.expected_stages),
                &body,
            )
        }) {
            return Err("Pre-push wrapper has changed. Manual review required.".into());
        }
        if !preview && !prior {
            fs::remove_file(&path).map_err(|e| e.to_string())?;
        }
    }
    if prior && !preview {
        fs::rename(previous, path).map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn persist(
    tool: &Path,
    original: &InstallRecord,
    next: Option<&InstallRecord>,
    mode: RemovalMode,
) -> Result<(), String> {
    with_install_registry_lock(tool, || {
        crate::registry::storage::restore_registry_journal(tool)?;
        let id = &original.id;
        let mut full = checked_registry(tool, id)?;
        let index = full
            .installs
            .iter()
            .position(|r| r.as_managed() == Some(original))
            .ok_or("Registry changed during removal.")?;
        if matches!(
            mode,
            RemovalMode::ForgetAlias | RemovalMode::ForgetUnreadable
        ) {
            check_forget(original, &full, mode)?;
        }
        if let Some(path) = crate::registry::storage::find_record_file(tool, id)? {
            if let Some(next) = next {
                write_json_file_atomic(
                    serde_json::to_value(next).map_err(|e| e.to_string())?,
                    path.to_string_lossy().into_owned(),
                )
                .map(|_| ())
            } else {
                fs::remove_file(path).map_err(|e| e.to_string())
            }
        } else {
            if let Some(next) = next {
                full.installs[index] = RegistryRecord::Managed(next.clone());
            } else {
                full.installs.remove(index);
            }
            save_install_registry_unlocked(tool, &full)
        }
    })
}
