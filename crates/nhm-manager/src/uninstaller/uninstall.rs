//! Managed hook uninstallation, native git restoration, and upstream bridge cleanup.

use crate::audit::ManagementAuditSession;
use crate::installer::bridges::{
    remove_antigravity_bridge_if_unused, remove_opencode_bridge_if_unused,
};
use crate::installer::native_git::{LEGACY_PRE_PUSH_MARKER, PRE_PUSH_MARKER};
use crate::installer::settings::{
    backup_settings_file, normalize_client_ids, project_has_active_claude_hooks,
    project_has_active_client_hooks, prune_event_handlers, read_or_create_settings_object,
};
use crate::path_canonical::paths_equal_platform;
use crate::registry::model::{InstallRecord, InstallRegistry, RegistryRecord};
use crate::registry::storage::{
    get_install_registry_dir, read_install_registry, save_install_registry_unlocked,
    with_install_registry_lock,
};
use crate::registry::validate::{get_canonical_client_settings_path, validate_managed_record};
use crate::results::{ComponentStatus, OverallResult, ResultAccumulator};
use nhm_core::json_io::write_json_file_atomic;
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

/// Uninstalls one managed record (all clients or selected client subset).
pub fn uninstall_hook(req: &UninstallRequest) -> UninstallReport {
    let mut acc = ResultAccumulator::default();
    let mut messages = Vec::new();
    let mut audit = ManagementAuditSession::start(&req.tool_root, "Uninstall-Hook", None);

    let registry = read_install_registry(&req.tool_root);
    let Some(mut record) = registry
        .installs
        .iter()
        .find_map(|r| r.as_managed().filter(|m| m.id == req.record_id))
        .cloned()
    else {
        let msg = format!("Managed record '{}' not found.", req.record_id);
        acc.set("validation", ComponentStatus::Failed, "notFound", &msg);
        let overall = acc.write_to_path(req.result_path.as_deref());
        return UninstallReport {
            overall,
            record_removed: false,
            updated_record: None,
            acc,
            messages,
            error: Some(msg),
        };
    };

    let verdict = validate_managed_record(&record);
    if !verdict.ok {
        acc.set(
            "validation",
            ComponentStatus::Failed,
            "invalidRecord",
            &verdict.reason,
        );
        let overall = acc.write_to_path(req.result_path.as_deref());
        return UninstallReport {
            overall,
            record_removed: false,
            updated_record: None,
            acc,
            messages,
            error: Some(verdict.reason),
        };
    }

    let target_clients = if req.clients.is_empty() {
        record.installed_client_names()
    } else {
        match normalize_client_ids(&req.clients) {
            Ok(ids) => ids,
            Err(err) => {
                acc.set(
                    "validation",
                    ComponentStatus::Failed,
                    "invalidClients",
                    &err,
                );
                let overall = acc.write_to_path(req.result_path.as_deref());
                return UninstallReport {
                    overall,
                    record_removed: false,
                    updated_record: None,
                    acc,
                    messages,
                    error: Some(err),
                };
            }
        }
    };

    for client_id in &target_clients {
        let Some(Some(sub)) = record.clients.get(client_id) else {
            acc.set(client_id, ComponentStatus::Skipped, "notInstalled", "");
            continue;
        };
        let settings_str = get_canonical_client_settings_path(
            client_id,
            &record.scope,
            &record.target_project_root,
        )
        .unwrap_or_else(|| sub.settings_path.clone());
        let settings_path = Path::new(&settings_str);
        if settings_path.is_file() {
            match remove_client_handlers(
                settings_path,
                &record.friendly_name,
                &record.internal_name,
                &record.profile,
                &req.batch_backup_stamp,
            ) {
                Ok(_) => {
                    acc.set(client_id, ComponentStatus::Ok, "", "");
                    audit.write_component(client_id, "ok", "");
                    messages.push(format!(
                        "Removed {} for {}",
                        record.friendly_name, client_id
                    ));
                }
                Err(err) => {
                    acc.set(client_id, ComponentStatus::Failed, "removeError", &err);
                    audit.write_component(client_id, "failed", "removeError");
                    continue;
                }
            }
        } else {
            acc.set(client_id, ComponentStatus::Ok, "alreadyAbsent", "");
        }

        // Remove unshared runtime directory only if no sibling managed record references it.
        if !sub.runtime_root.is_empty()
            && !is_runtime_shared(&registry, &record.id, &sub.runtime_root)
        {
            let hook_dir = Path::new(&sub.runtime_root).join(&record.friendly_name);
            if hook_dir.is_dir() {
                let _ = fs::remove_dir_all(&hook_dir);
            }
        }
        record.clients.remove(client_id);
    }

    // Native git pre-push restoration when Remove-NativeGit applies.
    let removing_all = record.installed_client_names().is_empty();
    if removing_all && let Some(ref native) = record.native_git {
        match remove_native_pre_push(Path::new(&native.wrapper_path)) {
            Ok(msg) => {
                acc.set("nativeGit", ComponentStatus::Ok, "", &msg);
                record.native_git = None;
            }
            Err(err) => {
                acc.set("nativeGit", ComponentStatus::Failed, "nativeGitError", &err);
            }
        }
    } else {
        acc.set("nativeGit", ComponentStatus::Skipped, "notApplicable", "");
    }

    // Sync route retirement if removing last client on an Engine install and requested.
    if removing_all
        && req.retire_sync_routes
        && record.hook_type == "Engine"
        && !record.config_path.is_empty()
    {
        let _ = retire_sync_routes(
            Path::new(&record.config_path),
            &record.target_project_root,
            &record.profile,
        );
    }

    // Clean Antigravity + OpenCode upstream bridges (and empty standalone manifests) when no hooks remain.
    if record.scope == "project" && !record.target_project_root.is_empty() {
        let proj = Path::new(&record.target_project_root);
        let claude_active = project_has_active_claude_hooks(proj);
        if !project_has_active_client_hooks(proj, "antigravity") {
            let standalone = proj.join(".agents").join("numera-hooks.json");
            if standalone.is_file() {
                let _ = fs::remove_file(&standalone);
            }
            if !claude_active {
                let _ = remove_antigravity_bridge_if_unused(proj);
            }
        }
        if !project_has_active_client_hooks(proj, "opencode") {
            let standalone = proj.join(".opencode").join("numera-hooks.json");
            if standalone.is_file() {
                let _ = fs::remove_file(&standalone);
            }
            if !claude_active {
                let _ = remove_opencode_bridge_if_unused(proj);
            }
        }
    }

    let overall_before_reg = acc.overall();
    let mut record_removed = false;
    let mut updated_record = None;
    if !req.skip_registry_write && overall_before_reg != OverallResult::Failed {
        match persist_uninstall_registry(&req.tool_root, &record, removing_all) {
            Ok(()) => {
                record_removed = removing_all;
                if !removing_all {
                    updated_record = Some(record.clone());
                }
                acc.set("registry", ComponentStatus::Ok, "", "");
            }
            Err(err) => {
                acc.set(
                    "registry",
                    ComponentStatus::TrackingFailed,
                    "registryWriteFailed",
                    &err,
                );
            }
        }
    }

    let overall = acc.write_to_path(req.result_path.as_deref());
    audit.write_event(
        "uninstall-outcome",
        json!({ "overall": overall.as_str(), "recordRemoved": record_removed }),
    );
    UninstallReport {
        overall,
        record_removed,
        updated_record,
        acc,
        messages,
        error: None,
    }
}

fn remove_client_handlers(
    settings_path: &Path,
    friendly_name: &str,
    source_name: &str,
    profile_id: &str,
    backup_stamp: &str,
) -> Result<usize, String> {
    let _ = backup_settings_file(settings_path, backup_stamp)?;
    let mut doc = read_or_create_settings_object(settings_path)?;
    let Some(hooks_obj) = doc.get_mut("hooks").and_then(Value::as_object_mut) else {
        return Ok(0);
    };
    let events: Vec<String> = hooks_obj.keys().cloned().collect();
    let mut total_removed = 0usize;
    for ev in events {
        total_removed +=
            prune_event_handlers(hooks_obj, &ev, friendly_name, source_name, profile_id);
    }
    if total_removed > 0 {
        write_json_file_atomic(
            Value::Object(doc),
            settings_path.to_string_lossy().into_owned(),
        )?;
    }
    Ok(total_removed)
}

fn is_runtime_shared(reg: &InstallRegistry, self_id: &str, runtime_root: &str) -> bool {
    reg.installs.iter().any(|r| match r {
        RegistryRecord::Managed(m) if m.id != self_id => m
            .clients
            .values()
            .flatten()
            .any(|s| paths_equal_platform(&s.runtime_root, runtime_root)),
        _ => false,
    })
}

fn remove_native_pre_push(wrapper_path: &Path) -> Result<String, String> {
    if !wrapper_path.is_file() {
        return Ok("absent".to_owned());
    }
    let body = fs::read_to_string(wrapper_path).unwrap_or_default();
    if !body.contains(PRE_PUSH_MARKER) && !body.contains(LEGACY_PRE_PUSH_MARKER) {
        return Err("Refusing to remove pre-push hook not owned by Numera Hook Maker.".to_owned());
    }
    let previous = PathBuf::from(format!(
        "{}.hookmaker-existing",
        wrapper_path.to_string_lossy()
    ));
    if previous.is_file() {
        fs::remove_file(wrapper_path).map_err(|e| e.to_string())?;
        fs::rename(&previous, wrapper_path).map_err(|e| e.to_string())?;
        Ok("restoredPrevious".to_owned())
    } else {
        fs::remove_file(wrapper_path).map_err(|e| e.to_string())?;
        Ok("removedWrapper".to_owned())
    }
}

fn retire_sync_routes(
    config_path: &Path,
    project_root: &str,
    profile_id: &str,
) -> Result<bool, String> {
    if !config_path.is_file() {
        return Ok(false);
    }
    let mut doc = read_or_create_settings_object(config_path)?;
    let Some(profiles) = doc.get_mut("profiles").and_then(Value::as_array_mut) else {
        return Ok(false);
    };
    let mut changed = false;
    for prof in profiles.iter_mut() {
        if !profile_id.is_empty() && prof.get("id").and_then(Value::as_str) != Some(profile_id) {
            continue;
        }
        if let Some(routes) = prof.get_mut("routes").and_then(Value::as_array_mut) {
            let before = routes.len();
            routes.retain(|route| {
                let src = route
                    .get("source")
                    .and_then(|s| s.get("root"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let dst = route
                    .get("destination")
                    .and_then(|s| s.get("root"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                !paths_equal_platform(src, project_root) && !paths_equal_platform(dst, project_root)
            });
            if routes.len() != before {
                changed = true;
            }
        }
    }
    if changed {
        write_json_file_atomic(
            Value::Object(doc),
            config_path.to_string_lossy().into_owned(),
        )?;
    }
    Ok(changed)
}

fn persist_uninstall_registry(
    tool_root: &Path,
    record: &InstallRecord,
    remove_record: bool,
) -> Result<(), String> {
    with_install_registry_lock(tool_root, || {
        let dir = get_install_registry_dir(tool_root);
        let single_rec = dir.join(format!("{}.json", record.id));
        if dir.is_dir() {
            if remove_record {
                if single_rec.is_file() {
                    fs::remove_file(&single_rec).map_err(|e| e.to_string())?;
                }
            } else {
                let val = serde_json::to_value(record).map_err(|e| e.to_string())?;
                write_json_file_atomic(val, single_rec.to_string_lossy().into_owned())?;
            }
            return Ok(());
        }
        let mut full = read_install_registry(tool_root);
        if remove_record {
            full.installs.retain(|r| r.id() != record.id);
        } else if let Some(slot) = full.installs.iter_mut().find(|r| r.id() == record.id) {
            *slot = RegistryRecord::Managed(record.clone());
        }
        save_install_registry_unlocked(tool_root, &full)
    })
}
