//! Hook installation orchestrator (`Install-Hook` Rust equivalent).

use crate::audit::ManagementAuditSession;
use crate::capability::{
    ClientEventPlan, get_client_capability, resolve_event_plan, resolve_logical_event,
};
use crate::catalog::{effective_timeout_seconds, find_catalog_entry};
use crate::installer::bridges::sync_project_upstream_bridges;
use crate::installer::native_git::install_ignore_pre_push;
use crate::installer::settings::{
    SettingsRegistrationSpec, build_status_message, client_runtime_root, migrate_legacy_user_env,
    normalize_client_ids, registration_command, resolve_binary_command_path,
    upsert_client_settings_registration,
};
use crate::path_canonical::{resolve_real_directory_path, trim_trailing_dir_sep};
use crate::registry::model::{
    ClientSubrecord, ComponentOutcomeSummary, InstallRecord, PhysicalTriggerEntry,
};
use crate::registry::storage::{get_install_record_by_id, update_install_registry};
use crate::registry::validate::get_canonical_client_settings_path;
use crate::results::{ComponentStatus, OverallResult, ResultAccumulator};
use chrono::{SecondsFormat, Utc};
use nhm_core::hash::short_hash;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct InstallRequest {
    pub tool_root: PathBuf,
    pub hook_name: String,
    pub scope: String,
    pub target_project: String,
    pub events: Vec<String>,
    pub clients: Vec<String>,
    pub timeout: Option<u64>,
    pub profile: String,
    pub config_path: String,
    pub result_path: Option<PathBuf>,
    pub batch_backup_stamp: String,
    pub skip_registry_write: bool,
}

#[derive(Debug, Clone)]
pub struct InstallReport {
    pub overall: OverallResult,
    pub record: Option<InstallRecord>,
    pub acc: ResultAccumulator,
    pub messages: Vec<String>,
    pub error: Option<String>,
}

/// Installs one built-in hook for a project or global scope using the single Rust binary.
pub fn install_hook(req: &InstallRequest) -> InstallReport {
    install_hook_inner(req, None)
}

pub(crate) struct ClientRepairBinding<'a> {
    pub events: &'a [String],
    pub timeout: u64,
}

pub(crate) fn install_hook_for_repair(
    req: &InstallRequest,
    bindings: &BTreeMap<&str, ClientRepairBinding<'_>>,
) -> InstallReport {
    install_hook_inner(req, Some(bindings))
}

fn canonicalize_events(events: &[String]) -> Result<Vec<String>, String> {
    let mut canonical = Vec::new();
    for event in events {
        let canon = resolve_logical_event(event)
            .ok_or_else(|| format!("Unsupported logical event '{event}'."))?;
        if !canonical.iter().any(|name| name == canon) {
            canonical.push(canon.to_owned());
        }
    }
    Ok(canonical)
}

fn resolve_client_plans(
    shared_events: &[String],
    client_ids: &[String],
    bindings: Option<&BTreeMap<&str, ClientRepairBinding<'_>>>,
) -> Result<Vec<ClientEventPlan>, String> {
    let Some(bindings) = bindings else {
        return resolve_event_plan(shared_events, client_ids).map(|p| p.per_client);
    };
    let mut plans = Vec::with_capacity(client_ids.len());
    for id in client_ids {
        let binding = bindings
            .get(id.as_str())
            .ok_or_else(|| format!("No saved event and timeout binding for '{id}'."))?;
        let events = canonicalize_events(binding.events)?;
        let plan = resolve_event_plan(&events, std::slice::from_ref(id))?;
        plans.extend(plan.per_client);
    }
    Ok(plans)
}

fn validate_install(req: &InstallRequest, is_engine: bool) -> Result<String, String> {
    if req.timeout.is_some_and(|t| !(5..=600).contains(&t)) {
        return Err("Timeout must be between 5 and 600 seconds.".to_owned());
    }
    if req.profile.contains(['"', '\n', '\r', '$', '`', '%', '\\']) {
        return Err("Unsafe characters in hook profile".into());
    }
    if !is_engine {
        return Ok(req.config_path.clone());
    }
    let path = if req.config_path.trim().is_empty() {
        req.tool_root.join("sync-hooks.json")
    } else {
        PathBuf::from(&req.config_path)
    };
    let path = std::path::absolute(path).map_err(|e| e.to_string())?;
    validate_sync_binding(&path, &req.profile)?;
    let config_path = path.to_string_lossy().into_owned();
    if config_path.contains(['"', '\n', '\r', '$', '`', '%']) {
        return Err("Unsafe characters in sync command argument".into());
    }
    Ok(config_path)
}

pub(crate) fn validate_sync_binding(path: &Path, profile: &str) -> Result<(), String> {
    let config = crate::ci_tools::validate_config::read_validated_config(path)?;
    if !profile.trim().is_empty() {
        let selected = config["profiles"]
            .as_array()
            .and_then(|profiles| {
                profiles.iter().find(|p| {
                    p["id"]
                        .as_str()
                        .is_some_and(|id| id.eq_ignore_ascii_case(profile))
                })
            })
            .ok_or_else(|| format!("Profile '{}' was not found in sync config", profile))?;
        if selected["routes"].as_array().is_none_or(Vec::is_empty) {
            return Err("Selected sync profile has no routes".to_owned());
        }
    }
    Ok(())
}

fn install_hook_inner(
    req: &InstallRequest,
    bindings: Option<&BTreeMap<&str, ClientRepairBinding<'_>>>,
) -> InstallReport {
    let mut acc = ResultAccumulator::default();
    let mut messages = Vec::new();
    let mut audit = ManagementAuditSession::start(&req.tool_root, "Install-Hook", None);

    let _lifecycle = match (!req.skip_registry_write)
        .then(|| crate::registry::storage::guard_install(&req.tool_root))
        .transpose()
    {
        Ok(guard) => guard,
        Err(e) => {
            acc.set("registry", ComponentStatus::Failed, "lifecycleLock", &e);
            return InstallReport {
                overall: acc.write_to_path(req.result_path.as_deref()),
                record: None,
                acc,
                messages,
                error: Some(e),
            };
        }
    };
    let entry = find_catalog_entry(&req.hook_name);
    let custom = if entry.is_none() {
        crate::custom_hooks::CustomHook::load(&req.tool_root, &req.hook_name).ok()
    } else {
        None
    };
    if entry.is_none() && custom.is_none() {
        let msg = format!("Unknown or invalid hook '{}'.", req.hook_name);
        acc.set("validation", ComponentStatus::Failed, "unknownHook", &msg);
        let overall = acc.write_to_path(req.result_path.as_deref());
        return InstallReport {
            overall,
            record: None,
            acc,
            messages,
            error: Some(msg),
        };
    }

    let friendly_name = entry.map_or_else(|| req.hook_name.clone(), |e| e.internal_name.to_owned());
    let is_sync_engine = entry.is_some_and(|e| e.is_sync_engine);
    let config_path = match validate_install(req, is_sync_engine) {
        Ok(path) => path,
        Err(msg) => {
            acc.set(
                "validation",
                ComponentStatus::Failed,
                "invalidOptions",
                &msg,
            );
            return InstallReport {
                overall: acc.write_to_path(req.result_path.as_deref()),
                record: None,
                acc,
                messages,
                error: Some(msg),
            };
        }
    };
    let scope = if req.scope.eq_ignore_ascii_case("global") {
        "global".to_owned()
    } else {
        "project".to_owned()
    };

    let project_root = if scope == "project" {
        if req.target_project.trim().is_empty() {
            let msg = "TargetProject is required for project-scoped installs.".to_owned();
            acc.set("validation", ComponentStatus::Failed, "missingTarget", &msg);
            let overall = acc.write_to_path(req.result_path.as_deref());
            return InstallReport {
                overall,
                record: None,
                acc,
                messages,
                error: Some(msg),
            };
        }
        let resolved = resolve_real_directory_path(&req.target_project);
        if !Path::new(&resolved).is_dir() {
            let msg = format!("Target project directory not found: {resolved}");
            acc.set("validation", ComponentStatus::Failed, "missingTarget", &msg);
            let overall = acc.write_to_path(req.result_path.as_deref());
            return InstallReport {
                overall,
                record: None,
                acc,
                messages,
                error: Some(msg),
            };
        }
        resolved
    } else {
        String::new()
    };

    let client_ids = match normalize_client_ids(&req.clients) {
        Ok(ids) => ids,
        Err(err) => {
            acc.set(
                "validation",
                ComponentStatus::Failed,
                "invalidClients",
                &err,
            );
            let overall = acc.write_to_path(req.result_path.as_deref());
            return InstallReport {
                overall,
                record: None,
                acc,
                messages,
                error: Some(err),
            };
        }
    };

    let raw_events = if req.events.is_empty() {
        let events = entry
            .map(|e| e.recommended_events)
            .or_else(|| custom.as_ref().map(|c| c.events()))
            .unwrap_or_default();
        events.iter().map(|s| (*s).to_owned()).collect()
    } else {
        req.events.clone()
    };

    let canonical_events = match canonicalize_events(&raw_events) {
        Ok(events) => events,
        Err(msg) => {
            acc.set("validation", ComponentStatus::Failed, "invalidEvent", &msg);
            let overall = acc.write_to_path(req.result_path.as_deref());
            return InstallReport {
                overall,
                record: None,
                acc,
                messages,
                error: Some(msg),
            };
        }
    };

    let event_plan = match resolve_client_plans(&canonical_events, &client_ids, bindings) {
        Ok(p) => p,
        Err(err) => {
            acc.set("validation", ComponentStatus::Failed, "invalidPlan", &err);
            let overall = acc.write_to_path(req.result_path.as_deref());
            return InstallReport {
                overall,
                record: None,
                acc,
                messages,
                error: Some(err),
            };
        }
    };

    let scope_key = if scope == "global" {
        "global".to_owned()
    } else {
        project_root.to_ascii_lowercase()
    };
    let record_id =
        crate::registry::model::derive_install_record_id(&friendly_name, &scope_key, &req.profile);
    // Repair bindings already carry each saved timeout. Only native wrapper
    // ownership still needs the prior record during a repair.
    let needs_native = scope == "project" && entry.is_some_and(|e| e.supports_native_pre_push);
    let existing_rec = if bindings.is_none() || needs_native {
        get_install_record_by_id(&req.tool_root, &record_id)
    } else {
        None
    };
    let prev_timeout = existing_rec.as_ref().and_then(|r| {
        client_ids
            .iter()
            .find_map(|c| r.clients.get(c).and_then(|o| o.as_ref()).map(|s| s.timeout))
    });
    let shared_timeout = req.timeout.or(prev_timeout);
    let binary_path = resolve_binary_command_path(Some(&req.tool_root));

    let command_id = record_id.as_str();
    let mut subrecords: BTreeMap<String, Option<ClientSubrecord>> = BTreeMap::new();
    let now_utc = Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true);

    for plan in &event_plan {
        let timeout = bindings
            .and_then(|b| b.get(plan.client_id.as_str()))
            .map_or(shared_timeout, |b| Some(b.timeout));
        let effective_timeout = effective_timeout_seconds(entry, timeout);
        let Some(settings_str) =
            get_canonical_client_settings_path(&plan.client_id, &scope, &project_root)
        else {
            acc.set(
                &plan.client_id,
                ComponentStatus::Failed,
                "settingsPathError",
                "Cannot derive settings path.",
            );
            continue;
        };

        let base = if scope == "project" {
            Some(PathBuf::from(&project_root))
        } else {
            dirs::home_dir()
        };
        if let Some(root) = base {
            migrate_legacy_user_env(&root, &plan.client_id, &friendly_name);
        }

        let settings_path = Path::new(&settings_str);
        match upsert_client_settings_registration(&SettingsRegistrationSpec {
            settings_path,
            client_id: &plan.client_id,
            friendly_name: &friendly_name,
            source_name: &friendly_name,
            profile_id: &req.profile,
            config_path: &config_path,
            record_id: command_id,
            events: &plan.supported,
            binary_path: &binary_path,
            timeout: effective_timeout,
            backup_stamp: &req.batch_backup_stamp,
        }) {
            Ok(()) => {
                let cap = get_client_capability(&plan.client_id).ok();
                let runtime_root =
                    client_runtime_root(&scope, &project_root, &plan.client_id).unwrap_or_default();
                let cmd = registration_command(
                    &binary_path,
                    &friendly_name,
                    &plan.client_id,
                    &req.profile,
                    &config_path,
                    command_id,
                );
                let mut degraded = Vec::new();
                if !plan.unsupported.is_empty() {
                    degraded.push("unsupportedEvents".to_owned());
                }
                let reason_code = if degraded.is_empty() { "" } else { "degraded" };
                acc.set(&plan.client_id, ComponentStatus::Ok, reason_code, "");
                audit.write_component(&plan.client_id, "ok", reason_code);
                messages.push(format!("Installed {friendly_name} for {}", plan.client_id));

                subrecords.insert(
                    plan.client_id.clone(),
                    Some(ClientSubrecord {
                        installed: true,
                        settings_path: settings_str.replace('\\', "/"),
                        registration_kind: cap
                            .map(|_| "sharedSettingsFile".to_owned())
                            .unwrap_or_else(|| "sharedSettingsFile".to_owned()),
                        registration_path: String::new(),
                        runtime_root: runtime_root.clone(),
                        runtime_script: binary_path.clone(),
                        events: plan.supported.clone(),
                        physical_triggers: plan
                            .physical
                            .iter()
                            .map(|p| PhysicalTriggerEntry {
                                logical: p.logical.clone(),
                                physical: p.physical.clone(),
                            })
                            .collect(),
                        unsupported_events: plan.unsupported.clone(),
                        degraded_reasons: degraded,
                        managed_entry_names: Vec::new(),
                        enabled: true,
                        command: cmd.clone(),
                        command_windows: if plan.client_id == "codex" {
                            cmd
                        } else {
                            String::new()
                        },
                        handler_type: "command".to_owned(),
                        status_message: build_status_message(&friendly_name, &req.profile),
                        timeout: effective_timeout,
                        installed_manifest: Vec::new(),
                        last_installed_utc: now_utc.clone(),
                        last_result: "ok".to_owned(),
                        last_error: String::new(),
                        extra: BTreeMap::new(),
                    }),
                );
            }
            Err(err) => {
                acc.set(&plan.client_id, ComponentStatus::Failed, "writeError", &err);
                audit.write_component(&plan.client_id, "failed", "writeError");
            }
        }
    }

    let mut native_git = None;
    if needs_native {
        let prior = existing_rec.as_ref().and_then(|r| r.native_git.as_ref());
        match install_ignore_pre_push(
            &friendly_name,
            Path::new(&project_root),
            &binary_path,
            prior,
        ) {
            Ok(Some(ng)) => {
                native_git = Some(ng);
                acc.set("nativeGit", ComponentStatus::Ok, "", "");
            }
            Ok(None) => acc.set("nativeGit", ComponentStatus::Skipped, "notApplicable", ""),
            Err(err) => {
                acc.set("nativeGit", ComponentStatus::Failed, "nativeGitError", &err);
            }
        }
    } else {
        acc.set("nativeGit", ComponentStatus::Skipped, "notApplicable", "");
    }

    // Fleet repair has a final bridge pass per project. Deferring here avoids
    // re-reading settings and publishing three files for every repaired hook.
    // Direct repairs and relocations still need their own bridge sync.
    let fleet_repair = bindings.is_some() && req.skip_registry_write;
    if !fleet_repair
        && scope == "project"
        && (subrecords.contains_key("claude")
            || subrecords.contains_key("antigravity")
            || subrecords.contains_key("opencode"))
        && let Ok(bridge_rep) =
            sync_project_upstream_bridges(Path::new(&project_root), &binary_path)
        && (bridge_rep.antigravity_written || bridge_rep.opencode_written)
    {
        messages.push("Synced Antigravity & OpenCode upstream bridges.".to_owned());
    }

    let tool_root_str = trim_trailing_dir_sep(&req.tool_root.to_string_lossy());
    let overall_before_reg = acc.overall();
    let rec_result_str = overall_before_reg.as_str().to_owned();
    let comps: Vec<ComponentOutcomeSummary> = acc
        .entries()
        .iter()
        .map(|c| ComponentOutcomeSummary {
            component: c.component.clone(),
            status: c.status.as_str().to_owned(),
            reason: c.reason.clone(),
        })
        .collect();

    let mut record = InstallRecord {
        id: record_id,
        schema: 2,
        internal_name: friendly_name.clone(),
        friendly_name: friendly_name.clone(),
        hook_type: if is_sync_engine {
            "Engine".to_owned()
        } else {
            "CustomHook".to_owned()
        },
        source_script: binary_path.clone(),
        source_dir: tool_root_str.clone(),
        tool_root: tool_root_str,
        scope,
        target_project_root: project_root,
        profile: req.profile.clone(),
        config_path,
        source_manifest: Vec::new(),
        clients: subrecords,
        native_git,
        last_updated_utc: now_utc,
        last_result: rec_result_str,
        last_reason: "installed".to_owned(),
        last_error: String::new(),
        last_components: comps,
        needs_manual_repair: false,
        created_utc: String::new(),
        history: Vec::new(),
        record_type: "managed".to_owned(),
        origin: "hookMaker".to_owned(),
        extra: BTreeMap::new(),
    };

    if !record.installed_client_names().is_empty() && !req.skip_registry_write {
        let reg_res = update_install_registry(&req.tool_root, record.clone());
        if !reg_res.ok {
            acc.set(
                "registry",
                ComponentStatus::TrackingFailed,
                "registryWriteFailed",
                &reg_res.warning,
            );
        } else {
            acc.set("registry", ComponentStatus::Ok, "", "");
        }
    } else if !record.installed_client_names().is_empty() {
        acc.set("registry", ComponentStatus::Ok, "deferred", "");
    } else {
        acc.set("registry", ComponentStatus::Skipped, "noClients", "");
    }

    if !req.skip_registry_write
        && record.scope == "project"
        && matches!(
            record.friendly_name.as_str(),
            "Secrets-Check" | "Utf8-Encoding-Check"
        )
        && !record.installed_client_names().is_empty()
        && acc.overall() == OverallResult::Ok
    {
        let registry = crate::registry::storage::read_install_registry(&req.tool_root);
        if let Err(err) = super::companion::update(&req.tool_root, &registry, &record, true, false)
        {
            acc.set("nativeGit", ComponentStatus::Failed, "companionError", &err);
        }
    }

    if record.profile.is_empty() && is_sync_engine && !record.config_path.is_empty() {
        record.last_reason = "installed".to_owned();
    }
    let overall = acc.write_to_path(req.result_path.as_deref());
    audit.write_event("install-outcome", json!({ "overall": overall.as_str(), "hook": friendly_name, "key": short_hash(&record.id) }));
    InstallReport {
        overall,
        record: Some(record),
        acc,
        messages,
        error: None,
    }
}
