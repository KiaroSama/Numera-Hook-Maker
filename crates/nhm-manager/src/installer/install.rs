//! Hook installation orchestrator (`Install-Hook` Rust equivalent).

use crate::audit::ManagementAuditSession;
use crate::capability::get_client_capability;
use crate::catalog::{effective_timeout_seconds, find_catalog_entry};
use crate::installer::bridges::sync_project_upstream_bridges;
use crate::installer::native_git::install_ignore_pre_push;
use crate::installer::settings::{
    MigrationRegistration, SettingsRegistrationSpec, build_status_message, client_runtime_root,
    migrate_legacy_user_env, normalize_client_ids, registration_command,
    resolve_binary_command_path, upsert_client_settings_registration,
};
use crate::path_canonical::{resolve_real_directory_path, trim_trailing_dir_sep};
use crate::registry::model::{
    ClientSubrecord, ComponentOutcomeSummary, InstallRecord, PhysicalTriggerEntry,
};
use crate::registry::storage::{get_install_record_by_id, update_install_registry};
use crate::registry::validate::get_canonical_client_settings_path;
use crate::results::{ComponentStatus, OverallResult, ResultAccumulator};
use nhm_core::clock::Utc;
use nhm_core::hash::short_hash;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[path = "migration_support.rs"]
mod migration_support;
use migration_support::{migration_failure, rollback_migration};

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
    install_hook_inner(req, None, None)
}

pub(crate) struct ClientRepairBinding<'a> {
    pub events: &'a [String],
    pub timeout: u64,
}

pub(crate) fn install_hook_for_repair(
    req: &InstallRequest,
    bindings: &BTreeMap<&str, ClientRepairBinding<'_>>,
) -> InstallReport {
    install_hook_inner(req, Some(bindings), None)
}

#[path = "event_plans.rs"]
mod event_plans;
use event_plans::{canonicalize_events, resolve_client_plans};

pub(crate) fn install_relocated_client(
    req: &InstallRequest,
    destination: Option<&InstallRecord>,
) -> InstallReport {
    install_hook_inner(req, None, destination)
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
                profiles
                    .iter()
                    .find(|p| p["id"].as_str().is_some_and(|id| id == profile))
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
    destination: Option<&InstallRecord>,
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
        project_root.clone()
    };
    let computed_id =
        crate::registry::model::derive_install_record_id(&friendly_name, &scope_key, &req.profile);
    let legacy_id =
        crate::registry::model::legacy_install_record_id(&friendly_name, &scope_key, &req.profile);
    #[cfg(test)]
    let legacy_id = test_migration::OLD_ID
        .with(|id| id.borrow().clone())
        .unwrap_or(legacy_id);
    // Serialize both generations under the old key, including case-only sibling names.
    let binding_lock = crate::registry::storage::get_install_state_dir(&req.tool_root)
        .join(format!("binding-{legacy_id}"));
    let _binding = match nhm_core::json_io::acquire_file_lock(&binding_lock, 120_000) {
        Ok(guard) => guard,
        Err(e) => {
            acc.set("registry", ComponentStatus::Failed, "bindingLock", &e);
            return InstallReport {
                overall: acc.write_to_path(req.result_path.as_deref()),
                record: None,
                acc,
                messages,
                error: Some(e),
            };
        }
    };
    let same_binding = |record: &InstallRecord| {
        record.scope == scope
            && record.profile == req.profile
            && record.friendly_name.eq_ignore_ascii_case(&friendly_name)
            && crate::path_canonical::paths_equal_platform(
                &record.target_project_root,
                &project_root,
            )
    };
    let legacy = (computed_id != legacy_id)
        .then(|| get_install_record_by_id(&req.tool_root, &legacy_id))
        .flatten()
        .filter(same_binding);
    let needs_native = scope == "project" && entry.is_some_and(|e| e.supports_native_pre_push);
    let current = if bindings.is_none() || needs_native || legacy.is_some() {
        get_install_record_by_id(&req.tool_root, &computed_id)
    } else {
        None
    };
    // A full explicit reinstall rewrites every old command before changing the ID.
    // Partial repairs and fleet passes must keep using the original binding.
    let migrate = legacy.as_ref().filter(|prior| {
        !req.skip_registry_write
            && bindings.is_none()
            && prior
                .installed_client_names()
                .iter()
                .all(|client| client_ids.contains(client))
    });
    let record_id = if legacy.is_some() && migrate.is_none() {
        legacy_id
    } else {
        computed_id
    };
    let existing_rec = destination.or(current.as_ref()).or(legacy.as_ref());
    if destination
        .is_some_and(|d| d.id != record_id || !same_binding(d) || !req.skip_registry_write)
        || current
            .as_ref()
            .is_some_and(|record| !same_binding(record) || legacy.is_some())
    {
        let error = "Install identity conflicts with a different project or profile; manual reconciliation required.".to_owned();
        acc.set(
            "registry",
            ComponentStatus::Failed,
            "recordConflict",
            &error,
        );
        return InstallReport {
            overall: acc.write_to_path(req.result_path.as_deref()),
            record: None,
            acc,
            messages,
            error: Some(error),
        };
    }
    let binary_path = resolve_binary_command_path(Some(&req.tool_root));

    let command_id = record_id.as_str();
    let mut subrecords: BTreeMap<String, Option<ClientSubrecord>> = BTreeMap::new();
    let now_utc = Utc::now().utc_nanos();
    let mut migration_settings = BTreeMap::new();
    if let Some(prior) = migrate {
        let mut plans = event_plan.iter().collect::<Vec<_>>();
        plans.sort_by_key(|plan| &plan.client_id);
        let preflight = (|| -> Result<(), String> {
            let verdict = crate::registry::validate::validate_managed_record(prior);
            if !verdict.ok || prior.installed_client_names().is_empty() {
                return Err(format!(
                    "Legacy registration needs review before migration: {}",
                    verdict.reason
                ));
            }
            for plan in plans {
                let settings =
                    get_canonical_client_settings_path(&plan.client_id, &scope, &project_root)
                        .ok_or_else(|| format!("Cannot derive {} settings path", plan.client_id))?;
                let saved = prior.clients.get(&plan.client_id).and_then(Option::as_ref);
                if saved.is_some_and(|binding| {
                    binding.installed
                        && (!crate::path_canonical::paths_equal_platform(
                            &binding.settings_path,
                            &settings,
                        ) || plan.supported.is_empty())
                }) {
                    return Err(format!(
                        "Cannot migrate {}: saved registration scope changed",
                        plan.client_id
                    ));
                }
                let timeout = effective_timeout_seconds(
                    entry,
                    req.timeout.or(saved.map(|binding| binding.timeout)),
                );
                let spec = SettingsRegistrationSpec {
                    settings_path: Path::new(&settings),
                    client_id: &plan.client_id,
                    friendly_name: &friendly_name,
                    source_name: &friendly_name,
                    profile_id: &req.profile,
                    config_path: &config_path,
                    record_id: command_id,
                    events: &plan.supported,
                    binary_path: &binary_path,
                    timeout,
                    backup_stamp: &req.batch_backup_stamp,
                };
                let prepared = MigrationRegistration::prepare(&spec)
                    .map_err(|error| format!("{}: {error}", plan.client_id))?;
                migration_settings.insert(plan.client_id.clone(), prepared);
            }
            Ok(())
        })();
        if let Err(error) = preflight {
            return migration_failure(
                req,
                acc,
                messages,
                error,
                ComponentStatus::Failed,
                "migrationPreflightFailed",
            );
        }
    }

    for plan in &event_plan {
        let prev_timeout = existing_rec.and_then(|r| {
            r.clients
                .get(&plan.client_id)
                .and_then(Option::as_ref)
                .map(|s| s.timeout)
        });
        let timeout = bindings
            .and_then(|b| b.get(plan.client_id.as_str()))
            .map_or(req.timeout.or(prev_timeout), |b| Some(b.timeout));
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

        let settings_path = Path::new(&settings_str);
        let spec = SettingsRegistrationSpec {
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
        };
        let registration = if let Some(prepared) = migration_settings.get_mut(&plan.client_id) {
            prepared.publish(&req.batch_backup_stamp)
        } else {
            upsert_client_settings_registration(&spec)
        };
        match registration {
            Ok(()) => {
                if migrate.is_none()
                    && let Some(root) = base
                {
                    migrate_legacy_user_env(&root, &plan.client_id, &friendly_name);
                }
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
                if migrate.is_some() {
                    let error = rollback_migration(&mut migration_settings, err);
                    return migration_failure(
                        req,
                        acc,
                        messages,
                        error,
                        ComponentStatus::Failed,
                        "migrationRolledBack",
                    );
                }
            }
        }
    }

    let mut native_git = None;
    if needs_native && !subrecords.is_empty() {
        let prior = existing_rec.and_then(|r| r.native_git.as_ref());
        let native = if migrate.is_some() {
            super::native_git::unchanged_for_migration(
                Path::new(&project_root),
                &binary_path,
                prior,
            )
        } else {
            install_ignore_pre_push(
                &friendly_name,
                Path::new(&project_root),
                &binary_path,
                prior,
            )
        };
        match native {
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
    {
        match sync_project_upstream_bridges(Path::new(&project_root), &binary_path) {
            Ok(bridge_rep) if bridge_rep.antigravity_written || bridge_rep.opencode_written => {
                messages.push("Synced Antigravity & OpenCode upstream bridges.".to_owned());
                acc.set("bridges", ComponentStatus::Ok, "", "");
            }
            Ok(_) => {}
            Err(error) => acc.set(
                "bridges",
                ComponentStatus::Failed,
                "bridgeWriteFailed",
                &error,
            ),
        }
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
        let reg_res = if let Some(prior) = migrate {
            if acc
                .entries()
                .iter()
                .any(|component| component.status == ComponentStatus::Failed)
            {
                let error = rollback_migration(
                    &mut migration_settings,
                    "A required migration operation failed".to_owned(),
                );
                return migration_failure(
                    req,
                    acc,
                    messages,
                    error,
                    ComponentStatus::Failed,
                    "migrationRolledBack",
                );
            }
            if let Err(error) = migration_settings
                .values()
                .try_for_each(MigrationRegistration::verify)
            {
                let error = rollback_migration(&mut migration_settings, error);
                return migration_failure(
                    req,
                    acc,
                    messages,
                    error,
                    ComponentStatus::Failed,
                    "migrationRolledBack",
                );
            }
            crate::registry::storage::replace_legacy_binding(&req.tool_root, prior, record.clone())
        } else {
            update_install_registry(&req.tool_root, record.clone())
        };
        if !reg_res.ok {
            if migrate.is_some() {
                let error = rollback_migration(&mut migration_settings, reg_res.warning);
                return migration_failure(
                    req,
                    acc,
                    messages,
                    error,
                    ComponentStatus::TrackingFailed,
                    "migrationRolledBack",
                );
            }
            acc.set(
                "registry",
                ComponentStatus::TrackingFailed,
                "registryWriteFailed",
                &reg_res.warning,
            );
        } else {
            acc.set("registry", ComponentStatus::Ok, "", "");
            if migrate.is_some() {
                drop(migration_settings);
                for plan in &event_plan {
                    migrate_legacy_user_env(
                        Path::new(&record.target_project_root),
                        &plan.client_id,
                        &friendly_name,
                    );
                }
            }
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
            record.last_result = acc.overall().as_str().to_owned();
            record.last_reason = "companionError".to_owned();
            record.last_error = err;
            record
                .last_components
                .retain(|c| c.component != "nativeGit");
            record.last_components.push(ComponentOutcomeSummary {
                component: "nativeGit".to_owned(),
                status: "failed".to_owned(),
                reason: "companionError".to_owned(),
            });
            let _ = update_install_registry(&req.tool_root, record.clone());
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

#[cfg(test)]
#[path = "../../tests/coverage_cases/legacy_migration.rs"]
mod test_migration;
