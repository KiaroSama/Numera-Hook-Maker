//! High-speed parallel fleet evaluation and updater powered by `rayon`.

mod checks;
mod moves;
use crate::audit::ManagementAuditSession;
use crate::installer::bridges::sync_project_upstream_bridges;
use crate::installer::evaluate::{
    EvaluationSnapshot, RecordEvaluation, RecordUpdateState, evaluate_with_snapshot,
};
use crate::installer::repair::repair_client_bindings;
use crate::installer::settings::{migrate_project_legacy_hook_env, resolve_binary_command_path};
use crate::registry::model::{
    InstallRecord, InstallRegistryLoadState, RegistryRecord, RegistryStateKind,
};
use crate::registry::storage::{
    read_install_registry_state, save_install_registry_unlocked, with_install_registry_lock,
};
use crate::relocate::rebase_legacy_paths;
use crate::results::{ComponentStatus, OverallResult};
pub use checks::{Comparison, FleetMarker, FleetOptions};
use nhm_core::clock::Utc;
use rayon::prelude::*;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct FleetRecordEval {
    pub record: InstallRecord,
    pub eval: RecordEvaluation,
}

#[derive(Debug, Clone, Default)]
pub struct FleetSummary {
    pub relocations: Vec<(String, String)>,
    pub total_managed: usize,
    pub current: usize,
    pub stale: usize,
    pub pending_migration: usize,
    pub unreachable: usize,
    pub skipped: usize,
    pub updated: usize,
    pub failed: usize,
    pub mismatched: usize,
    pub comparison: BTreeMap<String, Comparison>,
    pub bridges_synced: usize,
    /// Retained for CLI JSON compatibility. Automatic migration never deletes legacy files.
    pub legacy_scripts_cleaned: usize,
    pub errors: Vec<String>,
}

/// Evaluates every managed install record in parallel with `rayon`.
pub fn evaluate_fleet(tool_root: &Path) -> Vec<FleetRecordEval> {
    evaluate_loaded_fleet(read_install_registry_state(tool_root), tool_root).0
}

fn evaluate_loaded_fleet(
    load: InstallRegistryLoadState,
    tool_root: &Path,
) -> (Vec<FleetRecordEval>, Option<String>) {
    let error = blocked_registry(&load);
    let reg = load.registry;
    let managed: Vec<InstallRecord> = reg
        .installs
        .into_iter()
        .filter_map(|r| r.into_managed())
        .collect();

    let mut by_scope: BTreeMap<String, Vec<(usize, InstallRecord)>> = BTreeMap::new();
    for (idx, rec) in managed.into_iter().enumerate() {
        let key = if rec.scope == "global" {
            "global".to_owned()
        } else if cfg!(windows) {
            rec.target_project_root.to_ascii_lowercase()
        } else {
            rec.target_project_root.clone()
        };
        by_scope.entry(key).or_default().push((idx, rec));
    }
    let scope_groups: Vec<Vec<(usize, InstallRecord)>> = by_scope.into_values().collect();
    let mut indexed_evals: Vec<(usize, FleetRecordEval)> = scope_groups
        .into_par_iter()
        .flat_map_iter(|group| {
            let mut snapshot = EvaluationSnapshot::new(tool_root);
            group
                .into_iter()
                .map(|(idx, rec)| {
                    let eval = evaluate_with_snapshot(&rec, tool_root, &mut snapshot);
                    (idx, FleetRecordEval { record: rec, eval })
                })
                .collect::<Vec<_>>()
        })
        .collect();
    indexed_evals.sort_by_key(|(idx, _)| *idx);
    let evals = indexed_evals.into_iter().map(|(_, item)| item).collect();
    (evals, error)
}

/// Summarize installed state without changing runtime files, registrations, or the registry.
pub fn preview_fleet_update(tool_root: &Path) -> FleetSummary {
    let (evals, error) = evaluate_loaded_fleet(read_install_registry_state(tool_root), tool_root);
    summarize_evaluations(&evals, error)
}

fn blocked_registry(load: &InstallRegistryLoadState) -> Option<String> {
    (load.state == RegistryStateKind::Corrupt).then(|| {
        format!("Install registry needs attention before fleet changes: {}. Preserve the registry files and resolve the reported problem before retrying.", load.warning.trim_end_matches('.'))
    })
}

fn summarize_evaluations(evals: &[FleetRecordEval], error: Option<String>) -> FleetSummary {
    let mut summary = FleetSummary {
        total_managed: evals.len(),
        ..FleetSummary::default()
    };
    if let Some(error) = error {
        summary.errors.push(error);
        summary.failed += 1;
    }
    for item in evals {
        match item.eval.state {
            RecordUpdateState::Current => summary.current += 1,
            RecordUpdateState::Stale => summary.stale += 1,
            RecordUpdateState::PendingMigration => summary.pending_migration += 1,
            RecordUpdateState::Unreachable => summary.unreachable += 1,
            RecordUpdateState::Skipped => summary.skipped += 1,
        }
    }
    summary
}

/// Upgrades, migrates, and repairs all outdated/legacy hooks across projects in parallel
/// (grouped per project scope to prevent intra-project settings file races), syncs
/// Antigravity & OpenCode upstream bridges on every reachable Claude project, and writes
/// the registry once atomically.
pub fn run_fleet_update(tool_root: &Path, config_path: Option<&Path>) -> FleetSummary {
    update_with_options(tool_root, config_path, true, &FleetOptions::default())
}

fn load_selected(
    mut load: InstallRegistryLoadState,
    moves: &[(String, String)],
    config_path: Option<&Path>,
    tool_root: &Path,
    opts: &FleetOptions,
) -> (Vec<FleetRecordEval>, Option<String>) {
    load.registry.installs.retain(|r| {
        r.as_managed().is_some_and(|m| {
            checks::selected(m, &opts.only_project)
                || moves.iter().any(|(old, new)| {
                    m.target_project_root == *old || m.target_project_root == *new
                })
        })
    });
    let (mut evals, mut error) = evaluate_loaded_fleet(load, tool_root);
    if error.is_none() && evals.is_empty() && !opts.only_project.trim().is_empty() {
        error = Some(format!(
            "No tracked registration belongs to '{}'",
            opts.only_project
        ));
    }
    let mut sync_cache: BTreeMap<(PathBuf, String), Result<(), String>> = BTreeMap::new();
    let mut custom_cache: BTreeMap<String, bool> = BTreeMap::new();
    for item in &mut evals {
        let verdict = crate::registry::validate::validate_managed_record(&item.record);
        let entry = crate::catalog::find_catalog_entry(&item.record.friendly_name);
        let skip_reason = if !verdict.ok {
            Some(verdict.reason)
        } else if entry.is_some_and(|e| e.is_sync_engine) {
            let path = repair_config(tool_root, config_path, &item.record);
            let cache_key = (path.clone(), item.record.profile.clone());
            sync_cache
                .entry(cache_key)
                .or_insert_with(|| {
                    crate::installer::install::validate_sync_binding(&path, &item.record.profile)
                })
                .clone()
                .err()
        } else if entry.is_none() {
            let exists = *custom_cache
                .entry(item.record.friendly_name.clone())
                .or_insert_with(|| {
                    crate::custom_hooks::CustomHook::load(tool_root, &item.record.friendly_name)
                        .is_ok()
                });
            (!exists).then(|| "Hook source unavailable".to_owned())
        } else {
            None
        };
        if let Some(reason) = skip_reason {
            item.eval.state = RecordUpdateState::Skipped;
            item.eval.clients_to_repair.clear();
            item.eval.detail = reason;
        }
        checks::check_markers(item, &opts.markers);
    }
    (evals, error)
}

pub fn update_with_options(
    tool_root: &Path,
    config_path: Option<&Path>,
    apply: bool,
    opts: &FleetOptions,
) -> FleetSummary {
    let _lifecycle = match apply
        .then(|| crate::registry::storage::enter_install_lifecycle(tool_root))
        .transpose()
    {
        Ok(guard) => guard,
        Err(e) => return summarize_evaluations(&[], Some(e)),
    };
    let mut load = read_install_registry_state(tool_root);
    if blocked_registry(&load).is_some() {
        let (evals, error) = load_selected(load, &[], config_path, tool_root, opts);
        return summarize_evaluations(&evals, error);
    }
    let moves = match moves::relocate(&load, tool_root, config_path, opts, apply) {
        Ok(moves) => moves,
        Err(e) => return summarize_evaluations(&[], Some(e)),
    };
    if apply && !moves.is_empty() {
        load = read_install_registry_state(tool_root);
    }
    let (evals, error) = load_selected(load, &moves, config_path, tool_root, opts);
    let mut summary = summarize_evaluations(&evals, error);
    summary.relocations = moves;
    if summary.failed > 0 {
        return summary;
    }
    // An ordinary preview must leave both the projects and the tool root untouched.
    let mut audit = (apply || opts.log_path.is_some()).then(|| {
        if let Some(dir) = opts.log_path.as_deref().and_then(Path::parent) {
            let _ = std::fs::create_dir_all(dir);
        }
        ManagementAuditSession::start(tool_root, "Update-Fleet", opts.log_path.as_deref())
    });
    if let Some(log) = audit.as_mut() {
        for item in &evals {
            for client in item.record.installed_client_names() {
                let state = match item.eval.state {
                    RecordUpdateState::Unreachable | RecordUpdateState::Skipped => item.eval.state,
                    _ if item.eval.migrated_events.contains_key(&client) => {
                        RecordUpdateState::PendingMigration
                    }
                    _ if item.eval.clients_to_repair.contains(&client)
                        || (item.eval.missing_bridges && client != "codex") =>
                    {
                        RecordUpdateState::Stale
                    }
                    _ => RecordUpdateState::Current,
                };
                log.write_event("update-registration",serde_json::json!({
                    "recordId":item.record.id,"client":client,"state":state.as_str(),"apply":apply
                }));
            }
        }
    }
    if !apply {
        if opts.compare {
            checks::verify(&evals, tool_root, &mut summary, true);
        }
        return summary;
    }
    let repaired: HashSet<_> = evals
        .iter()
        .filter(|item| !item.eval.clients_to_repair.is_empty())
        .map(|item| item.record.id.clone())
        .collect();
    apply_updates(tool_root, config_path, evals, &mut summary);
    if opts.compare || summary.updated > 0 {
        let mut fresh_load = read_install_registry_state(tool_root);
        let present_ids: HashSet<String> = fresh_load
            .registry
            .installs
            .iter()
            .filter_map(RegistryRecord::as_managed)
            .map(|m| m.id.clone())
            .collect();
        let missing_repaired = repaired
            .iter()
            .filter(|id| !present_ids.contains(*id))
            .count();
        if !opts.compare {
            fresh_load
                .registry
                .installs
                .retain(|r| r.as_managed().is_some_and(|m| repaired.contains(&m.id)));
        }
        let (fresh, error) = load_selected(
            fresh_load,
            &summary.relocations,
            config_path,
            tool_root,
            opts,
        );
        if let Some(error) = error {
            summary.failed += 1;
            summary.errors.push(error);
            summary.updated = 0;
            return summary;
        }
        if missing_repaired > 0 {
            summary.failed += missing_repaired;
            summary
                .errors
                .push("A repaired installation is no longer tracked".to_owned());
        }
        summary.updated = fresh
            .iter()
            .filter(|item| {
                repaired.contains(&item.record.id) && item.eval.state == RecordUpdateState::Current
            })
            .count()
            .min(summary.updated);
        checks::verify(&fresh, tool_root, &mut summary, opts.compare);
        if !opts.compare {
            summary.failed += summary.mismatched;
            summary.mismatched = 0;
        }
    }
    if let Some(log) = audit.as_mut() {
        log.write_event("update-outcome",serde_json::json!({"updated":summary.updated,"failed":summary.failed,"mismatched":summary.mismatched}));
    }
    summary
}

fn repair_config(tool: &Path, config: Option<&Path>, record: &InstallRecord) -> PathBuf {
    if let Some(path) = config {
        return path.to_path_buf();
    }
    if record.hook_type == "Engine" && Path::new(&record.config_path).is_file() {
        return PathBuf::from(&record.config_path);
    }
    tool.join("sync-hooks.json")
}

fn apply_updates(
    tool_root: &Path,
    config_path: Option<&Path>,
    evals: Vec<FleetRecordEval>,
    summary: &mut FleetSummary,
) {
    let mut project_groups: BTreeMap<String, Vec<FleetRecordEval>> = BTreeMap::new();
    let mut claude_project_roots = HashSet::new();
    let mut reachable_project_roots = HashSet::new();

    for item in evals {
        if item.eval.state == RecordUpdateState::Skipped {
            continue;
        }
        let is_reachable_project =
            item.record.scope == "project" && Path::new(&item.record.target_project_root).is_dir();
        let has_bridge_client = item.record.clients.contains_key("claude")
            || item.record.clients.contains_key("antigravity")
            || item.record.clients.contains_key("opencode");
        if is_reachable_project {
            reachable_project_roots.insert(item.record.target_project_root.clone());
            if has_bridge_client
                && (item.eval.missing_bridges || !item.eval.clients_to_repair.is_empty())
            {
                claude_project_roots.insert(item.record.target_project_root.clone());
            }
        }
        // Bridge-only drift is fixed by the project bridge pass below.
        if !item.eval.clients_to_repair.is_empty() {
            let group_key = if item.record.scope == "global" {
                "global".to_owned()
            } else if cfg!(windows) {
                item.record.target_project_root.to_ascii_lowercase()
            } else {
                item.record.target_project_root.clone()
            };
            project_groups.entry(group_key).or_default().push(item);
        }
    }

    let stamp = Utc::now().format("%Y%m%d%H%M%S").to_string();
    let group_list: Vec<Vec<FleetRecordEval>> = project_groups.into_values().collect();
    let per_group_results: Vec<(Vec<InstallRecord>, Vec<String>, usize, usize)> = group_list
        .into_par_iter()
        .map(|group| {
            let mut updated_recs = Vec::new();
            let mut errs = Vec::new();
            let mut ok_count = 0usize;
            let mut fail_count = 0usize;

            for mut item in group {
                let cfg = repair_config(tool_root, config_path, &item.record);
                rebase_legacy_paths(&mut item.record, tool_root, &cfg);
                let report = repair_client_bindings(
                    tool_root,
                    &item.record,
                    &item.eval,
                    &item.eval.clients_to_repair,
                    &stamp,
                    true,
                );
                let component_errors: Vec<_> = report
                    .acc
                    .entries()
                    .iter()
                    .filter(|outcome| outcome.status == ComponentStatus::Failed)
                    .map(|outcome| format!("{}: {}", outcome.component, outcome.message))
                    .collect();
                if report.overall != OverallResult::Failed
                    && let Some(new_rec) = report.record
                {
                    ok_count += 1;
                    updated_recs.push(new_rec);
                }
                if report.overall == OverallResult::Failed || !component_errors.is_empty() {
                    fail_count += 1;
                    errs.push(format!(
                        "{} ({}): {}",
                        item.record.friendly_name,
                        item.record.target_project_root,
                        report.error.unwrap_or_else(|| {
                            if component_errors.is_empty() {
                                "update failed".to_owned()
                            } else {
                                component_errors.join("; ")
                            }
                        })
                    ));
                }
            }
            (updated_recs, errs, ok_count, fail_count)
        })
        .collect();

    let mut all_new_records = Vec::new();
    for (recs, errs, ok_n, fail_n) in per_group_results {
        all_new_records.extend(recs);
        summary.errors.extend(errs);
        summary.updated += ok_n;
        summary.failed += fail_n;
    }

    if !all_new_records.is_empty() {
        let saved = with_install_registry_lock(tool_root, || {
            let load = read_install_registry_state(tool_root);
            if let Some(error) = blocked_registry(&load) {
                return Err(error);
            }
            let mut reg = load.registry;
            for rec in all_new_records {
                reg.upsert_managed(rec);
            }
            save_install_registry_unlocked(tool_root, &reg)
        });
        if let Err(err) = saved {
            summary
                .errors
                .push(format!("Atomic registry save failed: {err}"));
            summary.failed += 1;
        }
    }

    // Ensure Antigravity + OpenCode upstream bridges are installed across EVERY project with Claude hooks.
    let binary_path = resolve_binary_command_path(Some(tool_root));
    let bridge_roots: Vec<PathBuf> = claude_project_roots
        .into_iter()
        .map(PathBuf::from)
        .collect();
    let bridge_results: Vec<_> = bridge_roots
        .into_par_iter()
        .map(|proj| {
            sync_project_upstream_bridges(&proj, &binary_path)
                .map_err(|e| format!("Bridge sync failed for {}: {e}", proj.display()))
        })
        .collect();
    for result in bridge_results {
        match result {
            Ok(r) => {
                summary.bridges_synced += usize::from(r.antigravity_written || r.opencode_written)
            }
            Err(e) => {
                summary.failed += 1;
                summary.errors.push(e);
            }
        }
    }

    // Current projects may still need settings migrated. Neither runtime directory
    // demonstrates which scripts are generated or which legacy hooks still use them.
    reachable_project_roots
        .into_par_iter()
        .for_each(|proj| migrate_project_legacy_hook_env(Path::new(&proj)));
}

#[cfg(test)]
#[path = "../tests/coverage_cases/fleet.rs"]
mod coverage_fleet;
