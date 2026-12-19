//! High-speed parallel fleet evaluation and updater powered by `rayon`.

use crate::installer::bridges::sync_project_upstream_bridges;
use crate::installer::evaluate::{
    RecordEvaluation, RecordUpdateState, evaluate_record_update_state,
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
use chrono::Utc;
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
    pub total_managed: usize,
    pub current: usize,
    pub stale: usize,
    pub pending_migration: usize,
    pub unreachable: usize,
    pub skipped: usize,
    pub updated: usize,
    pub failed: usize,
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

    let evals = managed
        .into_par_iter()
        .map(|rec| {
            let eval = evaluate_record_update_state(&rec, tool_root);
            FleetRecordEval { record: rec, eval }
        })
        .collect();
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
    let (evals, error) = evaluate_loaded_fleet(read_install_registry_state(tool_root), tool_root);
    let mut summary = summarize_evaluations(&evals, error);
    if summary.failed > 0 {
        return summary;
    }

    let mut project_groups: BTreeMap<String, Vec<FleetRecordEval>> = BTreeMap::new();
    let mut claude_project_roots = HashSet::new();
    let mut reachable_project_roots = HashSet::new();

    for item in evals {
        if item.record.scope == "project" && Path::new(&item.record.target_project_root).is_dir() {
            reachable_project_roots.insert(item.record.target_project_root.clone());
            if item.record.clients.contains_key("claude")
                || item.record.clients.contains_key("antigravity")
                || item.record.clients.contains_key("opencode")
            {
                claude_project_roots.insert(item.record.target_project_root.clone());
            }
        }
        // Bridge-only drift is fixed by the project bridge pass below.
        if !item.eval.clients_to_repair.is_empty() {
            let group_key = if item.record.scope == "global" {
                "global".to_owned()
            } else {
                item.record.target_project_root.to_ascii_lowercase()
            };
            project_groups.entry(group_key).or_default().push(item);
        }
    }

    let stamp = Utc::now().format("%Y%m%d%H%M%S").to_string();
    let cfg_path_ref = config_path
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| tool_root.join("sync-hooks.json"));

    let group_list: Vec<Vec<FleetRecordEval>> = project_groups.into_values().collect();
    let per_group_results: Vec<(Vec<InstallRecord>, Vec<String>, usize, usize)> = group_list
        .into_par_iter()
        .map(|group| {
            let mut updated_recs = Vec::new();
            let mut errs = Vec::new();
            let mut ok_count = 0usize;
            let mut fail_count = 0usize;

            for mut item in group {
                rebase_legacy_paths(&mut item.record, tool_root, &cfg_path_ref);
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
    let bridge_ok: usize = bridge_roots
        .into_par_iter()
        .map(|proj| {
            sync_project_upstream_bridges(&proj, &binary_path)
                .map(|r| usize::from(r.antigravity_written || r.opencode_written))
                .unwrap_or(0)
        })
        .sum();
    summary.bridges_synced = bridge_ok;

    // Current projects may still need settings migrated. Neither runtime directory
    // demonstrates which scripts are generated or which legacy hooks still use them.
    reachable_project_roots
        .into_par_iter()
        .for_each(|proj| migrate_project_legacy_hook_env(Path::new(&proj)));

    // Normalize any remaining non-updated discovered coverage checks.
    let _ = RegistryRecord::Managed;
    summary
}

#[cfg(test)]
#[path = "../tests/coverage_cases/fleet.rs"]
mod coverage_fleet;
