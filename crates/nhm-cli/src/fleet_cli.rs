use super::default_tool_root;
use clap::Args;
use nhm_manager::fleet::{FleetMarker, FleetOptions, FleetSummary, update_with_options};
use serde_json::json;
use std::path::PathBuf;
#[derive(Debug, Args)]
pub(crate) struct UpdateFleetArgs {
    #[arg(long)]
    tool_root: Option<PathBuf>,
    #[arg(long)]
    config_path: Option<PathBuf>,
    #[arg(long)]
    json: bool,
    /// Apply changes; omit for a read-only preview.
    #[arg(long)]
    apply: bool,
    /// Explicit read-only preview.
    #[arg(long, conflicts_with = "apply")]
    what_if: bool,
    /// Limit every operation to this project folder name or root.
    #[arg(long, default_value = "")]
    only_project: String,
    /// Required runtime file, optionally followed by a colon and literal text.
    #[arg(long = "marker")]
    markers: Vec<FleetMarker>,
    #[arg(long)]
    compare: bool,
    #[arg(long)]
    log_path: Option<PathBuf>,
}

pub(crate) fn run_update(a: UpdateFleetArgs) -> i32 {
    let tr = default_tool_root(a.tool_root.as_ref());
    let opts = FleetOptions {
        only_project: a.only_project,
        markers: a.markers,
        compare: a.compare,
        log_path: a.log_path,
    };
    let summary = update_with_options(&tr, a.config_path.as_deref(), a.apply, &opts);
    print_fleet_summary(&summary, a.json, a.apply, a.compare);
    (summary.failed + summary.mismatched).min(255) as i32
}
fn print_fleet_summary(s: &FleetSummary, as_json: bool, apply: bool, compare: bool) {
    let mode = if apply { "apply" } else { "preview" };
    if as_json {
        println!(
            "{}",
            json!({
                "mode": mode,
                "totalManaged": s.total_managed,
                "current": s.current,
                "stale": s.stale,
                "pendingMigration": s.pending_migration,
                "unreachable": s.unreachable,
                "skipped": s.skipped,
                "updated": s.updated,
                "failed": s.failed,
                "bridgesSynced": s.bridges_synced,
                "legacyScriptsCleaned": s.legacy_scripts_cleaned,
                "mismatched":s.mismatched,
                "comparison":s.comparison,
                "relocations":s.relocations,
                "errors": s.errors,
            })
        );
    } else {
        println!(
            "Fleet {mode}: total={} current={} stale={} pendingMigration={} unreachable={} skipped={} updated={} failed={} bridgesSynced={} legacyScriptsCleaned={}",
            s.total_managed,
            s.current,
            s.stale,
            s.pending_migration,
            s.unreachable,
            s.skipped,
            s.updated,
            s.failed,
            s.bridges_synced,
            s.legacy_scripts_cleaned
        );
        for (old, new) in &s.relocations {
            println!("Relocation ({mode}) {old} -> {new}. Re-approve Codex commands in /hooks.");
        }
        if compare {
            for (root, c) in &s.comparison {
                println!(
                    "{root}: registrations={} files={} missing={} different={} errors={}",
                    c.registrations, c.files, c.missing, c.different, c.errors
                );
            }
            println!(
                "COMPARE projects={} mismatched={}",
                s.comparison.len(),
                s.mismatched
            );
        }
        if !apply {
            if s.failed == 0 {
                println!("No changes made. Use --apply to update the fleet.");
            } else {
                println!("No changes made. Resolve the reported errors before applying.");
            }
        }
        for err in &s.errors {
            eprintln!("ERROR: {err}");
        }
    }
}
