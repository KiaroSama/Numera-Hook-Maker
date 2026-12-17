//! Non-interactive, read-only hook status scanner (`Get-HookStatus`).

pub mod records;
pub mod scan;

use crate::path_canonical::{
    path_has_reparse_component, paths_equal_platform, resolve_real_directory_path,
    trim_trailing_dir_sep,
};
use crate::registry::storage::get_install_registry_path;
use chrono::{SecondsFormat, Utc};
use nhm_core::json_io::write_json_file_atomic;
use nhm_protocol::scope::is_reparse_or_symlink;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;
use uuid::Uuid;

pub const RESULT_BEGIN_MARKER: &str = "<<<HOOKMAKER-SCAN-RESULT>>>";
pub const RESULT_END_MARKER: &str = "<<<END-HOOKMAKER-SCAN-RESULT>>>";

#[derive(Debug, Clone)]
pub struct HookStatusScanRequest {
    pub scan_root: PathBuf,
    pub include_global: bool,
    pub tool_root: PathBuf,
    pub result_path: Option<PathBuf>,
    pub no_persist: bool,
    pub max_depth: usize,
}

#[derive(Debug, Clone)]
pub struct HookStatusScanResult {
    pub overall: String,
    pub exit_code: i32,
    pub document: Value,
    pub summary_line: String,
}

pub(crate) fn is_contained_in(child: &str, parent: &str) -> bool {
    if paths_equal_platform(child, parent) {
        return true;
    }
    let norm = |s: &str| {
        let trimmed = trim_trailing_dir_sep(s);
        if cfg!(windows) {
            trimmed.replace('/', "\\").to_ascii_lowercase()
        } else {
            trimmed
        }
    };
    let c = norm(child);
    let p = norm(parent);
    let sep = if cfg!(windows) { '\\' } else { '/' };
    let prefix = if p.ends_with(sep) {
        p
    } else {
        format!("{p}{sep}")
    };
    c.starts_with(&prefix)
}

/// Scans `req.scan_root` (and optional global user settings) without executing discovered code.
pub fn run_hook_status_scan(req: &HookStatusScanRequest) -> Result<HookStatusScanResult, String> {
    let started = Instant::now();
    let scan_id = Uuid::new_v4().simple().to_string()[..12].to_owned();

    let scan_abs = std::path::absolute(&req.scan_root)
        .map_err(|e| format!("-ScanRoot could not be resolved: {e}"))?;
    if !scan_abs.is_dir() {
        return Err(format!(
            "-ScanRoot is not an existing directory: {}",
            scan_abs.display()
        ));
    }
    if is_reparse_or_symlink(&scan_abs) || path_has_reparse_component(&scan_abs) {
        return Err(format!(
            "-ScanRoot is a reparse point (junction/symlink) and is never followed: {} - re-run with the physical directory it points at if that is what you meant.",
            scan_abs.display()
        ));
    }

    let primary_root = resolve_real_directory_path(&scan_abs.to_string_lossy());
    let mut scan_roots = vec![primary_root.clone()];

    let global_candidates = scan::get_global_settings_candidates();
    if req.include_global {
        for cand in &global_candidates {
            if let Some(client_dir) = cand.path.parent()
                && let Some(global_root) = client_dir.parent()
            {
                let global_str = resolve_real_directory_path(&global_root.to_string_lossy());
                let cand_str = cand.path.to_string_lossy();
                if !is_contained_in(&cand_str, &primary_root)
                    && !scan_roots
                        .iter()
                        .any(|r| paths_equal_platform(r, &global_str))
                {
                    scan_roots.push(global_str);
                }
            }
        }
    }

    if let Some(ref res_path) = req.result_path {
        let res_abs = std::path::absolute(res_path).unwrap_or_else(|_| res_path.clone());
        let res_str = trim_trailing_dir_sep(&res_abs.to_string_lossy());
        for root in &scan_roots {
            if is_contained_in(&res_str, root) {
                return Err(format!(
                    "-ResultPath resolves inside a scanned root, and this scan never writes inside what it scans: {res_str} is inside {root} - choose a result path outside every scan root."
                ));
            }
        }
    }

    let mut walk = scan::WalkState::default();
    scan::find_upward_context(Path::new(&primary_root), &mut walk);

    for root in &scan_roots {
        if req.include_global && !paths_equal_platform(root, &primary_root) {
            for cand in &global_candidates {
                let cand_str = cand.path.to_string_lossy();
                if is_contained_in(&cand_str, root) && cand.path.is_file() {
                    scan::read_settings_registrations(
                        &cand.path,
                        cand.client,
                        "global",
                        root,
                        &mut walk,
                    );
                }
            }
            continue;
        }
        scan::invoke_scan_walk(Path::new(root), req.max_depth, &mut walk);
    }

    let mut findings = records::build_discovered_records(&scan_id, &scan_roots, &walk);
    let coverage_complete =
        walk.inaccessible.is_empty() && walk.skipped_reparse.is_empty() && req.max_depth == 0;
    let mut warnings = walk.warnings;
    let mut errors = walk.errors;
    let mut overall = if !coverage_complete || !warnings.is_empty() {
        "partial"
    } else {
        "ok"
    };

    let mut added = 0usize;
    let mut updated = 0usize;
    let mut matched = 0usize;
    let mut persisted = false;

    if !req.no_persist {
        match records::save_discovered_records(
            &req.tool_root,
            &scan_id,
            &scan_roots,
            &mut findings,
            coverage_complete,
        ) {
            Ok(stats) => {
                added = stats.added;
                updated = stats.updated;
                matched = stats.matched;
                persisted = stats.persisted;
                warnings.extend(stats.warnings);
            }
            Err(e) => {
                errors.push(format!("scan results could not be persisted: {e}"));
                overall = "partial";
            }
        }
    }

    let ambiguous_count = findings
        .iter()
        .filter(|r| matches!(r.status.as_str(), "ambiguous" | "manualRepair"))
        .count();
    let pruned_names: BTreeSet<String> = walk.pruned_names.into_iter().collect();

    let document = json!({
        "schema": 1,
        "overall": overall,
        "scanId": scan_id,
        "scanRoots": scan_roots,
        "includeGlobal": req.include_global,
        "coverage": {
            "complete": coverage_complete,
            "inaccessible": walk.inaccessible,
            "skippedReparse": walk.skipped_reparse,
            "prunedDirectories": walk.pruned_directories,
            "prunedNames": pruned_names.into_iter().collect::<Vec<_>>(),
        },
        "counts": {
            "directories": walk.directories_inspected,
            "settingsFiles": walk.settings_files_seen,
            "gitRepositories": walk.git_repositories_seen,
            "logicalHooks": findings.len(),
            "ambiguous": ambiguous_count,
        },
        "findings": findings,
        "recordsAdded": added,
        "recordsUpdated": updated,
        "recordsMatched": matched,
        "warnings": warnings,
        "errors": errors,
        "registryPath": get_install_registry_path(&req.tool_root).to_string_lossy(),
        "elapsedSeconds": ((started.elapsed().as_secs_f64() * 1000.0).round() / 1000.0),
        "atUtc": Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true),
    });

    if let Some(ref res_path) = req.result_path {
        if let Some(parent) = res_path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        let _ = write_json_file_atomic(document.clone(), res_path.to_string_lossy().into_owned());
    }

    let suffix = if req.no_persist {
        " Nothing was persisted (-NoPersist)."
    } else if persisted {
        " Results persisted."
    } else {
        " Results were NOT persisted."
    };
    let summary_line = format!(
        "Scan {overall}: {} logical hook(s) across {} director(ies).{suffix}",
        findings.len(),
        walk.directories_inspected
    );

    Ok(HookStatusScanResult {
        overall: overall.to_owned(),
        exit_code: 0,
        document,
        summary_line,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use tempfile::TempDir;

    #[test]
    fn scans_project_settings_and_refuses_result_inside_scan_root() {
        let tmp = TempDir::new().expect("temp");
        let tool_root = tmp.path().join("tool");
        let project = tmp.path().join("proj");
        let outside = tmp.path().join("out");
        fs::create_dir_all(project.join(".claude")).expect(".claude");
        fs::create_dir_all(&tool_root).expect("tool");
        fs::create_dir_all(&outside).expect("out");

        fs::write(
            project.join(".claude").join("settings.local.json"),
            serde_json::to_string_pretty(&json!({
                "hooks": {
                    "Stop": [{
                        "hooks": [{
                            "type": "command",
                            "command": "\"C:/bin/Numera Hook Maker.exe\" hook Secrets-Check --client claude"
                        }]
                    }]
                }
            }))
            .expect("json"),
        )
        .expect("write settings");

        let refused = run_hook_status_scan(&HookStatusScanRequest {
            scan_root: project.clone(),
            include_global: false,
            tool_root: tool_root.clone(),
            result_path: Some(project.join("inside.json")),
            no_persist: true,
            max_depth: 0,
        });
        assert!(refused.is_err());

        let result_file = outside.join("scan.json");
        let res = run_hook_status_scan(&HookStatusScanRequest {
            scan_root: project,
            include_global: false,
            tool_root,
            result_path: Some(result_file.clone()),
            no_persist: false,
            max_depth: 0,
        })
        .expect("scan ok");

        assert_eq!(res.overall, "ok");
        assert!(result_file.is_file());
        assert_eq!(res.document["counts"]["logicalHooks"].as_u64(), Some(1));
    }
}
