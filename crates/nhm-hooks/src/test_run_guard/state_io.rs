//! Configuration parsing and per-run coordination state I/O (`_observation.ps1` +
//! `Test-Run-Guard.ps1` state layer).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::{DateTime, Utc};
use nhm_core::git_meta::get_repository_state_evidence;
use nhm_core::json_io::{field, read_json_file, write_json_file_atomic};
use serde_json::{Value, json};

use crate::common::hookmaker_state_dir;

use super::command_analysis::get_safe_run_id;
use super::guards::StateEntry;

pub(crate) struct GuardConfig {
    pub wall_seconds: i64,
    pub idle_seconds: i64,
    pub heartbeat_seconds: i64,
    pub max_memory_mb: i64,
    pub max_workers: i64,
    pub max_blind_sleep_seconds: i64,
    pub advisory_only: bool,
    pub headed_approved: bool,
    pub extra_fragments: Vec<String>,
    pub never_guard: Vec<String>,
    pub issues: Vec<String>,
}

fn get_int_setting(
    config: &HashMap<String, String>,
    key: &str,
    default: i64,
    min: i64,
    max: i64,
    issues: &mut Vec<String>,
) -> i64 {
    let Some(raw) = config.get(key) else {
        return default;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return default;
    }
    if let Ok(parsed) = trimmed.parse::<i64>()
        && (min..=max).contains(&parsed)
    {
        return parsed;
    }
    issues.push(format!("{key} integer {min} and {max}; default={default}"));
    default
}

fn get_bool_setting(
    config: &HashMap<String, String>,
    key: &str,
    default: bool,
    issues: &mut Vec<String>,
) -> bool {
    let Some(raw) = config.get(key) else {
        return default;
    };
    let trimmed = raw.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return default;
    }
    match trimmed.as_str() {
        "1" | "true" | "yes" | "on" => true,
        "0" | "false" | "no" | "off" => false,
        _ => {
            let def_label = if default { "1" } else { "0" };
            issues.push(format!("{key} 0/1; default={def_label}"));
            default
        }
    }
}

/// Parses comma-separated configuration lists (`Get-ListSetting`).
pub fn get_list_setting(config: &HashMap<String, String>, key: &str) -> Vec<String> {
    config
        .get(key)
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|v| !v.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

pub(crate) fn load_guard_config(config: &HashMap<String, String>) -> GuardConfig {
    let mut issues = Vec::new();
    let wall_seconds = get_int_setting(
        config,
        "TEST_GUARD_WALL_TIMEOUT_SECONDS",
        1800,
        1,
        86400,
        &mut issues,
    );
    let idle_seconds = get_int_setting(
        config,
        "TEST_GUARD_IDLE_TIMEOUT_SECONDS",
        300,
        0,
        86400,
        &mut issues,
    );
    let heartbeat_seconds = get_int_setting(
        config,
        "TEST_GUARD_HEARTBEAT_SECONDS",
        10,
        1,
        3600,
        &mut issues,
    );
    let max_memory_mb = get_int_setting(
        config,
        "TEST_GUARD_MAX_MEMORY_MB",
        0,
        0,
        1_048_576,
        &mut issues,
    );
    let max_workers = get_int_setting(config, "TEST_GUARD_MAX_WORKERS", 0, 0, 1024, &mut issues);
    let max_blind_sleep_seconds = get_int_setting(
        config,
        "TEST_GUARD_MAX_BLIND_SLEEP_SECONDS",
        30,
        0,
        86400,
        &mut issues,
    );
    let advisory_only = get_bool_setting(config, "TEST_GUARD_ADVISORY_ONLY", false, &mut issues);
    let headed_approved =
        get_bool_setting(config, "ALLOW_AGENT_DESKTOP_HEADED", false, &mut issues);
    let extra_fragments = get_list_setting(config, "TEST_GUARD_EXTRA_TEST_COMMANDS");
    let never_guard = get_list_setting(config, "TEST_GUARD_NEVER_GUARD");
    GuardConfig {
        wall_seconds,
        idle_seconds,
        heartbeat_seconds,
        max_memory_mb,
        max_workers,
        max_blind_sleep_seconds,
        advisory_only,
        headed_approved,
        extra_fragments,
        never_guard,
        issues,
    }
}

pub(crate) fn guard_state_dir() -> PathBuf {
    if let Some(dir) = hookmaker_state_dir() {
        return dir;
    }
    std::env::temp_dir().join("HookMaker").join("state")
}

/// Reports the same fingerprint only once (`Test-ShouldReport`).
pub fn test_should_report(state_path: &Path, fingerprint: &str) -> bool {
    if state_path.is_file()
        && let Ok(existing) = fs::read_to_string(state_path)
        && existing.trim() == fingerprint
    {
        return false;
    }
    if let Some(parent) = state_path.parent()
        && !parent.as_os_str().is_empty()
    {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(state_path, fingerprint.as_bytes());
    true
}

/// Builds the canonical per-run coordination path (`TestRunGuard-<kind>-<projectKey>-<safeRunId>.json`).
pub fn get_per_run_state_path(
    state_directory: &Path,
    kind: &str,
    project_key: &str,
    run_id: &str,
) -> PathBuf {
    let safe_id = get_safe_run_id(run_id);
    state_directory.join(format!("TestRunGuard-{kind}-{project_key}-{safe_id}.json"))
}

/// Enumerates all per-run (and legacy unsuffixed) state entries for a project and kind.
pub fn get_per_run_state_entries(
    state_directory: &Path,
    kind: &str,
    project_key: &str,
) -> Vec<StateEntry> {
    if !state_directory.is_dir() {
        return Vec::new();
    }
    let prefix = format!("TestRunGuard-{kind}-{project_key}-");
    let legacy_name = format!("TestRunGuard-{kind}-{project_key}.json");
    let mut paths: Vec<PathBuf> = Vec::new();
    if let Ok(rd) = fs::read_dir(state_directory) {
        for entry in rd.filter_map(Result::ok) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".json") && (name.starts_with(&prefix) || name == legacy_name) {
                paths.push(entry.path());
            }
        }
    }
    paths.sort();

    let mut entries = Vec::new();
    let now = Utc::now();
    for path in paths {
        let path_str = path.to_string_lossy().into_owned();
        let Ok(doc) = read_json_file(path_str.clone()) else {
            continue;
        };
        if doc.is_null() {
            continue;
        }
        let mtime_utc = fs::metadata(&path)
            .ok()
            .and_then(|m| m.modified().ok())
            .map(DateTime::<Utc>::from);
        let age_minutes = mtime_utc
            .map(|m| (now - m).num_milliseconds() as f64 / 60_000.0)
            .unwrap_or(f64::MAX);
        entries.push(StateEntry {
            doc,
            path: path_str,
            age_minutes,
            mtime_utc,
        });
    }
    entries
}

/// Returns the binding state fingerprint for `project_root` (`Get-StateFingerprintFor`).
pub fn get_state_fingerprint_for(project_root: &str) -> String {
    get_repository_state_evidence(project_root).binding_fingerprint
}

/// Records an observed test command for `Test-Completion-Check` (`Write-ObservedRecord`).
pub fn write_observed_record(
    path: &Path,
    project_root: &str,
    guarded: bool,
    run_id: &str,
    run_id_controlled: bool,
    command_fingerprint: &str,
    project_fingerprint: &str,
) {
    let state = get_repository_state_evidence(project_root);
    if state.state == "unavailable" {
        return;
    }
    let effective_fp = if project_fingerprint.trim().is_empty() {
        state.binding_fingerprint.as_str()
    } else {
        project_fingerprint
    };
    let doc = json!({
        "schema": 2,
        "observedUtc": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
        "fingerprint": effective_fp,
        "projectFingerprint": effective_fp,
        "projectKey": state.project_key,
        "repositoryState": state.state,
        "repositoryStateFingerprint": state.repository_state_fingerprint,
        "runId": run_id,
        "runIdControlled": run_id_controlled,
        "commandFingerprint": command_fingerprint,
        "guarded": guarded,
    });
    let _ = write_json_file_atomic(doc, path.to_string_lossy().into_owned());
}

pub(crate) fn val_str(doc: &Value, key: &str) -> String {
    match field(Some(doc), key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(true)) => "True".to_owned(),
        Some(Value::Bool(false)) => "False".to_owned(),
        _ => String::new(),
    }
}
