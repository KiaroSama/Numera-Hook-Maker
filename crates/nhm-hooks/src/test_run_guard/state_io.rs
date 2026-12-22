//! Configuration parsing and per-run coordination state I/O (`_observation.ps1` +
//! `Test-Run-Guard.ps1` state layer).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use nhm_core::clock::Utc;
use nhm_core::git_meta::{RepositoryStateEvidence, get_repository_state_evidence};
use nhm_core::json_io::{acquire_file_lock, field, read_json_file};
use serde_json::{Value, json};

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
    nhm_core::guarded_identity::state_dir(dirs::data_local_dir)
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
    nhm_core::guarded_identity::state_path(state_directory, kind, project_key, run_id)
}

/// Enumerates all per-run (and legacy unsuffixed) state entries for a project and kind.
pub fn get_per_run_state_entries(
    state_directory: &Path,
    kind: &str,
    project_key: &str,
) -> Vec<StateEntry> {
    get_per_run_state_entries_for_project(state_directory, kind, project_key, None)
}

pub(crate) fn get_per_run_state_entries_for_project(
    state_directory: &Path,
    kind: &str,
    project_key: &str,
    project_root: Option<&str>,
) -> Vec<StateEntry> {
    let now = Utc::now();
    crate::test_completion_check::evidence::get_completion_state_entries_for_project(
        state_directory,
        project_key,
        kind,
        project_root,
        &mut Vec::new(),
    )
    .into_iter()
    .map(|entry| {
        let age_minutes = entry
            .mtime_utc
            .map(|m| (now - m).as_millis() as f64 / 60_000.0)
            .unwrap_or(f64::MAX);
        StateEntry {
            doc: entry.doc,
            path: entry.path,
            age_minutes,
            mtime_utc: entry.mtime_utc,
        }
    })
    .collect()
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
    write_observed_record_with_state(
        path,
        project_root,
        guarded,
        run_id,
        run_id_controlled,
        (command_fingerprint, project_fingerprint),
        &state,
    );
}

pub(crate) fn write_observed_record_with_state(
    path: &Path,
    project_root: &str,
    guarded: bool,
    run_id: &str,
    run_id_controlled: bool,
    (command_fingerprint, project_fingerprint): (&str, &str),
    state: &RepositoryStateEvidence,
) {
    if state.state == "unavailable" {
        return;
    }
    let effective_fp = if project_fingerprint.trim().is_empty() {
        state.binding_fingerprint.as_str()
    } else {
        project_fingerprint
    };
    let doc = json!({
        "schema": 3,
        "observedUtc": Utc::now().utc_nanos(),
        "fingerprint": effective_fp,
        "projectFingerprint": effective_fp,
        "projectKey": nhm_protocol::stop_ledger::get_local_project_key(&nhm_core::paths::normalize_path(project_root)),
        "workingDirectory": project_root,
        "repositoryState": state.state,
        "repositoryStateFingerprint": state.repository_state_fingerprint,
        "runId": run_id,
        "runIdControlled": run_id_controlled,
        "commandFingerprint": command_fingerprint,
        "guarded": guarded,
    });
    let Ok(lock) = acquire_file_lock(path, 2000) else {
        return;
    };
    if path.exists() {
        let Ok(previous) = read_json_file(path.to_string_lossy().into_owned()) else {
            return;
        };
        if ["runId", "projectKey", "commandFingerprint"]
            .iter()
            .any(|key| previous.get(key) != doc.get(key))
        {
            return;
        }
    }
    let _ = lock.write_json_atomic(doc);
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
