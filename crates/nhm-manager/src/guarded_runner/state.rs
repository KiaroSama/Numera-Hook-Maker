//! Run identity, active marker, and result document persistence for `run-tests-guarded`.

use nhm_core::guarded_identity::{command_fingerprint, safe_run_id, state_path};
use nhm_core::json_io::{acquire_file_lock, read_json_file, write_json_file_atomic};
use nhm_core::process_tree::{ProcessIdentity, get_process_identity};
use nhm_protocol::stop_ledger::get_local_project_key;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct GuardedRunResult {
    pub schema: u32,
    pub overall: String,
    pub file_name: String,
    pub argument_count: usize,
    pub working_directory: String,
    pub run_id: String,
    pub project_key: String,
    pub project_fingerprint: String,
    pub repository_state: String,
    pub repository_root: String,
    pub command_fingerprint: String,
    pub process_ownership: String,
    pub exit_code: Option<i32>,
    pub terminated: bool,
    pub terminate_reason: String,
    pub terminate_detail: String,
    pub elapsed_seconds: f64,
    pub no_progress_seconds: f64,
    pub heartbeats: u64,
    #[serde(rename = "peakMemoryMB")]
    pub peak_memory_mb: Option<f64>,
    pub cpu_seconds: Option<f64>,
    pub peak_tree_size: Option<usize>,
    pub memory_scope: String,
    pub leaked_process_ids: Vec<u32>,
    pub leaked_process_identities: Vec<ProcessIdentity>,
    pub leak_check_complete: bool,
    pub stdout_truncated: bool,
    pub stderr_truncated: bool,
    pub last_progress: String,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub worker_budget: usize,
    pub started_utc: String,
    pub ended_utc: String,
}

/// Canonical command fingerprint matching `Get-CommandFingerprint` (`32` hex chars).
pub fn derive_command_fingerprint(exe: &str, args: &[String]) -> String {
    command_fingerprint(exe, args)
}

pub fn derive_project_key(cwd: &str) -> String {
    get_local_project_key(&nhm_core::paths::normalize_path(cwd))
}

pub fn derive_state_key(cwd: &str) -> String {
    derive_project_key(cwd)
}

pub fn derive_safe_run_id(run_id: &str) -> String {
    safe_run_id(run_id)
}

pub fn hookmaker_app_state_dir() -> PathBuf {
    nhm_core::guarded_identity::state_dir(dirs::data_local_dir)
}

pub fn active_marker_path(state_dir: &Path, cwd: &str, run_id: &str) -> PathBuf {
    state_path(state_dir, "active", &derive_state_key(cwd), run_id)
}

pub fn write_active_marker(path: &Path, payload: &Value) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    write_json_file_atomic(payload.clone(), path.to_string_lossy().into_owned()).map(|_| ())
}

pub fn remove_active_marker(path: &Path) {
    if path.is_file() {
        let _ = fs::remove_file(path);
    }
}

pub fn write_guarded_result(result: &GuardedRunResult, path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let val = serde_json::to_value(result).map_err(|e| e.to_string())?;
    let lock = acquire_file_lock(path, 2000)?;
    if path.exists() {
        if read_json_file(path.to_string_lossy().into_owned())? == val {
            return Ok(());
        }
        return Err(format!(
            "Guarded result path contains different evidence: {}",
            path.display()
        ));
    }
    lock.write_json_atomic(val.clone())?;
    if read_json_file(path.to_string_lossy().into_owned())? != val {
        return Err("Guarded result verification failed.".to_owned());
    }
    Ok(())
}

pub fn default_result_json(state_dir: &Path, cwd: &str, run_id: &str) -> PathBuf {
    state_path(state_dir, "result", &derive_state_key(cwd), run_id)
}

pub fn build_active_marker_payload(result: &GuardedRunResult, owner_pid: u32) -> Value {
    let owner = get_process_identity(owner_pid);
    json!({
        "schema": 3,
        "runId": result.run_id,
        "projectKey": result.project_key,
        "projectFingerprint": result.project_fingerprint,
        "commandFingerprint": result.command_fingerprint,
        "fileName": result.file_name,
        "ownerPid": owner_pid,
        "ownerProcessStartUtc": owner.as_ref().and_then(|entry| entry.creation_date).map(|dt| dt.to_rfc3339()),
        "ownerExecutablePath": owner.map(|entry| entry.executable_path).unwrap_or_default(),
        "workingDirectory": result.working_directory,
        "markerCreatedUtc": result.started_utc,
        "startedUtc": result.started_utc,
    })
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/guarded_state.rs"]
mod coverage_guarded_state;
