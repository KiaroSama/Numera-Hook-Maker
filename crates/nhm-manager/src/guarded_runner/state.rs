//! Run identity, active marker, and result document persistence for `run-tests-guarded`.

use crate::path_canonical::trim_trailing_dir_sep;
use nhm_core::hash::sha256_hex;
use nhm_core::json_io::write_json_file_atomic;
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
    pub peak_memory_mb: f64,
    pub cpu_seconds: f64,
    pub peak_tree_size: usize,
    pub leaked_process_ids: Vec<u32>,
    pub last_progress: String,
    pub stdout_bytes: u64,
    pub stderr_bytes: u64,
    pub worker_budget: usize,
    pub started_utc: String,
    pub ended_utc: String,
}

/// Canonical command fingerprint matching `Get-CommandFingerprint` (`32` hex chars).
pub fn derive_command_fingerprint(exe: &str, args: &[String]) -> String {
    let mut parts = Vec::with_capacity(args.len() + 1);
    parts.push(exe.to_ascii_lowercase());
    for a in args {
        parts.push(a.clone());
    }
    let joined = parts.join("\0");
    let full = sha256_hex(joined.as_bytes());
    full[..32.min(full.len())].to_owned()
}

pub fn derive_project_key(cwd: &str) -> String {
    let clean = trim_trailing_dir_sep(cwd).to_ascii_lowercase();
    let full = sha256_hex(clean.as_bytes());
    full[..12.min(full.len())].to_owned()
}

pub fn derive_state_key(cwd: &str) -> String {
    let clean = trim_trailing_dir_sep(cwd).to_ascii_lowercase();
    let full = sha256_hex(clean.as_bytes());
    full[..10.min(full.len())].to_owned()
}

pub fn derive_safe_run_id(run_id: &str) -> String {
    let filtered: String = run_id
        .to_ascii_lowercase()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if filtered.is_empty() {
        derive_state_key(run_id)
    } else {
        filtered
    }
}

pub fn hookmaker_app_state_dir() -> PathBuf {
    if let Ok(over) = std::env::var("HOOKMAKER_STATE_DIR")
        && !over.trim().is_empty()
    {
        return PathBuf::from(over);
    }
    if let Ok(local) = std::env::var("LOCALAPPDATA")
        && !local.trim().is_empty()
    {
        return PathBuf::from(local).join("NumeraHookMaker").join("state");
    }
    dirs::data_local_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("NumeraHookMaker")
        .join("state")
}

pub fn active_marker_path(state_dir: &Path, cwd: &str, run_id: &str) -> PathBuf {
    state_dir.join(format!(
        "RunTestsGuarded-Active-{}-{}.json",
        derive_state_key(cwd),
        derive_safe_run_id(run_id)
    ))
}

pub fn write_active_marker(path: &Path, payload: &Value) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = write_json_file_atomic(payload.clone(), path.to_string_lossy().into_owned());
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
    write_json_file_atomic(val, path.to_string_lossy().into_owned())?;
    Ok(())
}

pub fn default_result_json(state_dir: &Path, cwd: &str, run_id: &str) -> PathBuf {
    state_dir.join(format!(
        "TestCompletion-Result-{}-{}.json",
        derive_state_key(cwd),
        derive_safe_run_id(run_id)
    ))
}

pub fn build_active_marker_payload(result: &GuardedRunResult, owner_pid: u32) -> Value {
    json!({
        "schema": 1,
        "runId": result.run_id,
        "projectKey": result.project_key,
        "projectFingerprint": result.project_fingerprint,
        "commandFingerprint": result.command_fingerprint,
        "fileName": result.file_name,
        "ownerPid": owner_pid,
        "startedUtc": result.started_utc,
    })
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/guarded_state.rs"]
mod coverage_guarded_state;
