//! Bounded worker budget calculation and rolling timing history persistence.

use chrono::{SecondsFormat, Utc};
use nhm_core::json_io::write_json_file_atomic;
use serde_json::{Value, json};
use std::fs::{self, OpenOptions};
use std::path::Path;
use std::thread;
use std::time::Duration;

pub const TIMING_MAX_SAMPLES: usize = 30;

/// Computes bounded parallel worker budget: `clamp(cores - 2, 2..=8)`, optionally capped.
pub fn get_guarded_worker_budget(requested: Option<usize>) -> usize {
    let cores = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let mut budget = cores.saturating_sub(2).clamp(2, 8);
    if let Some(req) = requested
        && req > 0
    {
        budget = budget.min(req);
    }
    if let Ok(raw) = std::env::var("HOOKMAKER_MAX_TEST_WORKERS")
        && let Ok(ceiling) = raw.trim().parse::<usize>()
        && ceiling >= 1
    {
        budget = budget.min(ceiling);
    }
    budget
}

#[derive(Debug, Clone, Copy)]
pub struct TimingSample<'a> {
    pub project_key: &'a str,
    pub command_fp: &'a str,
    pub run_id: &'a str,
    pub elapsed_seconds: f64,
    pub outcome: &'a str,
    pub worker_ceiling: usize,
    pub suite_label: &'a str,
}

/// Appends one rolling timing sample under `TestTiming-<projectKey>-<cmdFp>.json`.
/// Best-effort: failures never abort or change test outcome.
pub fn add_timing_sample(state_dir: &Path, sample: &TimingSample<'_>) {
    let project_key = sample.project_key;
    let command_fp = sample.command_fp;
    let run_id = sample.run_id;
    let elapsed_seconds = sample.elapsed_seconds;
    let outcome = sample.outcome;
    let worker_ceiling = sample.worker_ceiling;
    let suite_label = sample.suite_label;
    if project_key.trim().is_empty() || command_fp.trim().is_empty() {
        return;
    }
    if fs::create_dir_all(state_dir).is_err() {
        return;
    }
    let path = state_dir.join(format!("TestTiming-{project_key}-{command_fp}.json"));
    let lock_path = state_dir.join(format!("TestTiming-{project_key}-{command_fp}.json.lock"));

    let mut acquired = false;
    for _ in 0..40 {
        if OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&lock_path)
            .is_ok()
        {
            acquired = true;
            break;
        }
        thread::sleep(Duration::from_millis(25));
    }
    if !acquired {
        return;
    }

    let mut samples: Vec<Value> = fs::read_to_string(&path)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(s.trim_start_matches('\u{feff}')).ok())
        .and_then(|v| v.get("samples").and_then(Value::as_array).cloned())
        .unwrap_or_default();

    let rounded = (elapsed_seconds * 10.0).round() / 10.0;
    samples.push(json!({
        "runId": run_id,
        "elapsedSeconds": rounded,
        "outcome": outcome,
        "utc": Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true),
        "workerCeiling": worker_ceiling,
        "suiteLabel": suite_label,
    }));

    if samples.len() > TIMING_MAX_SAMPLES {
        let drop_n = samples.len() - TIMING_MAX_SAMPLES;
        samples.drain(0..drop_n);
    }

    let _ = write_json_file_atomic(
        json!({ "schema": 1, "samples": samples }),
        path.to_string_lossy().into_owned(),
    );
    let _ = fs::remove_file(lock_path);
}
