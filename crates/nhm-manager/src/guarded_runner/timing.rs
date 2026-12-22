//! Bounded worker budget calculation and rolling timing history persistence.

use nhm_core::clock::Utc;
use nhm_core::json_io::acquire_file_lock;
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use std::thread;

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
    if let Err(error) = try_add_timing_sample(state_dir, sample) {
        eprintln!("Guarded timing update skipped: {error}");
    }
}

fn try_add_timing_sample(state_dir: &Path, sample: &TimingSample<'_>) -> Result<(), String> {
    let project_key = sample.project_key;
    let command_fp = sample.command_fp;
    let run_id = sample.run_id;
    let elapsed_seconds = sample.elapsed_seconds;
    let outcome = sample.outcome;
    let worker_ceiling = sample.worker_ceiling;
    let suite_label = sample.suite_label;
    if project_key.trim().is_empty() || command_fp.trim().is_empty() {
        return Ok(());
    }
    fs::create_dir_all(state_dir).map_err(|e| e.to_string())?;
    let path = state_dir.join(format!("TestTiming-{project_key}-{command_fp}.json"));
    // An existing sidecar may be unlocked. Hold one advisory lock across the full
    // transaction and leave the sidecar in place for other writers.
    let lock = acquire_file_lock(&path, 2000)?;
    let mut history = match fs::read_to_string(&path) {
        Ok(raw) if raw.len() <= 1024 * 1024 => {
            serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}'))
                .map_err(|e| e.to_string())?
        }
        Ok(_) => return Err("Timing history exceeds its size limit.".to_owned()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            json!({"schema": 1, "samples": []})
        }
        Err(error) => return Err(error.to_string()),
    };
    if history.get("schema").and_then(Value::as_u64) != Some(1) {
        return Err("Unsupported timing history schema.".to_owned());
    }
    let samples = history
        .get_mut("samples")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| "Timing history has no sample array.".to_owned())?;
    if samples.iter().any(|sample| !sample.is_object()) {
        return Err("Invalid timing sample.".to_owned());
    }

    let rounded = (elapsed_seconds * 10.0).round() / 10.0;
    samples.push(json!({
        "runId": run_id,
        "elapsedSeconds": rounded,
        "outcome": outcome,
        "utc": Utc::now().utc_nanos(),
        "workerCeiling": worker_ceiling,
        "suiteLabel": suite_label,
    }));

    if samples.len() > TIMING_MAX_SAMPLES {
        let drop_n = samples.len() - TIMING_MAX_SAMPLES;
        samples.drain(0..drop_n);
    }

    lock.write_json_atomic(history).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn malformed_timing_history_survives_unchanged() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("TestTiming-project-command.json");
        let sample = TimingSample {
            project_key: "project",
            command_fp: "command",
            run_id: "new",
            elapsed_seconds: 1.2,
            outcome: "ok",
            worker_ceiling: 1,
            suite_label: "fixture",
        };
        for raw in [
            "{",
            "{\"schema\":2,\"samples\":[]}",
            "{\"schema\":1,\"samples\":null}",
        ] {
            fs::write(&path, raw).unwrap();
            assert!(try_add_timing_sample(directory.path(), &sample).is_err());
            assert_eq!(fs::read_to_string(&path).unwrap(), raw);
        }
        fs::write(&path, r#"{"schema":1,"metadata":"keep","samples":[]}"#).unwrap();
        try_add_timing_sample(directory.path(), &sample).unwrap();
        let doc: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        assert_eq!(doc["metadata"], "keep");
        assert_eq!(doc["samples"][0]["runId"], "new");
    }

    #[test]
    fn timing_history_preserves_concurrent_appends_and_caps_the_oldest_samples() {
        let state = tempfile::tempdir().unwrap();
        let state = state.path();
        let path = state.join("TestTiming-project-command.json");
        let sidecar = state.join("TestTiming-project-command.json.lock");
        fs::write(&sidecar, "").unwrap();
        let initial: Vec<_> = (0..30).map(|id| json!({"runId": id.to_string()})).collect();
        fs::write(&path, json!({"schema":1,"samples":initial}).to_string()).unwrap();

        let start = &std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            for run_id in ["first", "second"] {
                scope.spawn(move || {
                    start.wait();
                    add_timing_sample(
                        state,
                        &TimingSample {
                            project_key: "project",
                            command_fp: "command",
                            run_id,
                            elapsed_seconds: 1.2,
                            outcome: "ok",
                            worker_ceiling: 1,
                            suite_label: "fixture",
                        },
                    );
                });
            }
        });

        let history: Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        let samples = history["samples"].as_array().unwrap();
        assert_eq!(samples.len(), TIMING_MAX_SAMPLES);
        assert_eq!(samples[0]["runId"], "2");
        assert_eq!(samples[27]["runId"], "29");
        assert!(
            samples[28..]
                .iter()
                .any(|sample| sample["runId"] == "first")
        );
        assert!(
            samples[28..]
                .iter()
                .any(|sample| sample["runId"] == "second")
        );
        assert!(sidecar.is_file());
    }
}
