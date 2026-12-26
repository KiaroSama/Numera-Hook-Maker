use std::collections::HashSet;
use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::{Duration, Instant, SystemTime};

use fs2::FileExt;
use regex::Regex;
use serde_json::{Number, Value};
use tempfile::NamedTempFile;

use crate::hash::short_hash;
use crate::paths::normalize_path;

const DEFAULT_LOCK_TIMEOUT_MS: u64 = 2000;
const LOCK_POLL_INTERVAL_MS: u64 = 25;
const CARRYOVER_MAX_LINE_CHARS: usize = 600;
const CARRYOVER_MAX_FILE_BYTES: u64 = 8000;
const CARRYOVER_TTL_SECS: u64 = 24 * 60 * 60;

static NEWLINE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"\r?\n").ok());

/// Exclusive advisory lock guard backed by a sibling `.lock` file that is never unlinked while other processes may open it.
pub struct FileLockGuard {
    file: File,
    target: PathBuf,
}

impl Drop for FileLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
    }
}

/// Acquires an exclusive lock on `<target>.lock` within `timeout_ms` milliseconds.
pub fn acquire_file_lock(target_path: &Path, timeout_ms: u64) -> Result<FileLockGuard, String> {
    let lock_path = PathBuf::from(format!("{}.lock", target_path.to_string_lossy()));
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create lock directory: {err}"))?;
    }
    let start = Instant::now();
    let deadline = Duration::from_millis(timeout_ms);
    let file = loop {
        match OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
        {
            Ok(file) => break file,
            Err(err)
                if (err.kind() == ErrorKind::PermissionDenied
                    || err.raw_os_error() == Some(32))
                    && start.elapsed() < deadline =>
            {
                std::thread::sleep(Duration::from_millis(LOCK_POLL_INTERVAL_MS));
            }
            Err(err) => {
                return Err(format!(
                    "failed to open lock file {}: {err}",
                    lock_path.display()
                ));
            }
        }
    };
    loop {
        match file.try_lock_exclusive() {
            Ok(()) => {
                return Ok(FileLockGuard {
                    file,
                    target: target_path.to_path_buf(),
                });
            }
            Err(_) if start.elapsed() < deadline => {
                std::thread::sleep(Duration::from_millis(LOCK_POLL_INTERVAL_MS));
            }
            Err(err) => {
                return Err(format!(
                    "timed out acquiring lock {}: {err}",
                    lock_path.display()
                ));
            }
        }
    }
}

/// Typed tolerant field lookup returning `None` when the key is missing or `Value::Null`.
pub fn field<'a>(obj: Option<&'a Value>, name: &str) -> Option<&'a Value> {
    let Value::Object(map) = obj? else {
        return None;
    };
    match map.get(name) {
        Some(Value::Null) | None => None,
        Some(val) => Some(val),
    }
}

/// Returns a field's string representation, or empty string when missing/null.
pub fn field_as_string(obj: Option<&Value>, name: &str) -> String {
    match field(obj, name) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

/// Returns `true` if any JSON object in `value` contains two keys whose lowercased names collide.
pub fn has_case_insensitive_duplicate_keys(value: &Value) -> bool {
    match value {
        Value::Object(map) => {
            let mut seen = std::collections::HashSet::with_capacity(map.len());
            for (k, v) in map {
                if !seen.insert(k.to_ascii_lowercase()) || has_case_insensitive_duplicate_keys(v) {
                    return true;
                }
            }
            false
        }
        Value::Array(items) => items.iter().any(has_case_insensitive_duplicate_keys),
        _ => false,
    }
}

/// Port of `Get-Field` (`hooks/_hooklib.ps1:21`).
pub fn get_field(obj: Option<Value>, name: String) -> Result<Value, String> {
    Ok(field(obj.as_ref(), &name).cloned().unwrap_or(Value::Null))
}

/// Strips a leading UTF-8 BOM if present.
pub(crate) fn strip_utf8_bom(text: &str) -> &str {
    text.strip_prefix('\u{FEFF}').unwrap_or(text)
}

/// Port of `Read-JsonFile` (`hooks/_hooklib.ps1:459`).
pub fn read_json_file(path: String) -> Result<Value, String> {
    let file_path = Path::new(&path);
    if !file_path.is_file() {
        return Ok(Value::Null);
    }
    let raw = std::fs::read_to_string(file_path)
        .map_err(|err| format!("failed to read JSON file {path}: {err}"))?;
    let trimmed = strip_utf8_bom(&raw);
    if trimmed.trim().is_empty() {
        return Ok(Value::Null);
    }
    serde_json::from_str(trimmed).map_err(|err| format!("invalid JSON in {path}: {err}"))
}

/// Writes `value` as UTF-8 (no BOM) pretty JSON using a locked sibling temp file and atomic replace.
pub fn write_json_file_atomic(value: Value, path: String) -> Result<Value, String> {
    let target = Path::new(&path);
    validate_json_target(target, &path)?;
    let lock = acquire_file_lock(target, DEFAULT_LOCK_TIMEOUT_MS)?;
    lock.write_json_atomic(value)
}

impl FileLockGuard {
    /// Atomically writes JSON to the same target protected by this already-held lock.
    pub fn write_json_atomic(&self, value: Value) -> Result<Value, String> {
        let target = &self.target;
        let path = target.to_string_lossy();
        let parent = validate_json_target(target, &path)?;
        persist_json(value, target, parent, &path)
    }
}

fn validate_json_target<'a>(target: &'a Path, path: &str) -> Result<&'a Path, String> {
    let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return Err(
            "Cannot bind argument to parameter 'Path' because it is an empty string.".to_owned(),
        );
    };
    #[cfg(windows)]
    {
        let tail = if path.len() >= 2
            && path.as_bytes()[0].is_ascii_alphabetic()
            && path.as_bytes()[1] == b':'
        {
            &path[2..]
        } else {
            path
        };
        if tail.contains(':') {
            return Err(
                "Cannot bind argument to parameter 'Path' because it is an empty string."
                    .to_owned(),
            );
        }
    }
    if target.is_dir() {
        return Err(format!("Cannot write JSON over a directory: {path}"));
    }
    if !parent.exists() {
        std::fs::create_dir_all(parent)
            .map_err(|err| format!("failed to create directory {}: {err}", parent.display()))?;
    }

    Ok(parent)
}

fn persist_json(value: Value, target: &Path, parent: &Path, path: &str) -> Result<Value, String> {
    let json = serde_json::to_string_pretty(&value)
        .map_err(|err| format!("failed to serialize JSON for {path}: {err}"))?;
    let mut temp = NamedTempFile::new_in(parent)
        .map_err(|err| format!("failed to create temp file in {}: {err}", parent.display()))?;
    temp.write_all(json.as_bytes())
        .map_err(|err| format!("failed to write temp JSON for {path}: {err}"))?;
    temp.as_file()
        .sync_all()
        .map_err(|err| format!("failed to sync temp JSON for {path}: {err}"))?;
    let mut pending = temp;
    for attempt in 0..10 {
        match pending.persist(target) {
            Ok(_) => return Ok(Value::Null),
            Err(err)
                if attempt < 9
                    && (err.error.kind() == ErrorKind::PermissionDenied
                        || err.error.raw_os_error() == Some(32)) =>
            {
                pending = err.file;
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(err) => {
                return Err(format!("failed to persist JSON to {path}: {}", err.error));
            }
        }
    }
    Ok(Value::Null)
}

fn local_state_root() -> Option<PathBuf> {
    if let Ok(local) = std::env::var("LOCALAPPDATA")
        && !local.trim().is_empty()
    {
        return Some(PathBuf::from(local).join("HookMaker").join("state"));
    }
    #[cfg(not(windows))]
    {
        if let Ok(xdg) = std::env::var("XDG_DATA_HOME")
            && !xdg.trim().is_empty()
        {
            return Some(PathBuf::from(xdg).join("HookMaker").join("state"));
        }
        if let Ok(home) = std::env::var("HOME")
            && !home.trim().is_empty()
        {
            return Some(
                PathBuf::from(home)
                    .join(".local")
                    .join("share")
                    .join("HookMaker")
                    .join("state"),
            );
        }
    }
    None
}

fn get_carryover_path(hook_input: Option<&Value>) -> Option<PathBuf> {
    let cwd = field_as_string(hook_input, "cwd");
    if cwd.is_empty() {
        return None;
    }
    let state_dir = local_state_root()?;
    let norm = normalize_path(&cwd);
    let key = if cfg!(windows) {
        short_hash(&norm.to_lowercase())
    } else {
        short_hash(&norm)
    };
    Some(state_dir.join(format!("Carryover-{key}.txt")))
}

/// Port of `Add-CarryoverNote` (`hooks/_hooklib.ps1:394`).
pub fn add_carryover_note(hook_input: Option<Value>, text: String) -> Result<Value, String> {
    let Some(ref input_val) = hook_input else {
        return Ok(Value::Null);
    };
    if input_val.is_null() || text.trim().is_empty() {
        return Ok(Value::Null);
    }
    let Some(path) = get_carryover_path(Some(input_val)) else {
        return Ok(Value::Null);
    };
    if let Some(parent) = path.parent()
        && std::fs::create_dir_all(parent).is_err()
    {
        return Ok(Value::Null);
    }

    let mut one = match NEWLINE_RE.as_ref() {
        Some(re) => re.replace_all(&text, " | ").into_owned(),
        None => text.replace(['\r', '\n'], " | "),
    };
    if one.chars().count() > CARRYOVER_MAX_LINE_CHARS {
        let prefix: String = one.chars().take(597).collect();
        one = format!("{prefix}...");
    }

    if crate::paths::check_state_file(&path).is_err() {
        return Ok(Value::Null);
    }
    let Ok(_guard) = acquire_file_lock(&path, 2000) else {
        return Ok(Value::Null);
    };
    if let Ok(meta) = std::fs::symlink_metadata(&path)
        && meta.len() > CARRYOVER_MAX_FILE_BYTES
    {
        return Ok(Value::Null);
    }

    if let Ok(mut file) = OpenOptions::new().create(true).append(true).open(&path) {
        let _ = file.write_all(one.as_bytes());
        let _ = file.write_all(b"\n");
    }
    Ok(Value::Null)
}

/// Port of `Get-CarryoverText` (`hooks/_hooklib.ps1:407`).
pub fn get_carryover_text(hook_input: Option<Value>) -> Result<Value, String> {
    let Some(path) = get_carryover_path(hook_input.as_ref()) else {
        return Ok(Value::String(String::new()));
    };
    if !path.is_file() {
        return Ok(Value::String(String::new()));
    }

    let claimed = PathBuf::from(format!(
        "{}.{}.claim",
        path.to_string_lossy(),
        uuid::Uuid::new_v4().simple()
    ));
    if std::fs::rename(&path, &claimed).is_err() {
        return Ok(Value::String(String::new()));
    }

    let outcome = (|| -> String {
        let Ok(meta) = std::fs::metadata(&claimed) else {
            return String::new();
        };
        let Ok(mtime) = meta.modified() else {
            return String::new();
        };
        let Ok(age) = SystemTime::now().duration_since(mtime) else {
            return String::new();
        };
        if age.as_secs() >= CARRYOVER_TTL_SECS {
            return String::new();
        }
        let Ok(raw) = std::fs::read_to_string(&claimed) else {
            return String::new();
        };
        let mut seen = HashSet::new();
        let mut unique_lines = Vec::new();
        for line in strip_utf8_bom(&raw).lines() {
            if !line.trim().is_empty() && seen.insert(line.to_string()) {
                unique_lines.push(line.to_string());
            }
        }
        if unique_lines.is_empty() {
            return String::new();
        }
        format!(
            "STOP NOTICES from the previous turn (shown to the user only; act on them now if still relevant):\n- {}",
            unique_lines.join("\n- ")
        )
    })();

    let _ = std::fs::remove_file(&claimed);
    Ok(Value::String(outcome))
}

/// Port of `Get-TimingHistoryPath` (`hooks/_hooklib.ps1:513`).
pub fn get_timing_history_path(
    state_dir: String,
    project_key: String,
    command_fingerprint: String,
) -> Result<Value, String> {
    if state_dir.is_empty() {
        return Err(
            "Cannot bind argument to parameter 'Path' because it is an empty string.".to_owned(),
        );
    }
    let base = if cfg!(windows) {
        state_dir.replace('/', "\\")
    } else {
        state_dir
    };
    let joined = Path::new(&base).join(format!(
        "TestTiming-{project_key}-{command_fingerprint}.json"
    ));
    Ok(Value::String(joined.to_string_lossy().into_owned()))
}

fn value_to_i64(val: &Value) -> Option<i64> {
    match val {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

fn value_to_f64(val: &Value) -> Option<f64> {
    match val {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    }
}

/// Port of `Get-ComparableOkSeconds` (`hooks/_hooklib.ps1:520`).
pub fn get_comparable_ok_seconds(
    history: Option<Value>,
    worker_ceiling: i64,
    exclude_run_id: String,
) -> Result<Value, String> {
    let mut out = Vec::new();
    let Some(Value::Array(samples)) = field(history.as_ref(), "samples") else {
        return Ok(Value::Array(out));
    };

    for sample in samples {
        if sample.is_null() || !sample.is_object() {
            continue;
        }
        if !exclude_run_id.is_empty() && field_as_string(Some(sample), "runId") == exclude_run_id {
            continue;
        }
        if field_as_string(Some(sample), "outcome") != "ok" {
            continue;
        }
        let wc = field(Some(sample), "workerCeiling")
            .and_then(value_to_i64)
            .unwrap_or(-1);
        if wc != worker_ceiling {
            continue;
        }
        if let Some(sec) = field(Some(sample), "elapsedSeconds").and_then(value_to_f64)
            && sec.is_finite()
            && sec >= 0.0
            && let Some(num) = Number::from_f64(sec)
        {
            out.push(Value::Number(num));
        }
    }

    Ok(Value::Array(out))
}

/// Computes the median of `values` (`0.0` when empty).
pub fn median_f64(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(f64::total_cmp);
    let n = sorted.len();
    if n % 2 == 1 {
        sorted[(n - 1) / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    }
}

/// Port of `Get-Median` (`hooks/_hooklib.ps1:537`).
pub fn get_median(values: Option<Vec<f64>>) -> Result<Value, String> {
    let med = match values {
        Some(ref v) => median_f64(v),
        None => 0.0,
    };
    let num = Number::from_f64(med).ok_or_else(|| "median is not finite".to_string())?;
    Ok(Value::Number(num))
}
