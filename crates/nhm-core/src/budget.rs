use std::path::Path;
use std::time::{Duration, Instant};

use serde_json::Value;

use crate::json_io::strip_utf8_bom;

pub const DEFAULT_HOOK_TIMEOUT_SECONDS: u64 = 60;
pub const MIN_HOOK_TIMEOUT_SECONDS: u64 = 5;
pub const MAX_HOOK_TIMEOUT_SECONDS: u64 = 600;
pub const DEFAULT_DEADLINE_MARGIN_SECONDS: u64 = 5;
pub const DEFAULT_UNINITIALIZED_REMAINING_SECONDS: u64 = 20;

/// Reads `timeoutSeconds` from `<runtime_directory>/.hookmaker-runtime.json`, falling back to `60` if absent or outside `5..=600`.
pub fn registered_timeout_seconds(runtime_directory: &Path) -> u64 {
    let path = runtime_directory.join(".hookmaker-runtime.json");
    let Ok(raw) = std::fs::read_to_string(&path) else {
        return DEFAULT_HOOK_TIMEOUT_SECONDS;
    };
    let Ok(doc) = serde_json::from_str::<Value>(strip_utf8_bom(&raw)) else {
        return DEFAULT_HOOK_TIMEOUT_SECONDS;
    };
    let Some(val) = doc.get("timeoutSeconds") else {
        return DEFAULT_HOOK_TIMEOUT_SECONDS;
    };
    let parsed = val.as_i64().or_else(|| val.as_f64().map(|f| f as i64));
    if let Some(secs) = parsed
        && (MIN_HOOK_TIMEOUT_SECONDS as i64..=MAX_HOOK_TIMEOUT_SECONDS as i64).contains(&secs)
    {
        return secs as u64;
    }
    DEFAULT_HOOK_TIMEOUT_SECONDS
}

/// Port of `Get-HookRegisteredTimeoutSeconds` (`hooks/_budgetlib.ps1:10`).
pub fn get_hook_registered_timeout_seconds(runtime_directory: String) -> Result<Value, String> {
    if runtime_directory.is_empty() {
        return Err(
            "Cannot bind argument to parameter 'Path' because it is an empty string.".to_owned(),
        );
    }
    let secs = registered_timeout_seconds(Path::new(&runtime_directory));
    Ok(Value::Number(serde_json::Number::from(secs)))
}

/// Monotonic deadline tracker mirroring `Initialize-HookDeadline` / `Get-HookRemainingSeconds` (`hooks/_budgetlib.ps1`).
#[derive(Debug, Clone, Copy)]
pub struct HookDeadline {
    deadline: Option<Instant>,
}

impl Default for HookDeadline {
    fn default() -> Self {
        Self::uninitialized()
    }
}

impl HookDeadline {
    /// Creates an uninitialized deadline whose remaining budget defaults to `20` seconds.
    pub fn uninitialized() -> Self {
        Self { deadline: None }
    }

    /// Initializes a deadline from `<runtime_directory>/.hookmaker-runtime.json` with the default 5-second safety margin.
    pub fn from_runtime(runtime_directory: &Path) -> Self {
        Self::from_runtime_with_margin(runtime_directory, DEFAULT_DEADLINE_MARGIN_SECONDS)
    }

    /// Initializes a deadline from `<runtime_directory>/.hookmaker-runtime.json` minus `margin_seconds` (clamped to at least 1s).
    pub fn from_runtime_with_margin(runtime_directory: &Path, margin_seconds: u64) -> Self {
        let timeout = registered_timeout_seconds(runtime_directory);
        Self::from_timeout_seconds(timeout, margin_seconds)
    }

    /// Initializes a deadline from an explicit timeout minus `margin_seconds` (clamped to at least 1s).
    pub fn from_timeout_seconds(timeout_seconds: u64, margin_seconds: u64) -> Self {
        let budget = timeout_seconds.saturating_sub(margin_seconds).max(1);
        Self {
            deadline: Some(Instant::now() + Duration::from_secs(budget)),
        }
    }

    /// Whole remaining seconds until the deadline (`20` when uninitialized, `0` when expired).
    pub fn remaining_seconds(&self) -> u64 {
        match self.deadline {
            None => DEFAULT_UNINITIALIZED_REMAINING_SECONDS,
            Some(dl) => dl.saturating_duration_since(Instant::now()).as_secs(),
        }
    }

    /// Exact remaining duration (`20s` when uninitialized, `Duration::ZERO` when expired).
    pub fn remaining_duration(&self) -> Duration {
        match self.deadline {
            None => Duration::from_secs(DEFAULT_UNINITIALIZED_REMAINING_SECONDS),
            Some(dl) => dl.saturating_duration_since(Instant::now()),
        }
    }

    /// Returns `true` when less than 1 second remains on an initialized deadline.
    pub fn is_exhausted(&self) -> bool {
        self.remaining_seconds() < 1
    }

    /// Bounds `requested_seconds` by remaining budget, returning `None` when under 1 second remains (caller exit code `124`).
    pub fn clamp_timeout_seconds(&self, requested_seconds: u64) -> Option<u64> {
        let remaining = self.remaining_seconds();
        if remaining < 1 {
            None
        } else {
            Some(requested_seconds.min(remaining))
        }
    }
}
