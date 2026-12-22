//! Affirmative Stop gate receipts (`hooks/_gatereceipts.ps1`).
//!
//! A completion owns one attempt token and cannot overwrite a different attempt,
//! another actor, another turn, or another closing response.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use nhm_core::clock::Utc;
use nhm_core::hash::sha256_hex;
use nhm_core::json_io::{acquire_file_lock, field};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

#[cfg(test)]
use crate::client::ClientId;
use crate::client::get_hook_client_id;
use crate::delivery::{
    append_extension, hookmaker_state_dir, is_hex32, ps_field_str, utc_now_iso, value_to_ps_bool,
    write_utf8_no_bom,
};
use crate::stop_ledger::{
    get_closing_assistant_text, get_stop_agent_key, get_stop_project_key,
    test_stop_stand_down_ledger,
};
use crate::task_identity::get_current_user_task_identity;

pub const GATE_RECEIPT_WAIT_MS: u64 = 8000;
const RECEIPT_MAX_BYTES: u64 = 65_536;
const RECEIPT_CONFIG_MAX_BYTES: u64 = 1_048_576;
const RECEIPT_MAX_ATTEMPTS: usize = 64;
const RECEIPT_STALE_DAYS: i64 = 3;
const RECEIPT_PRUNE_LIMIT: usize = 200;
const RECEIPT_LOCK_TIMEOUT_MS: u64 = 500;

pub const RECEIPT_GATE_NAMES: &[&str] = &[
    "Ai-Memory-Check",
    "Cbm-Update-Check",
    "Ci-Status-Check",
    "Cloudflare-Deploy",
    "Docs-Freshness-Check",
    "Feature-Request-Check",
    "Git-Sync-Check",
    "Graph-Update-Check",
    "Ignore-Rules-Check",
    "Large-File-Check",
    "Mcp-Usage-Check",
    "Rules-Check",
    "Secrets-Check",
    "Skills-Check",
    "Speckit-Check",
    "Synapse-Rules-Check",
    "Test-Completion-Check",
    "Test-Temp-Cleanup",
    "Utf8-Encoding-Check",
    "Writing-Voice-Check",
];

const RECEIPT_TERMINAL_VERDICTS: &[&str] = &["pass", "block", "error"];

/// Scoped receipt identifier (`Get-StopReceiptScope`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct StopReceiptScope {
    pub project: String,
    pub id: String,
}

/// Discovered Stop/SubagentStop gate registration configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RequiredStopGates {
    pub known: bool,
    pub gates: Vec<String>,
    pub observer: bool,
    pub fingerprint: String,
    pub coverage: String,
}

/// Active receipt handle returned by [`start_stop_gate_receipt`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct StartedGateReceipt {
    pub path: String,
    pub gate: String,
    pub attempt_id: String,
    pub crashed: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReceiptAttempt {
    id: String,
    verdict: String,
    started: String,
    at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReceiptDocument {
    schema: i64,
    scope: String,
    gate: String,
    attempts: Vec<ReceiptAttempt>,
}

struct ReadReceiptSummary {
    verdict: String,
    at: Utc,
    running_count: usize,
}

/// Computes lowercase SHA-256 hex digest (`Get-StopReceiptDigest`).
pub fn get_stop_receipt_digest(text: &str) -> String {
    sha256_hex(text.as_bytes())
}

/// Computes the scoped receipt key for a Stop or SubagentStop event (`Get-StopReceiptScope`).
pub fn get_stop_receipt_scope(hook_input: Option<&Value>) -> Option<StopReceiptScope> {
    let input = hook_input?;
    let configuration = get_required_stop_gates(input);
    get_stop_receipt_scope_with_configuration(input, &configuration)
}

fn get_stop_receipt_scope_with_configuration(
    input: &Value,
    configuration: &RequiredStopGates,
) -> Option<StopReceiptScope> {
    if input.get("hookmaker_identity_error").is_some() {
        return None;
    }
    let session = ps_field_str(Some(input), "session_id");
    let client = get_hook_client_id()?;
    let root = ps_field_str(Some(input), "cwd");
    let event_name = ps_field_str(Some(input), "hook_event_name");
    if session.trim().is_empty()
        || root.trim().is_empty()
        || !matches!(event_name.as_str(), "Stop" | "SubagentStop")
    {
        return None;
    }
    let actor = get_stop_agent_key(input);
    if event_name == "SubagentStop" && ps_field_str(Some(input), "agent_id").trim().is_empty() {
        return None;
    }
    let identity = get_current_user_task_identity(input);
    let turn = ps_field_str(Some(input), "turn_id");
    let task = if !identity.degraded {
        identity.task_id
    } else {
        String::new()
    };
    if task.is_empty() && turn.is_empty() {
        return None;
    }
    let closing = get_closing_assistant_text(input, 262_144);
    if !closing.known || !configuration.known {
        return None;
    }
    let project = get_stop_project_key(&root);
    let stop_active = ps_field_str(Some(input), "stop_hook_active");
    let closing_digest = get_stop_receipt_digest(&closing.text);
    let key = serde_json::to_string(&[
        project.as_str(),
        client.as_str(),
        session.as_str(),
        actor.as_str(),
        event_name.as_str(),
        task.as_str(),
        turn.as_str(),
        stop_active.as_str(),
        closing_digest.as_str(),
        configuration.fingerprint.as_str(),
    ])
    .ok()?;
    Some(StopReceiptScope {
        project,
        id: get_stop_receipt_digest(&key),
    })
}

fn get_stop_gate_receipt_path(hook_input: &Value, gate: &str) -> String {
    let Ok(gate_re) = Regex::new(r"^[A-Za-z0-9-]{1,64}$") else {
        return String::new();
    };
    if !gate_re.is_match(gate) {
        return String::new();
    }
    let Some(scope) = get_stop_receipt_scope(Some(hook_input)) else {
        return String::new();
    };
    receipt_scope_path(&scope, gate)
}

fn receipt_scope_path(scope: &StopReceiptScope, gate: &str) -> String {
    if gate.is_empty()
        || gate.len() > 64
        || !gate.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return String::new();
    }
    let Some(dir) = hookmaker_state_dir() else {
        return String::new();
    };
    dir.join(format!(
        "GateReceipt-v2-{}-{}-{gate}.json",
        scope.project, scope.id
    ))
    .to_string_lossy()
    .into_owned()
}

fn parse_receipt_filename(path: &Path) -> Option<(String, String)> {
    let name = path.file_name()?.to_str()?;
    let re =
        Regex::new(r"^GateReceipt-v2-(?:v2-)?[a-f0-9]+-([a-f0-9]{64})-([A-Za-z0-9-]{1,64})\.json$")
            .ok()?;
    let caps = re.captures(name)?;
    Some((caps[1].to_owned(), caps[2].to_owned()))
}

fn convert_from_stop_receipt_document(
    path: &Path,
    scope_id: &str,
    gate: &str,
) -> Option<ReceiptDocument> {
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() > RECEIPT_MAX_BYTES {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    let val: Value = serde_json::from_str(raw.strip_prefix('\u{FEFF}').unwrap_or(&raw)).ok()?;
    let obj = val.as_object()?;
    if obj.get("schema").and_then(Value::as_i64) != Some(2)
        || obj.get("scope").and_then(Value::as_str) != Some(scope_id)
        || obj.get("gate").and_then(Value::as_str) != Some(gate)
    {
        return None;
    }
    let doc: ReceiptDocument = serde_json::from_value(val).ok()?;
    if doc.attempts.is_empty() || doc.attempts.len() > RECEIPT_MAX_ATTEMPTS {
        return None;
    }
    let mut seen = BTreeSet::new();
    let max_future = Utc::now() + nhm_core::clock::Duration::from_secs(1);
    for attempt in &doc.attempts {
        if !is_hex32(&attempt.id) || !seen.insert(attempt.id.clone()) {
            return None;
        }
        if attempt.verdict != "running"
            && !RECEIPT_TERMINAL_VERDICTS.contains(&attempt.verdict.as_str())
        {
            return None;
        }
        let started = Utc::parse_from_rfc3339(&attempt.started).ok()?;
        let at = Utc::parse_from_rfc3339(&attempt.at).ok()?;
        if started > max_future || at > max_future || at < started {
            return None;
        }
    }
    Some(doc)
}

fn write_stop_gate_receipt_file(path: &Path, gate: &str, verdict: &str, attempt_id: &str) -> bool {
    if !is_hex32(attempt_id)
        || (verdict != "running" && !RECEIPT_TERMINAL_VERDICTS.contains(&verdict))
    {
        return false;
    }
    let Some((scope_id, file_gate)) = parse_receipt_filename(path) else {
        return false;
    };
    if file_gate != gate {
        return false;
    }
    let Ok(_lock) = acquire_file_lock(path, RECEIPT_LOCK_TIMEOUT_MS) else {
        return false;
    };
    let mut doc = if path.exists() {
        let Some(existing) = convert_from_stop_receipt_document(path, &scope_id, gate) else {
            return false;
        };
        existing
    } else {
        ReceiptDocument {
            schema: 2,
            scope: scope_id.clone(),
            gate: gate.to_owned(),
            attempts: Vec::new(),
        }
    };

    let pos = doc.attempts.iter().position(|a| a.id == attempt_id);
    if verdict == "running" {
        if let Some(idx) = pos {
            return doc.attempts[idx].verdict == "running";
        }
        if doc.attempts.len() >= RECEIPT_MAX_ATTEMPTS {
            return false;
        }
        let stamp = utc_now_iso();
        doc.attempts.push(ReceiptAttempt {
            id: attempt_id.to_owned(),
            verdict: "running".to_owned(),
            started: stamp.clone(),
            at: stamp,
        });
    } else {
        let Some(idx) = pos else {
            return false;
        };
        if doc.attempts[idx].verdict != "running" {
            return doc.attempts[idx].verdict == verdict;
        }
        doc.attempts[idx].verdict = verdict.to_owned();
        doc.attempts[idx].at = utc_now_iso();
    }

    let Ok(serialized) = serde_json::to_string(&doc) else {
        return false;
    };
    let temp_path = append_extension(path, &format!(".{}.tmp", Uuid::new_v4().simple()));
    if write_utf8_no_bom(&temp_path, &serialized).is_err()
        || convert_from_stop_receipt_document(&temp_path, &scope_id, gate).is_none()
        || fs::rename(&temp_path, path).is_err()
    {
        let _ = fs::remove_file(&temp_path);
        return false;
    }
    true
}

fn read_stop_gate_receipt(path: &Path, since: Option<Utc>) -> Option<ReadReceiptSummary> {
    let (scope_id, gate) = parse_receipt_filename(path)?;
    let doc = convert_from_stop_receipt_document(path, &scope_id, &gate)?;
    let since_utc = since.unwrap_or(Utc::MIN);

    let mut rows = Vec::new();
    for attempt in &doc.attempts {
        let started = Utc::parse_from_rfc3339(&attempt.started).ok()?;
        let at = Utc::parse_from_rfc3339(&attempt.at).ok()?;
        if started >= since_utc {
            rows.push((attempt, at));
        }
    }
    if rows.is_empty() {
        return None;
    }
    let has = |v: &str| rows.iter().any(|(a, _)| a.verdict == v);
    let verdict = if has("error") {
        "error"
    } else if has("block") {
        "block"
    } else if has("running") {
        "running"
    } else {
        "pass"
    };
    Some(ReadReceiptSummary {
        verdict: verdict.to_owned(),
        at: rows.iter().map(|(_, at)| *at).max()?,
        running_count: rows.iter().filter(|(a, _)| a.verdict == "running").count(),
    })
}

#[path = "native_registration.rs"]
mod native_registration;
#[cfg(test)]
use native_registration::native_receipt_hook;
pub use native_registration::{NativeHookCommand, parse_native_hook_command};

#[path = "receipts_discovery.rs"]
mod receipts_discovery;
pub use receipts_discovery::{
    get_required_stop_gates, test_stop_observer_registered, test_stop_receipt_matcher,
};

#[path = "receipts_prune.rs"]
mod receipts_prune;
pub use self::receipts_prune::{remove_stale_stop_gate_receipts, test_receipt_prune_due};

/// Opens a running receipt attempt for a managed Stop gate (`Start-StopGateReceipt`).
pub fn start_stop_gate_receipt(hook_input: &Value, hook_name: &str) -> Option<StartedGateReceipt> {
    if !matches!(
        ps_field_str(Some(hook_input), "hook_event_name").as_str(),
        "Stop" | "SubagentStop"
    ) {
        return None;
    }
    let is_continuation = value_to_ps_bool(field(Some(hook_input), "stop_hook_active"));
    if test_stop_stand_down_ledger(hook_input, hook_name, is_continuation) {
        return None;
    }
    let path_str = get_stop_gate_receipt_path(hook_input, hook_name);
    if path_str.is_empty() || !test_stop_observer_registered(hook_input) {
        return None;
    }
    let path = PathBuf::from(&path_str);
    if test_receipt_prune_due(&path) {
        remove_stale_stop_gate_receipts(&path);
    }
    let token = Uuid::new_v4().simple().to_string();
    if !write_stop_gate_receipt_file(&path, hook_name, "running", &token) {
        return None;
    }
    Some(StartedGateReceipt {
        path: path_str,
        gate: hook_name.to_owned(),
        attempt_id: token,
        crashed: false,
    })
}

/// Finalizes a started receipt attempt as `'pass'`, `'block'`, or `'error'` (`Complete-StopGateReceipt`).
pub fn complete_stop_gate_receipt(receipt: Option<&StartedGateReceipt>, verdict_is_block: bool) {
    let Some(r) = receipt else {
        return;
    };
    let verdict = if r.crashed {
        "error"
    } else if verdict_is_block {
        "block"
    } else {
        "pass"
    };
    let _ = write_stop_gate_receipt_file(Path::new(&r.path), &r.gate, verdict, &r.attempt_id);
}

/// Polls until all required Stop gate receipts reach a terminal verdict or timeout (`Wait-StopGateReceipts`).
pub fn wait_stop_gate_receipts(
    hook_input: &Value,
    gates: &[String],
    since: Utc,
    timeout_ms: u64,
    registration_fingerprint: &str,
) -> BTreeMap<String, String> {
    let clock = Instant::now();
    let limit = Duration::from_millis(timeout_ms.min(GATE_RECEIPT_WAIT_MS));
    let mut results = BTreeMap::new();
    let initial = get_required_stop_gates(hook_input);
    let fingerprint = if !registration_fingerprint.is_empty() {
        registration_fingerprint.to_owned()
    } else {
        initial.fingerprint.clone()
    };
    let scope = get_stop_receipt_scope_with_configuration(hook_input, &initial);
    let paths: Vec<(String, String)> = gates
        .iter()
        .map(|gate| {
            (
                gate.clone(),
                scope
                    .as_ref()
                    .map_or_else(String::new, |scope| receipt_scope_path(scope, gate)),
            )
        })
        .collect();

    loop {
        let mut pending = 0usize;
        for (gate, path_str) in &paths {
            let summary = if path_str.is_empty() {
                None
            } else {
                read_stop_gate_receipt(Path::new(path_str), Some(since))
            };
            let state = match summary {
                Some(s) if RECEIPT_TERMINAL_VERDICTS.contains(&s.verdict.as_str()) => s.verdict,
                _ => {
                    pending += 1;
                    "no-receipt".to_owned()
                }
            };
            results.insert(gate.clone(), state);
        }
        if pending == 0 || clock.elapsed() >= limit {
            break;
        }
        let remaining_ms = limit
            .saturating_sub(clock.elapsed())
            .as_millis()
            .clamp(1, 100) as u64;
        std::thread::sleep(Duration::from_millis(remaining_ms));
    }

    let current = get_required_stop_gates(hook_input);
    if !current.known || current.fingerprint != fingerprint || !initial.known {
        for gate in gates {
            results.insert(gate.clone(), "registration-changed".to_owned());
        }
    }
    results
}

#[cfg(test)]
#[path = "../tests/coverage_cases/receipts.rs"]
mod coverage_receipt_scope_tests;
