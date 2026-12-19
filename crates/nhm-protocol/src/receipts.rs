//! Affirmative Stop gate receipts (`hooks/_gatereceipts.ps1`).
//!
//! A completion owns one attempt token and cannot overwrite a different attempt,
//! another actor, another turn, or another closing response.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use nhm_core::hash::sha256_hex;
use nhm_core::json_io::{acquire_file_lock, field};
use nhm_core::tokens::{program_name, tokenize_command};
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::client::{ClientId, get_hook_client_id};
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
    "Test-Completion-Check",
    "Test-Temp-Cleanup",
    "Utf8-Encoding-Check",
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
    at: DateTime<Utc>,
    running_count: usize,
}

/// Computes lowercase SHA-256 hex digest (`Get-StopReceiptDigest`).
pub fn get_stop_receipt_digest(text: &str) -> String {
    sha256_hex(text.as_bytes())
}

/// Computes the scoped receipt key for a Stop or SubagentStop event (`Get-StopReceiptScope`).
pub fn get_stop_receipt_scope(hook_input: Option<&Value>) -> Option<StopReceiptScope> {
    let input = hook_input?;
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
    let configuration = get_required_stop_gates(input);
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
        Regex::new(r"^GateReceipt-v2-[a-f0-9]+-([a-f0-9]{64})-([A-Za-z0-9-]{1,64})\.json$").ok()?;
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
    let max_future = Utc::now() + chrono::Duration::seconds(1);
    for attempt in &doc.attempts {
        if !is_hex32(&attempt.id) || !seen.insert(attempt.id.clone()) {
            return None;
        }
        if attempt.verdict != "running"
            && !RECEIPT_TERMINAL_VERDICTS.contains(&attempt.verdict.as_str())
        {
            return None;
        }
        let started = DateTime::parse_from_rfc3339(&attempt.started)
            .ok()?
            .with_timezone(&Utc);
        let at = DateTime::parse_from_rfc3339(&attempt.at)
            .ok()?
            .with_timezone(&Utc);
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

fn read_stop_gate_receipt(path: &Path, since: Option<DateTime<Utc>>) -> Option<ReadReceiptSummary> {
    let (scope_id, gate) = parse_receipt_filename(path)?;
    let doc = convert_from_stop_receipt_document(path, &scope_id, &gate)?;
    let since_utc = since.unwrap_or(DateTime::<Utc>::MIN_UTC);

    let mut rows = Vec::new();
    for attempt in &doc.attempts {
        let started = DateTime::parse_from_rfc3339(&attempt.started)
            .ok()?
            .with_timezone(&Utc);
        let at = DateTime::parse_from_rfc3339(&attempt.at)
            .ok()?
            .with_timezone(&Utc);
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

fn get_stop_registration_files(hook_input: &Value) -> Vec<PathBuf> {
    let Some(client) = get_hook_client_id() else {
        return Vec::new();
    };
    let env_root = std::env::var("CLAUDE_PROJECT_DIR").unwrap_or_default();
    let root = if client == ClientId::Claude && !env_root.trim().is_empty() {
        env_root
    } else {
        ps_field_str(Some(hook_input), "cwd")
    };
    if root.trim().is_empty() {
        return Vec::new();
    }
    let root_path = PathBuf::from(root);
    let home = dirs::home_dir();
    let mut candidates = match client {
        ClientId::Claude | ClientId::Antigravity | ClientId::OpenCode => {
            let mut list = vec![
                root_path.join(".claude").join("settings.local.json"),
                root_path.join(".claude").join("settings.json"),
            ];
            if let Some(h) = home {
                list.push(h.join(".claude").join("settings.json"));
            }
            list
        }
        ClientId::Codex => {
            let mut list = vec![root_path.join(".codex").join("hooks.json")];
            if let Some(h) = home {
                list.push(h.join(".codex").join("hooks.json"));
            }
            list
        }
    };
    candidates.retain(|p| p.exists());
    let mut unique = BTreeMap::new();
    for p in candidates {
        unique.insert(p.to_string_lossy().into_owned(), p);
    }
    unique.into_values().collect()
}

/// Evaluates whether a hook group's matcher applies to the event (`Test-StopReceiptMatcher`).
pub fn test_stop_receipt_matcher(
    group: Option<&Value>,
    hook_input: Option<&Value>,
) -> Result<bool, String> {
    if ps_field_str(hook_input, "hook_event_name") != "SubagentStop" {
        return Ok(true);
    }
    let Some(matcher_val) = field(group, "matcher") else {
        return Ok(true);
    };
    let Some(matcher) = matcher_val.as_str() else {
        return Err("matcher type".to_owned());
    };
    if matcher.is_empty() || matcher == "*" {
        return Ok(true);
    }
    let agent_type = ps_field_str(hook_input, "agent_type");
    if agent_type.trim().is_empty() {
        return Err("agent type unavailable".to_owned());
    }
    if get_hook_client_id() == Some(ClientId::Codex) {
        let re = Regex::new(r"^[A-Za-z0-9_|\-]+$").map_err(|e| e.to_string())?;
        if !re.is_match(matcher) {
            return Err("matcher needs client resolution".to_owned());
        }
        return Ok(matcher.split('|').any(|part| agent_type.contains(part)));
    }
    let re = Regex::new(r"^[A-Za-z0-9_ ,|]+$").map_err(|e| e.to_string())?;
    if !re.is_match(matcher) {
        return Err("matcher needs client version/resolution".to_owned());
    }
    Ok(matcher
        .split([',', '|'])
        .any(|part| part.trim() == agent_type))
}

/// Discovers required Stop/SubagentStop gates from active client registration files.
pub fn get_required_stop_gates(hook_input: &Value) -> RequiredStopGates {
    let unknown = RequiredStopGates {
        known: false,
        gates: Vec::new(),
        observer: false,
        fingerprint: String::new(),
        coverage: "discovered-managed".to_owned(),
    };
    collect_required_stop_gates(hook_input).unwrap_or(unknown)
}

fn collect_required_stop_gates(hook_input: &Value) -> Option<RequiredStopGates> {
    let files = get_stop_registration_files(hook_input);
    let event_name = ps_field_str(Some(hook_input), "hook_event_name");
    if files.is_empty() || !matches!(event_name.as_str(), "Stop" | "SubagentStop") {
        return None;
    }
    let script_re = Regex::new(
        r"[\\/](?:Numera[- ]Hook[- ]Maker|Hook-Maker)[\\/]([A-Za-z0-9.-]{1,64})[\\/]([A-Za-z0-9.-]{1,64})\.ps1",
    ).ok()?;

    let mut names = BTreeSet::new();
    let mut commands = BTreeMap::new();
    let mut observer = false;
    let mut hashes = Vec::new();
    let is_codex = get_hook_client_id() == Some(ClientId::Codex);

    for file in files {
        let meta = fs::metadata(&file).ok()?;
        if !meta.is_file() || meta.len() > RECEIPT_CONFIG_MAX_BYTES {
            return None;
        }
        let raw = fs::read_to_string(&file).ok()?;
        let raw_clean = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
        hashes.push(file.to_string_lossy().into_owned());
        hashes.push(get_stop_receipt_digest(raw_clean));

        let doc: Value = serde_json::from_str(raw_clean).ok()?;
        let Some(hooks_val) = doc.as_object()?.get("hooks") else {
            continue;
        };
        let Some(groups_val) = hooks_val.as_object()?.get(&event_name) else {
            continue;
        };
        for group in groups_val.as_array()? {
            let handlers = group.as_object()?.get("hooks")?.as_array()?;
            if !test_stop_receipt_matcher(Some(group), Some(hook_input)).ok()? {
                continue;
            }
            for handler in handlers {
                if !collect_handler_gate(
                    handler,
                    is_codex,
                    &script_re,
                    &mut observer,
                    &mut commands,
                    &mut names,
                ) {
                    return None;
                }
            }
        }
    }

    let hashes_json = serde_json::to_string(&hashes).ok()?;
    Some(RequiredStopGates {
        known: true,
        gates: names.into_iter().collect(),
        observer,
        fingerprint: get_stop_receipt_digest(&hashes_json),
        coverage: "discovered-managed".to_owned(),
    })
}

// Match the single-binary command emitted by the installer, not an arbitrary
// command that happens to mention a managed hook name in its arguments.
fn native_receipt_hook(command: &str) -> Option<String> {
    let tokens = tokenize_command(command);
    let [binary, subcommand, hook, client_flag, client, rest @ ..] = tokens.as_slice() else {
        return None;
    };
    let optional_profile = rest.is_empty()
        || matches!(rest, [flag, profile] if flag == "--profile" && !profile.trim().is_empty());
    (matches!(
        program_name(binary).as_str(),
        "numera hook maker" | "numera-hook-maker"
    ) && subcommand == "hook"
        && client_flag == "--client"
        && client.parse::<ClientId>().is_ok()
        && optional_profile)
        .then(|| hook.clone())
}

fn collect_handler_gate(
    handler: &Value,
    is_codex: bool,
    script_re: &Regex,
    observer: &mut bool,
    commands: &mut BTreeMap<String, String>,
    names: &mut BTreeSet<String>,
) -> bool {
    if !handler.is_object() {
        return false;
    }
    if ps_field_str(Some(handler), "type") != "command" {
        return true;
    }
    let command_val = if is_codex && handler.get("commandWindows").is_some() {
        handler.get("commandWindows")
    } else {
        field(Some(handler), "command")
    };
    let Some(command) = command_val.and_then(Value::as_str) else {
        return false;
    };
    let mut parts = vec![command.to_owned()];
    if let Some(args_val) = handler.get("args") {
        let Some(args_arr) = args_val.as_array() else {
            return false;
        };
        for arg in args_arr {
            let Some(arg_str) = arg.as_str() else {
                return false;
            };
            parts.push(arg_str.to_owned());
        }
    }
    let combined = parts.join(" ");
    let hits: Vec<_> = script_re.captures_iter(&combined).collect();
    let native_name = if hits.is_empty() {
        native_receipt_hook(&combined)
    } else {
        None
    };
    let name = match (hits.as_slice(), native_name.as_deref()) {
        ([], Some(name)) => name,
        ([], None) => return true,
        ([hit], _) if hit[1] == hit[2] => &hit[1],
        _ => return false,
    };
    if name == "Session-Summary-Check" {
        *observer = true;
        return true;
    }
    if !RECEIPT_GATE_NAMES.contains(&name) {
        return true;
    }
    if field(Some(handler), "if").is_some()
        || field(Some(handler), "async") == Some(&Value::Bool(true))
    {
        return false;
    }
    let Ok(signature) = serde_json::to_string(&parts) else {
        return false;
    };
    if commands
        .get(name)
        .is_some_and(|existing| existing != &signature)
    {
        return false;
    }
    commands.insert(name.to_owned(), signature);
    names.insert(name.to_owned());
    true
}

/// Checks whether the Stop observer (`Session-Summary-Check`) is registered (`Test-StopObserverRegistered`).
pub fn test_stop_observer_registered(hook_input: &Value) -> bool {
    let cfg = get_required_stop_gates(hook_input);
    cfg.known && cfg.observer
}

/// Deletes stale terminal receipts and orphaned lock files older than 3 days (`Remove-StaleStopGateReceipts`).
pub fn remove_stale_stop_gate_receipts(path: &Path) {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let Ok(prefix_re) = Regex::new(r"^(GateReceipt-v2-[a-f0-9]+)-") else {
        return;
    };
    let Some(caps) = prefix_re.captures(file_name) else {
        return;
    };
    let prefix = format!("{}-", &caps[1]);
    let Some(parent) = path.parent() else {
        return;
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };

    let cutoff = Utc::now() - chrono::Duration::days(RECEIPT_STALE_DAYS);
    let mut old_json = Vec::new();
    let mut old_locks = Vec::new();

    for entry in entries.flatten() {
        let entry_path = entry.path();
        let Some(name) = entry_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with(&prefix) {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if !meta.is_file() || DateTime::<Utc>::from(modified) >= cutoff {
            continue;
        }
        if name.ends_with(".json") && old_json.len() < RECEIPT_PRUNE_LIMIT {
            old_json.push(entry_path);
        } else if name.ends_with(".json.lock") && old_locks.len() < RECEIPT_PRUNE_LIMIT {
            old_locks.push(entry_path);
        }
    }

    for old in old_json {
        if acquire_file_lock(&old, RECEIPT_LOCK_TIMEOUT_MS).is_err() {
            continue;
        }
        let summary = read_stop_gate_receipt(&old, None);
        if summary.is_none_or(|s| s.running_count == 0 && s.at < cutoff) {
            let _ = fs::remove_file(&old);
        }
    }
    for lock in old_locks {
        if let Some(json_path) = lock.to_string_lossy().strip_suffix(".lock")
            && !Path::new(json_path).exists()
        {
            let _ = fs::remove_file(&lock);
        }
    }
}

/// Checks and stamps whether hourly receipt pruning is due for this project (`Test-ReceiptPruneDue`).
pub fn test_receipt_prune_due(path: &Path) -> bool {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let Ok(re) = Regex::new(r"^GateReceipt-v2-([a-f0-9]+)-") else {
        return false;
    };
    let Some(caps) = re.captures(file_name) else {
        return false;
    };
    let Some(parent) = path.parent() else {
        return false;
    };
    let stamp = parent.join(format!("GateReceiptPrune-{}.stamp", &caps[1]));
    if let Ok(meta) = fs::metadata(&stamp)
        && meta.is_file()
        && let Ok(modified) = meta.modified()
        && DateTime::<Utc>::from(modified) > Utc::now() - chrono::Duration::hours(1)
    {
        return false;
    }
    write_utf8_no_bom(&stamp, "").is_ok()
}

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
    since: DateTime<Utc>,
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
    let paths: Vec<(String, String)> = gates
        .iter()
        .map(|gate| (gate.clone(), get_stop_gate_receipt_path(hook_input, gate)))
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
