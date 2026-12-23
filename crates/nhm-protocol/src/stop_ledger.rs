//! Stop delivery/continuation ledger (`hooks/_stoplib.ps1`, part 1).
//!
//! Keyed by project + hook + client + session + agent + continuation chain,
//! mutated atomically under an exclusive lock so concurrent Stops lose nothing.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::{Component, Path, PathBuf};

use nhm_core::clock::{Duration, Utc};
use nhm_core::guarded_identity::normalized_project_key;
use nhm_core::hash::short_hash;
use nhm_core::json_io::{acquire_file_lock, field};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::delivery::{
    append_extension, current_client_label, hookmaker_state_dir, ps_field_str, utc_now_iso,
    write_utf8_no_bom,
};
pub use crate::stop_ledger_closing::{
    get_closing_assistant_text, get_evidence_transcript_path, get_last_assistant_text_from_jsonl,
    get_stop_finalization_clause, set_task_summary_published, test_closing_summary_published,
    test_task_summary_already_published,
};
use crate::task_identity::get_current_user_task_identity;

const STOP_LEDGER_VERSION: i64 = 1;
const STOP_LEDGER_MAX_BYTES: u64 = 2_097_152;
const STOP_LEDGER_MAX_MAP_ENTRIES: usize = 4096;
const STOP_LEDGER_MAX_BLOCKS: i64 = 50;
const STOP_LEDGER_RETENTION_DAYS: i64 = 14;
const STOP_LEDGER_MAX_UNRESOLVED_ROWS: usize = 40;
const LOCK_TIMEOUT_MS: u64 = 500;

/// Validation state of a Stop ledger file on disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StopLedgerReadState {
    Absent,
    Valid,
    Corrupt,
    Unsupported,
}

impl StopLedgerReadState {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Valid => "valid",
            Self::Corrupt => "corrupt",
            Self::Unsupported => "unsupported",
        }
    }
}

/// Typed read result (`Get-StopLedgerState`).
#[derive(Debug, Clone)]
pub struct StopLedgerState {
    pub doc: Value,
    pub state: StopLedgerReadState,
}

/// Chain and entry keys for a single gate (`Get-StopLedgerKeys`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct StopLedgerKeys {
    pub chain_key: String,
    pub entry_key: String,
}

/// Admission decision returned by [`invoke_stop_admission`] and [`register_stop_block_ledger`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct StopAdmissionDecision {
    pub admitted: bool,
    pub reason: String,
    pub degraded: bool,
}

/// Unresolved finding history row returned by [`get_stop_unresolved_history`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct StopUnresolvedRow {
    pub hook: String,
    pub reason: String,
    pub last_utc: String,
    pub session: String,
}

/// Canonical per-project short hash key (`Get-StopProjectKey`).
pub fn get_stop_project_key(project_root: &str) -> String {
    if project_root.trim().is_empty() {
        return short_hash("");
    }
    if !cfg!(windows) {
        let full = std::path::absolute(project_root)
            .map(|path| lexical_clean_path(&path))
            .unwrap_or_else(|_| PathBuf::from(project_root));
        return normalized_project_key(&full.to_string_lossy());
    }
    let replaced = project_root.replace('/', "\\");
    let mut norm = replaced.clone();
    if let Ok(abs) = std::path::absolute(&replaced) {
        let cleaned = lexical_clean_path(&abs);
        let s = cleaned.to_string_lossy();
        if !s.trim().is_empty() {
            norm = s.into_owned();
        }
    }
    let mut trimmed = norm.trim_end_matches('\\').to_owned();
    if trimmed.len() >= 2 && trimmed.ends_with(':') {
        trimmed.push('\\');
    }
    if trimmed.is_empty() {
        trimmed = norm;
    }
    short_hash(&trimmed.to_lowercase())
}

/// Project key for local hook markers, preserving their Windows filenames.
pub fn get_local_project_key(project_root: &str) -> String {
    if cfg!(windows) {
        normalized_project_key(project_root)
    } else {
        get_stop_project_key(project_root)
    }
}

/// Preserves the ASCII-folded marker filenames used by older Windows hooks.
pub fn get_ascii_folded_local_project_key(project_root: &str) -> String {
    if cfg!(windows) {
        short_hash(&project_root.to_ascii_lowercase())
    } else {
        get_stop_project_key(project_root)
    }
}

fn lexical_clean_path(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// State file path for a project's Stop ledger (`Get-StopLedgerPath`).
pub fn get_stop_ledger_path(project_root: &str) -> Option<PathBuf> {
    Some(hookmaker_state_dir()?.join(format!(
        "StopLedger-{}.json",
        get_stop_project_key(project_root)
    )))
}

/// Shared continuation block budget (`Get-StopCorrectionBudget`), bounded in `1..=50`, default `6`.
pub fn get_stop_correction_budget() -> i64 {
    if let Ok(raw) = std::env::var("HOOKMAKER_STOP_CORRECTION_BUDGET")
        && let Ok(parsed) = raw.trim().parse::<i64>()
        && (1..=50).contains(&parsed)
    {
        return parsed;
    }
    6
}

/// Agent identity bucket for a Stop or SubagentStop event (`Get-StopAgentKey`).
pub fn get_stop_agent_key(hook_input: &Value) -> String {
    for field_name in ["agent_transcript_path", "agent_id"] {
        let value = ps_field_str(Some(hook_input), field_name);
        if !value.trim().is_empty() {
            return format!("a:{}", short_hash(&value.to_lowercase()));
        }
    }
    if ps_field_str(Some(hook_input), "hook_event_name") == "SubagentStop" {
        return "a:subagent-unidentified".to_owned();
    }
    "main".to_owned()
}

/// Resolves the task/event identity (`Get-StopEventId`).
pub fn get_stop_event_id(hook_input: &Value) -> String {
    let identity = get_current_user_task_identity(hook_input);
    if !identity.degraded && !identity.task_id.trim().is_empty() {
        return format!("t:{}", identity.task_id);
    }
    let scope = format!(
        "{}|{}|{}",
        current_client_label(),
        ps_field_str(Some(hook_input), "session_id"),
        get_stop_agent_key(hook_input)
    );
    format!("unknown:{}", short_hash(&scope))
}

/// Probes whether the ledger path and parent directory are actually writable (`Test-StopLedgerWritable`).
pub fn test_stop_ledger_writable(path: &Path) -> bool {
    let Some(dir) = path.parent() else {
        return false;
    };
    if dir.as_os_str().is_empty() {
        return false;
    }
    if !dir.is_dir() {
        let _ = fs::create_dir_all(dir);
        if !dir.is_dir() {
            return false;
        }
    }
    if path.is_dir() {
        return false;
    }
    let probe_path = append_extension(path, &format!(".{}.probe", Uuid::new_v4().simple()));
    if write_utf8_no_bom(&probe_path, "x").is_err() {
        return false;
    }
    let _ = fs::remove_file(&probe_path);
    true
}

/// Constructs an empty v1 Stop ledger document (`New-StopLedgerDocument`).
pub fn new_stop_ledger_document() -> Value {
    json!({
        "version": STOP_LEDGER_VERSION,
        "chains": {},
        "entries": {},
        "unresolved": {},
    })
}

/// Reads and validates a Stop ledger document with explicit state classification (`Get-StopLedgerState`).
pub fn get_stop_ledger_state(path: &Path) -> StopLedgerState {
    match validate_stop_ledger_file(path) {
        Ok(doc) => StopLedgerState {
            doc,
            state: StopLedgerReadState::Valid,
        },
        Err(state) => StopLedgerState {
            doc: new_stop_ledger_document(),
            state,
        },
    }
}

fn validate_stop_ledger_file(path: &Path) -> Result<Value, StopLedgerReadState> {
    if path.is_dir() {
        return Err(StopLedgerReadState::Corrupt);
    }
    if !path.is_file() {
        return Err(StopLedgerReadState::Absent);
    }
    let meta = fs::metadata(path).map_err(|_| StopLedgerReadState::Corrupt)?;
    if meta.len() > STOP_LEDGER_MAX_BYTES {
        return Err(StopLedgerReadState::Corrupt);
    }
    let raw = fs::read_to_string(path).map_err(|_| StopLedgerReadState::Corrupt)?;
    let raw = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
    let parsed: Value = serde_json::from_str(raw).map_err(|_| StopLedgerReadState::Corrupt)?;
    let obj = parsed.as_object().ok_or(StopLedgerReadState::Corrupt)?;
    let version_val = obj.get("version").ok_or(StopLedgerReadState::Corrupt)?;

    for field_name in ["entries", "chains", "unresolved"] {
        let map = obj
            .get(field_name)
            .and_then(Value::as_object)
            .ok_or(StopLedgerReadState::Corrupt)?;
        if map.len() > STOP_LEDGER_MAX_MAP_ENTRIES {
            return Err(StopLedgerReadState::Corrupt);
        }
    }
    if let Some(chains) = obj.get("chains").and_then(Value::as_object) {
        for chain in chains.values() {
            let id = ps_field_str(Some(chain), "id");
            let blocks = ps_field_str(Some(chain), "blocks")
                .parse::<i64>()
                .map_err(|_| StopLedgerReadState::Corrupt)?;
            if id.trim().is_empty() || !(0..=STOP_LEDGER_MAX_BLOCKS).contains(&blocks) {
                return Err(StopLedgerReadState::Corrupt);
            }
        }
    }
    let version = parse_version_int(version_val).ok_or(StopLedgerReadState::Corrupt)?;
    if version != STOP_LEDGER_VERSION {
        return Err(StopLedgerReadState::Unsupported);
    }
    Ok(parsed)
}

fn parse_version_int(val: &Value) -> Option<i64> {
    match val {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse::<i64>().ok(),
        _ => None,
    }
}

/// Lock-free ledger read returning an empty document on absent/corrupt/unsupported (`Read-StopLedger`).
pub fn read_stop_ledger(path: &Path) -> Value {
    get_stop_ledger_state(path).doc
}

/// Atomically publishes a staged ledger file (`Publish-StopLedgerFile`).
pub fn publish_stop_ledger_file(temp_path: &Path, path: &Path) -> Result<(), String> {
    fs::rename(temp_path, path).map_err(|e| format!("Failed to publish stop ledger: {e}"))
}

/// Retires sessions silent for more than 14 days (`Remove-RetiredStopChains`).
pub fn remove_retired_stop_chains(ledger: &mut Value, current_session: &str) -> Result<(), String> {
    let Some(obj) = ledger.as_object_mut() else {
        return Err("The property 'chains' cannot be found on this object. Verify that the property exists.".to_owned());
    };
    if !obj.contains_key("chains") {
        return Err("The property 'chains' cannot be found on this object. Verify that the property exists.".to_owned());
    }

    let mut last_seen: HashMap<String, Utc> = HashMap::new();
    for map_name in ["chains", "entries", "unresolved"] {
        let ts_field = match map_name {
            "chains" => "eventUtc",
            "entries" => "blockedUtc",
            _ => "lastUtc",
        };
        if let Some(map) = obj.get(map_name).and_then(Value::as_object) {
            for (key, value) in map {
                let session = entry_session(key, value);
                let dt = field(Some(value), ts_field)
                    .and_then(Value::as_str)
                    .and_then(|s| Utc::parse_from_rfc3339(s).ok())
                    .unwrap_or(Utc::MAX);
                last_seen
                    .entry(session)
                    .and_modify(|existing| {
                        if dt > *existing {
                            *existing = dt;
                        }
                    })
                    .or_insert(dt);
            }
        }
    }

    let cutoff = Utc::now() - Duration::from_hours(24 * STOP_LEDGER_RETENTION_DAYS);
    let retired: BTreeSet<String> = last_seen
        .into_iter()
        .filter(|(session, ts)| session != current_session && *ts < cutoff)
        .map(|(session, _)| session)
        .collect();
    if retired.is_empty() {
        return Ok(());
    }

    for map_name in ["chains", "entries", "unresolved"] {
        if let Some(map) = obj.get_mut(map_name).and_then(Value::as_object_mut) {
            map.retain(|key, value| !retired.contains(&entry_session(key, value)));
        }
    }
    Ok(())
}

fn entry_session(key: &str, value: &Value) -> String {
    let explicit = ps_field_str(Some(value), "session");
    if !explicit.is_empty() {
        return explicit;
    }
    key.split('|').nth(1).unwrap_or_default().to_owned()
}

pub(crate) struct LedgerUpdateOutcome<T> {
    pub ok: bool,
    pub state: String,
    pub result: Option<T>,
}

impl<T> LedgerUpdateOutcome<T> {
    fn failed(state: &str) -> Self {
        Self {
            ok: false,
            state: state.to_owned(),
            result: None,
        }
    }
}

pub(crate) fn invoke_stop_ledger_update<T, F>(
    path: &Path,
    current_session: &str,
    mutate: F,
) -> LedgerUpdateOutcome<T>
where
    F: FnOnce(&mut Value) -> Result<T, String>,
{
    if !test_stop_ledger_writable(path) {
        return LedgerUpdateOutcome::failed("persistence-failed");
    }

    let _lock = match acquire_file_lock(path, LOCK_TIMEOUT_MS) {
        Ok(guard) => guard,
        Err(err) if err.starts_with("timed out acquiring lock") => {
            return LedgerUpdateOutcome::failed("busy");
        }
        Err(_) => return LedgerUpdateOutcome::failed("persistence-failed"),
    };

    let state = get_stop_ledger_state(path);
    match state.state {
        StopLedgerReadState::Absent | StopLedgerReadState::Valid => {}
        other => return LedgerUpdateOutcome::failed(&format!("ledger-{}", other.as_str())),
    }

    let mut ledger = state.doc;
    let Ok(result) = mutate(&mut ledger) else {
        return LedgerUpdateOutcome::failed("persistence-failed");
    };
    if remove_retired_stop_chains(&mut ledger, current_session).is_err() {
        return LedgerUpdateOutcome::failed("persistence-failed");
    }
    let Ok(json_text) = serde_json::to_string_pretty(&ledger) else {
        return LedgerUpdateOutcome::failed("persistence-failed");
    };

    let tmp_path = append_extension(
        path,
        &format!(".{}.tmp", &Uuid::new_v4().simple().to_string()[..8]),
    );
    if write_utf8_no_bom(&tmp_path, &json_text).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return LedgerUpdateOutcome::failed("persistence-failed");
    }
    if get_stop_ledger_state(&tmp_path).state != StopLedgerReadState::Valid {
        let _ = fs::remove_file(&tmp_path);
        return LedgerUpdateOutcome::failed("mutation-invalid-or-capacity");
    }
    if publish_stop_ledger_file(&tmp_path, path).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return LedgerUpdateOutcome::failed("persistence-failed");
    }

    LedgerUpdateOutcome {
        ok: true,
        state: "ok".to_owned(),
        result: Some(result),
    }
}

/// Resolves or rotates a continuation chain (`Resolve-StopChain`).
pub fn resolve_stop_chain(
    ledger: &mut Value,
    chain_key: &str,
    _is_continuation: bool,
    event_id: &str,
) -> Result<Value, String> {
    let Some(chains) = ledger
        .as_object_mut()
        .and_then(|o| o.get_mut("chains"))
        .and_then(Value::as_object_mut)
    else {
        return Err("The property 'chains' cannot be found on this object. Verify that the property exists.".to_owned());
    };

    if let Some(existing) = chains.get(chain_key) {
        let id = ps_field_str(Some(existing), "id");
        let existing_event = ps_field_str(Some(existing), "event");
        if !id.trim().is_empty() && (existing_event == event_id || event_id.starts_with("unknown:"))
        {
            return Ok(existing.clone());
        }
    }

    let now = utc_now_iso();
    let fresh = json!({
        "id": Uuid::new_v4().simple().to_string(),
        "blocks": 0,
        "event": event_id,
        "eventUtc": now,
        "startedUtc": now,
    });
    chains.insert(chain_key.to_owned(), fresh.clone());
    Ok(fresh)
}

/// Computes `ChainKey` and `EntryKey` (`Get-StopLedgerKeys`).
pub fn get_stop_ledger_keys(hook_input: &Value, hook_name: &str) -> StopLedgerKeys {
    let session = ps_field_str(Some(hook_input), "session_id");
    let agent = get_stop_agent_key(hook_input);
    let client = current_client_label();
    let chain_key = format!("{client}|{session}|{agent}");
    let safe_name: String = hook_name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    StopLedgerKeys {
        entry_key: format!("{chain_key}|{safe_name}"),
        chain_key,
    }
}

/// Lock-free stand-down hint (`Test-StopStandDownLedger`).
pub fn test_stop_stand_down_ledger(
    hook_input: &Value,
    hook_name: &str,
    is_continuation: bool,
) -> bool {
    if hook_input.get("hookmaker_identity_error").is_some()
        || ps_field_str(Some(hook_input), "session_id")
            .trim()
            .is_empty()
    {
        return false;
    }
    if !is_continuation || get_stop_event_id(hook_input).starts_with("t:") {
        return false;
    }
    let Some(path) = get_stop_ledger_path(&ps_field_str(Some(hook_input), "cwd")) else {
        return true;
    };
    if path.is_dir()
        || path.parent().is_some_and(|d| {
            d.is_dir() && fs::metadata(d).is_ok_and(|m| m.permissions().readonly())
        })
    {
        return true;
    }
    if !path.is_file() && !test_stop_ledger_writable(&path) {
        return true;
    }
    let ledger = read_stop_ledger(&path);
    let keys = get_stop_ledger_keys(hook_input, hook_name);
    let Some(chain) = ledger.get("chains").and_then(|c| c.get(&keys.chain_key)) else {
        return false;
    };
    let blocks = ps_field_str(Some(chain), "blocks")
        .parse::<i64>()
        .unwrap_or(0);
    if blocks >= get_stop_correction_budget() {
        return true;
    }
    let Some(entry) = ledger.get("entries").and_then(|e| e.get(&keys.entry_key)) else {
        return false;
    };
    ps_field_str(Some(entry), "chain") == ps_field_str(Some(chain), "id")
}

/// Atomically admits or refuses a continuation block (`Invoke-StopAdmission`).
pub fn invoke_stop_admission(
    hook_input: &Value,
    hook_name: &str,
    is_continuation: bool,
    finding_fingerprint: &str,
) -> StopAdmissionDecision {
    if hook_input.get("hookmaker_identity_error").is_some()
        || ps_field_str(Some(hook_input), "session_id")
            .trim()
            .is_empty()
    {
        return StopAdmissionDecision {
            admitted: false,
            degraded: true,
            reason: "identity-unavailable".to_owned(),
        };
    }
    let keys = get_stop_ledger_keys(hook_input, hook_name);
    let Some(path) = get_stop_ledger_path(&ps_field_str(Some(hook_input), "cwd")) else {
        return StopAdmissionDecision {
            admitted: false,
            reason: "persistence-failed".to_owned(),
            degraded: true,
        };
    };
    let event_id = get_stop_event_id(hook_input);
    let session = ps_field_str(Some(hook_input), "session_id");

    let outcome = invoke_stop_ledger_update(&path, &session, |ledger| {
        let mut chain = resolve_stop_chain(ledger, &keys.chain_key, is_continuation, &event_id)?;
        let chain_id = ps_field_str(Some(&chain), "id");
        let existing_entry = ledger
            .get("entries")
            .and_then(|e| e.get(&keys.entry_key))
            .cloned();

        if let Some(entry) = existing_entry
            && ps_field_str(Some(&entry), "chain") == chain_id
            && !event_id.is_empty()
            && ps_field_str(Some(&entry), "event") == event_id
        {
            let recorded_finding = ps_field_str(Some(&entry), "finding");
            if finding_fingerprint.is_empty()
                || recorded_finding.is_empty()
                || recorded_finding == finding_fingerprint
            {
                return Ok((false, "already-claimed".to_owned()));
            }
        }

        let blocks = ps_field_str(Some(&chain), "blocks")
            .parse::<i64>()
            .unwrap_or(0);
        if blocks >= get_stop_correction_budget() {
            insert_ledger_map_entry(
                ledger,
                "unresolved",
                &keys.entry_key,
                json!({
                    "hook": hook_name,
                    "chain": chain_id,
                    "session": session,
                    "reason": "budget-spent",
                    "lastUtc": utc_now_iso(),
                }),
            );
            return Ok((false, "budget-spent".to_owned()));
        }

        if let Some(chain_obj) = chain.as_object_mut() {
            chain_obj.insert("blocks".to_owned(), json!(blocks + 1));
        }
        insert_ledger_map_entry(ledger, "chains", &keys.chain_key, chain);
        let now = utc_now_iso();
        insert_ledger_map_entry(
            ledger,
            "entries",
            &keys.entry_key,
            json!({
                "chain": chain_id,
                "hook": hook_name,
                "event": event_id,
                "finding": finding_fingerprint,
                "blockedUtc": now,
            }),
        );
        insert_ledger_map_entry(
            ledger,
            "unresolved",
            &keys.entry_key,
            json!({
                "hook": hook_name,
                "chain": chain_id,
                "session": session,
                "reason": "blocked",
                "lastUtc": utc_now_iso(),
            }),
        );
        Ok((true, "admitted".to_owned()))
    });

    if !outcome.ok {
        return StopAdmissionDecision {
            admitted: false,
            reason: outcome.state,
            degraded: true,
        };
    }
    match outcome.result {
        Some((admitted, reason)) => StopAdmissionDecision {
            admitted,
            reason,
            degraded: false,
        },
        None => StopAdmissionDecision {
            admitted: false,
            reason: "unknown".to_owned(),
            degraded: true,
        },
    }
}

pub(crate) fn insert_ledger_map_entry(ledger: &mut Value, map_name: &str, key: &str, value: Value) {
    if let Some(root) = ledger.as_object_mut() {
        let entry = root
            .entry(map_name.to_owned())
            .or_insert_with(|| Value::Object(Map::new()));
        if let Some(map) = entry.as_object_mut() {
            map.insert(key.to_owned(), value);
        }
    }
}

/// Alias for [`invoke_stop_admission`] (`Register-StopBlockLedger`).
pub fn register_stop_block_ledger(
    hook_input: &Value,
    hook_name: &str,
    is_continuation: bool,
    finding_fingerprint: &str,
) -> StopAdmissionDecision {
    invoke_stop_admission(hook_input, hook_name, is_continuation, finding_fingerprint)
}

/// Returns up to 40 recorded unresolved rows (`Get-StopUnresolvedHistory`), filtered by session first.
pub fn get_stop_unresolved_history(project_root: &str, session_id: &str) -> Vec<StopUnresolvedRow> {
    let Some(path) = get_stop_ledger_path(project_root) else {
        return Vec::new();
    };
    if !path.is_file() {
        return Vec::new();
    }
    let ledger = read_stop_ledger(&path);
    let Some(unresolved) = ledger.get("unresolved").and_then(Value::as_object) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for value in unresolved.values() {
        if value.is_null() {
            continue;
        }
        let row_session = ps_field_str(Some(value), "session");
        if !session_id.trim().is_empty() && row_session != session_id {
            continue;
        }
        out.push(StopUnresolvedRow {
            hook: ps_field_str(Some(value), "hook"),
            reason: ps_field_str(Some(value), "reason"),
            last_utc: ps_field_str(Some(value), "lastUtc"),
            session: row_session,
        });
        if out.len() >= STOP_LEDGER_MAX_UNRESOLVED_ROWS {
            break;
        }
    }
    out
}

/// Returns sorted unique gate names that blocked in `session_id` (`Get-StopSessionGateHistory`).
pub fn get_stop_session_gate_history(project_root: &str, session_id: &str) -> Vec<String> {
    if session_id.trim().is_empty() {
        return Vec::new();
    }
    let mut names = BTreeSet::new();
    for row in get_stop_unresolved_history(project_root, session_id) {
        if !row.hook.trim().is_empty() {
            names.insert(row.hook);
        }
    }
    names.into_iter().collect()
}

/// Builds the scoped suppression identity string (`Get-StopSuppressionIdentity`).
pub fn get_stop_suppression_identity(hook_input: &Value) -> String {
    format!(
        "{}|{}|{}|{}",
        current_client_label(),
        ps_field_str(Some(hook_input), "session_id"),
        get_stop_agent_key(hook_input),
        get_stop_event_id(hook_input)
    )
}

#[cfg(test)]
#[path = "../tests/coverage_cases/stop_ledger.rs"]
mod coverage_stop_ledger_tests;
