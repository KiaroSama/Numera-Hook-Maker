//! Originating user-task identity (`hooks/_taskidentity.ps1`).
//!
//! User-task identity is scoped by project, client, and session and minted once at
//! `UserPromptSubmit`. Refusal continuations register opaque receipts so replayed
//! correction prompts preserve the originating task identity instead of refunding budget.

use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

use nhm_core::hash::{sha256_hex, short_hash};
use nhm_core::json_io::acquire_file_lock;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::client::{ClientId, get_hook_client_id};
use crate::delivery::{
    append_extension, hookmaker_state_dir, ps_field_str, utc_now_iso, write_utf8_no_bom,
};
use crate::stop_ledger::get_stop_project_key;

const TASK_IDENTITY_SCHEMA: i64 = 2;
const TASK_IDENTITY_MAX_BLOCK_FINGERPRINTS: usize = 16;
const TASK_IDENTITY_MAX_ARRAY_LEN: usize = 32;
const TASK_IDENTITY_MAX_ELEMENT_LEN: usize = 256;
const TASK_IDENTITY_MAX_BYTES: u64 = 65_536;
const LOCK_TIMEOUT_MS: u64 = 2000;

/// Scoped target path for a session's durable task identity record (`Get-TaskScope`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TaskScope {
    pub session: String,
    pub client: String,
    pub path: String,
}

/// Persisted v2 task identity record stored in `TaskIdentity-*.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TaskIdentityRecord {
    pub schema: i64,
    pub session_id: String,
    pub client: String,
    pub task_id: String,
    #[serde(default)]
    pub started_utc: String,
    pub dispatch_id: String,
    pub prompt_fingerprint: String,
    pub phase: String,
    pub block_fingerprints: Vec<String>,
    pub turn_ids: Vec<String>,
}

/// Result of querying the active user task identity (`Get-CurrentUserTaskIdentity`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct UserTaskIdentity {
    pub task_id: String,
    pub degraded: bool,
}

/// Result of registering a continuation receipt (`Register-TaskContinuation`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TaskContinuationOutcome {
    pub ok: bool,
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum RecordState {
    Absent,
    Valid(Box<TaskIdentityRecord>),
    Unsupported,
    Corrupt,
}

impl RecordState {
    fn label(&self) -> &'static str {
        match self {
            Self::Absent => "absent",
            Self::Valid(_) => "valid",
            Self::Unsupported => "unsupported",
            Self::Corrupt => "corrupt",
        }
    }
}

fn get_task_identity_path(project_root: &str, session_id: &str, client: &str) -> Option<PathBuf> {
    let mut stem = format!("TaskIdentity-{}", get_stop_project_key(project_root));
    if !session_id.is_empty() && !client.is_empty() {
        stem.push('-');
        stem.push_str(&short_hash(&format!("{client}|{session_id}")));
    }
    Some(hookmaker_state_dir()?.join(format!("{stem}.json")))
}

/// Computes the prompt fingerprint (`Get-TaskPromptFingerprint`).
pub fn get_task_prompt_fingerprint(prompt: &str) -> String {
    let text = prompt.trim_end_matches(&['\r', '\n'][..]);
    if text.trim().is_empty() {
        return String::new();
    }
    sha256_hex(text.as_bytes())
}

/// Resolves the project/client/session task-identity scope (`Get-TaskScope`).
pub fn get_task_scope(hook_input: Option<&Value>) -> Option<TaskScope> {
    let session = ps_field_str(hook_input, "session_id");
    let client = get_hook_client_id()?;
    let root = ps_field_str(hook_input, "cwd");
    if session.trim().is_empty() || root.trim().is_empty() {
        return None;
    }
    let path = get_task_identity_path(&root, &session, client.as_str())?;
    Some(TaskScope {
        session,
        client: client.as_str().to_owned(),
        path: path.to_string_lossy().into_owned(),
    })
}

fn get_task_identity_state(path: &Path) -> RecordState {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return RecordState::Absent,
        Err(_) => return RecordState::Corrupt,
    };
    if crate::scope::is_reparse_metadata(&meta)
        || !meta.is_file()
        || meta.len() > TASK_IDENTITY_MAX_BYTES
    {
        return RecordState::Corrupt;
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return RecordState::Corrupt;
    };
    let raw = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
    if raw.trim().is_empty() {
        return RecordState::Corrupt;
    }
    let Ok(doc) = serde_json::from_str::<Value>(raw) else {
        return RecordState::Corrupt;
    };
    let Some(obj) = doc.as_object() else {
        return RecordState::Corrupt;
    };
    let Some(version) = obj.get("schema").and_then(Value::as_i64) else {
        return RecordState::Corrupt;
    };
    if version != TASK_IDENTITY_SCHEMA {
        return RecordState::Unsupported;
    }
    for required in [
        "sessionId",
        "client",
        "taskId",
        "promptFingerprint",
        "dispatchId",
        "phase",
        "blockFingerprints",
        "turnIds",
    ] {
        if !obj.contains_key(required) {
            return RecordState::Corrupt;
        }
    }
    let Ok(record) = serde_json::from_value::<TaskIdentityRecord>(doc) else {
        return RecordState::Corrupt;
    };
    if record.session_id.trim().is_empty() || record.task_id.trim().is_empty() {
        return RecordState::Corrupt;
    }
    if ClientId::from_str(&record.client).is_err()
        || !matches!(record.phase.as_str(), "working" | "stopped")
    {
        return RecordState::Corrupt;
    }
    for list in [&record.block_fingerprints, &record.turn_ids] {
        if list.len() > TASK_IDENTITY_MAX_ARRAY_LEN
            || list.iter().any(|v| v.len() > TASK_IDENTITY_MAX_ELEMENT_LEN)
        {
            return RecordState::Corrupt;
        }
    }
    RecordState::Valid(Box::new(record))
}

/// Reads and validates a persisted task identity record (`Read-TaskIdentityRecord`).
pub fn read_task_identity_record(path: &Path) -> Option<TaskIdentityRecord> {
    match get_task_identity_state(path) {
        RecordState::Valid(record) => Some(*record),
        _ => None,
    }
}

struct UpdateOutcome {
    ok: bool,
    state: String,
}

fn invoke_task_identity_update<F>(hook_input: &Value, mutate: F) -> UpdateOutcome
where
    F: FnOnce(Option<TaskIdentityRecord>, &TaskScope) -> Result<Option<TaskIdentityRecord>, String>,
{
    let Some(scope) = get_task_scope(Some(hook_input)) else {
        return UpdateOutcome {
            ok: false,
            state: "identity-unavailable".to_owned(),
        };
    };
    let scope_path = PathBuf::from(&scope.path);
    let Ok(_lock) = acquire_file_lock(&scope_path, LOCK_TIMEOUT_MS) else {
        return UpdateOutcome {
            ok: false,
            state: "persistence-failed".to_owned(),
        };
    };

    let existing = match get_task_identity_state(&scope_path) {
        RecordState::Absent => None,
        RecordState::Valid(record) => Some(*record),
        other => {
            return UpdateOutcome {
                ok: false,
                state: other.label().to_owned(),
            };
        }
    };

    if let Some(ref rec) = existing
        && (rec.session_id != scope.session || rec.client != scope.client)
    {
        return UpdateOutcome {
            ok: false,
            state: "persistence-failed".to_owned(),
        };
    }

    let before = existing
        .as_ref()
        .and_then(|rec| serde_json::to_string(rec).ok())
        .unwrap_or_default();

    let updated = match mutate(existing, &scope) {
        Ok(Some(rec)) => rec,
        Ok(None) => {
            return UpdateOutcome {
                ok: true,
                state: "unchanged".to_owned(),
            };
        }
        Err(msg) => {
            let failure = if msg.starts_with("task-") && msg.ends_with("-capacity") {
                "capacity"
            } else {
                "persistence-failed"
            };
            return UpdateOutcome {
                ok: false,
                state: failure.to_owned(),
            };
        }
    };

    let Ok(after) = serde_json::to_string(&updated) else {
        return UpdateOutcome {
            ok: false,
            state: "persistence-failed".to_owned(),
        };
    };

    if before != after {
        let temp_path = append_extension(&scope_path, &format!(".{}.tmp", Uuid::new_v4().simple()));
        if write_utf8_no_bom(&temp_path, &after).is_err() {
            let _ = fs::remove_file(&temp_path);
            return UpdateOutcome {
                ok: false,
                state: "persistence-failed".to_owned(),
            };
        }
        if !matches!(get_task_identity_state(&temp_path), RecordState::Valid(_)) {
            let _ = fs::remove_file(&temp_path);
            return UpdateOutcome {
                ok: false,
                state: "mutation-invalid-or-capacity".to_owned(),
            };
        }
        if fs::rename(&temp_path, &scope_path).is_err() {
            let _ = fs::remove_file(&temp_path);
            return UpdateOutcome {
                ok: false,
                state: "persistence-failed".to_owned(),
            };
        }
    }

    UpdateOutcome {
        ok: true,
        state: "valid".to_owned(),
    }
}

/// Returns the current originating user-task identity (`Get-CurrentUserTaskIdentity`).
pub fn get_current_user_task_identity(hook_input: &Value) -> UserTaskIdentity {
    let unknown = UserTaskIdentity {
        task_id: String::new(),
        degraded: true,
    };
    if hook_input.get("hookmaker_identity_error").is_some() {
        return unknown;
    }
    let Some(scope) = get_task_scope(Some(hook_input)) else {
        return unknown;
    };
    let Some(record) = read_task_identity_record(Path::new(&scope.path)) else {
        return unknown;
    };
    if record.session_id != scope.session || record.client != scope.client {
        return unknown;
    }
    let turn = ps_field_str(Some(hook_input), "turn_id");
    if !turn.is_empty() && !record.turn_ids.contains(&turn) {
        return unknown;
    }
    UserTaskIdentity {
        task_id: record.task_id,
        degraded: false,
    }
}

/// Mints or updates the user-task boundary on `UserPromptSubmit` or `Stop`
/// (`Register-UserTaskBoundary`).
pub fn register_user_task_boundary(hook_input: &mut Value) {
    let event = ps_field_str(Some(hook_input), "hook_event_name");
    if !matches!(event.as_str(), "UserPromptSubmit" | "Stop") {
        return;
    }
    if event == "Stop" {
        let Some(scope) = get_task_scope(Some(hook_input)) else {
            return;
        };
        if !Path::new(&scope.path).exists() {
            return;
        }
    }

    let mut prompt = ps_field_str(Some(hook_input), "prompt");
    if prompt.trim().is_empty() {
        prompt = ps_field_str(Some(hook_input), "user_prompt");
    }
    let fingerprint = get_task_prompt_fingerprint(&prompt);
    let turn = ps_field_str(Some(hook_input), "turn_id");
    if turn.len() > TASK_IDENTITY_MAX_ELEMENT_LEN {
        hook_input["hookmaker_identity_error"] = Value::String("invalid-turn".to_owned());
        return;
    }
    if event == "UserPromptSubmit" && fingerprint.is_empty() {
        hook_input["hookmaker_identity_error"] = Value::String("empty-prompt".to_owned());
        return;
    }

    let result = invoke_task_identity_update(hook_input, |record, scope| {
        if event == "Stop" {
            if let Some(mut rec) = record {
                if turn.is_empty() || rec.dispatch_id == turn {
                    rec.phase = "stopped".to_owned();
                }
                return Ok(Some(rec));
            }
            return Ok(None);
        }

        if let Some(mut rec) = record {
            if !turn.is_empty() && rec.turn_ids.contains(&turn) {
                return Ok(Some(rec));
            }
            let receipt_key = extract_correction_token(&prompt)
                .map(|tok| format!("token:{tok}"))
                .unwrap_or_else(|| fingerprint.clone());
            if rec.block_fingerprints.contains(&receipt_key) {
                if !turn.is_empty()
                    && !rec.turn_ids.contains(&turn)
                    && rec.turn_ids.len() >= TASK_IDENTITY_MAX_ARRAY_LEN
                {
                    return Err("task-turn-capacity".to_owned());
                }
                rec.block_fingerprints.retain(|fp| fp != &receipt_key);
                rec.dispatch_id = turn.clone();
                rec.prompt_fingerprint = fingerprint.clone();
                rec.phase = "working".to_owned();
                if !turn.is_empty() && !rec.turn_ids.contains(&turn) {
                    rec.turn_ids.push(turn.clone());
                }
                return Ok(Some(rec));
            }
            if turn.is_empty() && rec.phase == "working" && rec.prompt_fingerprint == fingerprint {
                return Ok(Some(rec));
            }
        }

        let turn_ids = if turn.is_empty() {
            Vec::new()
        } else {
            vec![turn.clone()]
        };
        Ok(Some(TaskIdentityRecord {
            schema: TASK_IDENTITY_SCHEMA,
            session_id: scope.session.clone(),
            client: scope.client.clone(),
            task_id: Uuid::new_v4().simple().to_string(),
            started_utc: utc_now_iso(),
            dispatch_id: turn,
            prompt_fingerprint: fingerprint,
            phase: "working".to_owned(),
            block_fingerprints: Vec::new(),
            turn_ids,
        }))
    });

    if !result.ok
        && let Some(map) = hook_input.as_object_mut()
    {
        map.insert(
            "hookmaker_identity_error".to_owned(),
            Value::String(result.state),
        );
    }
}

fn extract_correction_token(prompt: &str) -> Option<String> {
    let re = Regex::new(r"^\[HOOKMAKER-CORRECTION:([a-f0-9]{32})\](?:\r?\n|$)").ok()?;
    let caps = re.captures(prompt)?;
    caps.get(1).map(|m| m.as_str().to_owned())
}

/// Registers an opaque continuation receipt on the active task (`Register-TaskContinuation`).
pub fn register_task_continuation(
    hook_input: &Value,
    reason: &str,
    add_header: bool,
) -> TaskContinuationOutcome {
    let mut text = reason.to_owned();
    let mut fingerprint = get_task_prompt_fingerprint(reason);
    if add_header && !fingerprint.is_empty() {
        let token = Uuid::new_v4().simple().to_string();
        fingerprint = format!("token:{token}");
        text = format!("[HOOKMAKER-CORRECTION:{token}]\n{reason}");
    }
    let identity = get_current_user_task_identity(hook_input);
    if fingerprint.is_empty() || identity.degraded {
        return TaskContinuationOutcome {
            ok: false,
            state: "identity-unavailable".to_owned(),
            text: None,
        };
    }

    let result = invoke_task_identity_update(hook_input, |record, _scope| {
        let Some(mut rec) = record else {
            return Err("task changed before continuation registration".to_owned());
        };
        if rec.task_id != identity.task_id {
            return Err("task changed before continuation registration".to_owned());
        }
        if !rec.block_fingerprints.contains(&fingerprint) {
            if rec.block_fingerprints.len() >= TASK_IDENTITY_MAX_BLOCK_FINGERPRINTS {
                return Err("task-receipt-capacity".to_owned());
            }
            rec.block_fingerprints.push(fingerprint.clone());
        }
        Ok(Some(rec))
    });

    TaskContinuationOutcome {
        ok: result.ok,
        state: result.state,
        text: Some(text),
    }
}

pub(crate) fn retire_task_continuation(input: &Value, correction: &str) {
    let Some(token) = extract_correction_token(correction) else {
        return;
    };
    let key = format!("token:{token}");
    let identity = get_current_user_task_identity(input);
    if identity.degraded {
        return;
    }
    let _ = invoke_task_identity_update(input, |record, _| {
        let Some(mut record) = record else {
            return Ok(None);
        };
        if record.task_id == identity.task_id {
            record
                .block_fingerprints
                .retain(|fingerprint| fingerprint != &key);
        }
        Ok(Some(record))
    });
}

/// Legacy continuation fingerprint registration without prepending a header (`Add-TaskBlockFingerprint`).
pub fn add_task_block_fingerprint(hook_input: &Value, reason: &str) {
    let _ = register_task_continuation(hook_input, reason, false);
}

#[cfg(test)]
#[path = "../tests/coverage_cases/task_identity.rs"]
mod coverage_task_identity_tests;
