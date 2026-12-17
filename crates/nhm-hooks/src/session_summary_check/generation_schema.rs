//! Generation schema validation and readiness helpers (`_generation.ps1`).

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use chrono::DateTime;
use nhm_core::hash::short_hash;
use nhm_protocol::client::get_hook_client_id;
use nhm_protocol::stop_ledger::{get_stop_agent_key, get_stop_project_key};
use nhm_protocol::task_identity::get_current_user_task_identity;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::common::hookmaker_state_dir;

pub const GENERATION_SCHEMA: i64 = 1;
pub const GENERATION_MAX_ENTRIES: usize = 32;
pub const GENERATION_MAX_TOMBSTONES: usize = 64;
pub const MAX_GENERATION_BYTES: u64 = 262_144;

static RE_TASK_ID: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._-]{1,128}$").ok());
static RE_GATE_NAME: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9-]{1,64}$").ok());
static RE_OBJECTION_NAME: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._:-]{1,128}$").ok());

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GenerationScope {
    pub session: String,
    pub client: String,
    pub root: String,
    pub actor: String,
    pub path: PathBuf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GenerationIdentity {
    pub scope: GenerationScope,
    pub task_id: String,
    pub actor: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GenerationReadiness {
    pub ready: bool,
    pub missing: Vec<String>,
    pub evidence: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct PublicationOutcome {
    pub published: bool,
    pub already_published: bool,
    pub failure: String,
    pub revalidated: bool,
}

pub enum DocState {
    Absent,
    Valid(Value),
    Unsupported,
    Corrupt,
}

pub(super) fn str_field(obj: &Value, key: &str) -> String {
    obj.get(key)
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned()
}

pub(super) fn is_live_state(state: &str) -> bool {
    matches!(state, "working" | "validating" | "ready")
}

pub(super) fn is_terminal_state(state: &str) -> bool {
    matches!(state, "finalized" | "unverified")
}

/// Port of `Get-GenerationPath`.
pub fn get_generation_path(project_root: &str, session_id: &str, client: &str) -> Option<PathBuf> {
    let mut stem = format!("Generation-{}", get_stop_project_key(project_root));
    if !session_id.is_empty() && !client.is_empty() {
        stem.push('-');
        stem.push_str(&short_hash(&format!("{client}|{session_id}")));
    }
    hookmaker_state_dir().map(|d| d.join(format!("{stem}.json")))
}

/// Port of `Get-GenerationScope`.
pub fn get_generation_scope(hook_input: &Value) -> Option<GenerationScope> {
    let session = str_field(hook_input, "session_id");
    let client = get_hook_client_id()?.as_str().to_owned();
    let root = str_field(hook_input, "cwd");
    if session.trim().is_empty() || root.trim().is_empty() {
        return None;
    }
    let actor = get_stop_agent_key(hook_input);
    let path = get_generation_path(&root, &session, &client)?;
    Some(GenerationScope {
        session,
        client,
        root,
        actor,
        path,
    })
}

/// Port of `Get-GenerationIdentity`.
pub fn get_generation_identity(hook_input: &Value) -> Option<GenerationIdentity> {
    let scope = get_generation_scope(hook_input)?;
    let identity = get_current_user_task_identity(hook_input);
    if identity.degraded || identity.task_id.trim().is_empty() {
        return None;
    }
    Some(GenerationIdentity {
        task_id: identity.task_id,
        actor: scope.actor.clone(),
        scope,
    })
}

/// Port of `Test-GenerationKeyShape`.
pub fn test_generation_key_shape(value: &Value) -> Result<(), String> {
    let Some(obj) = value.as_object() else {
        return Err("generation key shape".to_owned());
    };
    let Some(task_id) = obj.get("taskId").and_then(Value::as_str) else {
        return Err("generation key shape".to_owned());
    };
    let Some(actor) = obj.get("actor").and_then(Value::as_str) else {
        return Err("generation key shape".to_owned());
    };
    if !RE_TASK_ID.as_ref().is_some_and(|re| re.is_match(task_id)) || actor.len() > 256 {
        return Err("generation identity".to_owned());
    }
    Ok(())
}

/// Port of `Test-GenerationTimestamp`.
pub fn test_generation_timestamp(value: &Value) -> Result<(), String> {
    let Some(s) = value.as_str() else {
        return Err("generation timestamp".to_owned());
    };
    if DateTime::parse_from_rfc3339(s).is_err() {
        return Err("generation timestamp".to_owned());
    }
    Ok(())
}

fn test_generation_entry_shape(entry: &Value) -> Result<(), String> {
    let Some(obj) = entry.as_object() else {
        return Err("generation entry shape".to_owned());
    };
    for name in [
        "taskId",
        "actor",
        "state",
        "evidence",
        "verdicts",
        "publication",
        "endedAt",
    ] {
        if !obj.contains_key(name) {
            return Err("missing generation field".to_owned());
        }
    }
    test_generation_key_shape(entry)?;
    let Some(state) = obj.get("state").and_then(Value::as_str) else {
        return Err("generation vocabulary".to_owned());
    };
    if !is_live_state(state) && !is_terminal_state(state) {
        return Err("generation vocabulary".to_owned());
    }
    let Some(evidence) = obj.get("evidence").and_then(Value::as_str) else {
        return Err("generation evidence shape".to_owned());
    };
    if evidence.len() > 4096 {
        return Err("generation evidence shape".to_owned());
    }
    if is_terminal_state(state) {
        test_generation_timestamp(obj.get("endedAt").unwrap_or(&Value::Null))?;
    } else if !matches!(obj.get("endedAt"), None | Some(Value::Null))
        && obj.get("endedAt").and_then(Value::as_str) != Some("")
    {
        return Err("generation terminality".to_owned());
    }
    let Some(verdicts) = obj.get("verdicts").and_then(Value::as_array) else {
        return Err("unbounded generation verdicts".to_owned());
    };
    if verdicts.len() > 64 {
        return Err("unbounded generation verdicts".to_owned());
    }
    let mut seen_gates = HashSet::new();
    for v in verdicts {
        let Some(vobj) = v.as_object() else {
            return Err("generation verdict shape".to_owned());
        };
        for name in ["gate", "affirmative", "at"] {
            if !vobj.contains_key(name) {
                return Err("malformed generation verdict".to_owned());
            }
        }
        let Some(gate) = vobj.get("gate").and_then(Value::as_str) else {
            return Err("generation verdict name".to_owned());
        };
        if !RE_GATE_NAME.as_ref().is_some_and(|re| re.is_match(gate))
            || !seen_gates.insert(gate.to_owned())
        {
            return Err("generation verdict name".to_owned());
        }
        if vobj.get("affirmative").and_then(Value::as_bool).is_none() {
            return Err("generation verdict boolean".to_owned());
        }
        test_generation_timestamp(vobj.get("at").unwrap_or(&Value::Null))?;
    }
    if let Some(pub_val) = obj.get("publication")
        && !pub_val.is_null()
    {
        let Some(pobj) = pub_val.as_object() else {
            return Err("generation publication shape".to_owned());
        };
        for name in ["at", "ready", "failure", "reported"] {
            if !pobj.contains_key(name) {
                return Err("missing publication field".to_owned());
            }
        }
        test_generation_timestamp(pobj.get("at").unwrap_or(&Value::Null))?;
        let Some(ready) = pobj.get("ready").and_then(Value::as_bool) else {
            return Err("generation publication fields".to_owned());
        };
        if pobj.get("reported").and_then(Value::as_bool).is_none() {
            return Err("generation publication fields".to_owned());
        }
        let Some(failure) = pobj.get("failure").and_then(Value::as_str) else {
            return Err("generation publication fields".to_owned());
        };
        if failure.len() > 8192 {
            return Err("generation publication fields".to_owned());
        }
        if (ready && !failure.is_empty()) || (!ready && failure.trim().is_empty()) {
            return Err("generation publication verdict".to_owned());
        }
        if let Some(ff) = pobj.get("firstFailure") {
            let Some(ff_str) = ff.as_str() else {
                return Err("generation first failure".to_owned());
            };
            if ff_str.len() > 8192 {
                return Err("generation first failure".to_owned());
            }
            test_generation_timestamp(pobj.get("verifiedAt").unwrap_or(&Value::Null))?;
        }
    }
    Ok(())
}

pub(super) fn get_generation_document_state(path: &Path) -> DocState {
    if path.is_dir() {
        return DocState::Corrupt;
    }
    if !path.exists() {
        return DocState::Absent;
    }
    let Ok(meta) = fs::metadata(path) else {
        return DocState::Corrupt;
    };
    if meta.len() > MAX_GENERATION_BYTES {
        return DocState::Corrupt;
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return DocState::Corrupt;
    };
    let cleaned = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
    let Ok(doc) = serde_json::from_str::<Value>(cleaned) else {
        return DocState::Corrupt;
    };
    let Some(obj) = doc.as_object() else {
        return DocState::Corrupt;
    };
    let Some(schema) = obj.get("schema").and_then(Value::as_i64) else {
        return DocState::Corrupt;
    };
    if schema != GENERATION_SCHEMA {
        return DocState::Unsupported;
    }
    for name in ["sessionId", "client", "generations", "tombstones"] {
        if !obj.contains_key(name) {
            return DocState::Corrupt;
        }
    }
    let Some(client) = obj.get("client").and_then(Value::as_str) else {
        return DocState::Corrupt;
    };
    if !matches!(client, "claude" | "codex" | "antigravity" | "opencode") {
        return DocState::Corrupt;
    }
    let Some(session_id) = obj.get("sessionId").and_then(Value::as_str) else {
        return DocState::Corrupt;
    };
    if session_id.trim().is_empty() {
        return DocState::Corrupt;
    }
    let Some(generations) = obj.get("generations").and_then(Value::as_array) else {
        return DocState::Corrupt;
    };
    if generations.len() > GENERATION_MAX_ENTRIES {
        return DocState::Corrupt;
    }
    let Some(tombstones) = obj.get("tombstones").and_then(Value::as_array) else {
        return DocState::Corrupt;
    };
    if tombstones.len() > GENERATION_MAX_TOMBSTONES {
        return DocState::Corrupt;
    }

    let mut identities = HashSet::new();
    for entry in generations {
        if test_generation_entry_shape(entry).is_err() {
            return DocState::Corrupt;
        }
        if !identities.insert((str_field(entry, "taskId"), str_field(entry, "actor"))) {
            return DocState::Corrupt;
        }
    }
    for stone in tombstones {
        if !stone.is_object()
            || test_generation_key_shape(stone).is_err()
            || test_generation_timestamp(stone.get("endedAt").unwrap_or(&Value::Null)).is_err()
            || !identities.insert((str_field(stone, "taskId"), str_field(stone, "actor")))
        {
            return DocState::Corrupt;
        }
    }
    DocState::Valid(doc)
}

pub(super) fn new_generation_document(scope: &GenerationScope) -> Value {
    json!({
        "schema": GENERATION_SCHEMA,
        "sessionId": scope.session,
        "client": scope.client,
        "generations": [],
        "tombstones": []
    })
}

/// Port of `Get-GenerationReadiness`.
pub fn get_generation_readiness(
    entry: Option<&Value>,
    objections: &[String],
    evidence: &str,
) -> GenerationReadiness {
    let Some(e) = entry else {
        return GenerationReadiness {
            ready: false,
            missing: vec!["generation-unknown".to_owned()],
            evidence: String::new(),
        };
    };
    let mut missing = BTreeSet::new();
    let state = str_field(e, "state");
    let entry_ev = str_field(e, "evidence");
    if (state != "ready" && state != "finalized") || entry_ev.trim().is_empty() {
        missing.insert("validation-not-recorded".to_owned());
    }
    let pub_ready = e
        .get("publication")
        .and_then(|p| p.get("ready"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if state == "finalized" && !pub_ready {
        missing.insert("publication-unverified".to_owned());
    }
    for name in objections {
        if RE_OBJECTION_NAME
            .as_ref()
            .is_some_and(|re| re.is_match(name))
        {
            missing.insert(name.clone());
        } else {
            missing.insert("unverified-objection".to_owned());
        }
    }
    if let Some(verdicts) = e.get("verdicts").and_then(Value::as_array) {
        for v in verdicts {
            if !v
                .get("affirmative")
                .and_then(Value::as_bool)
                .unwrap_or(false)
            {
                missing.insert(str_field(v, "gate"));
            }
        }
    }
    if !evidence.is_empty() && entry_ev != evidence {
        missing.insert("evidence-moved".to_owned());
    }
    let list: Vec<String> = missing.into_iter().collect();
    GenerationReadiness {
        ready: list.is_empty(),
        missing: list,
        evidence: entry_ev,
    }
}
