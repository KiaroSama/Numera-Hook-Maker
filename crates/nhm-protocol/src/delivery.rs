//! Atomic delivery reservations (`hooks/_deliverylib.ps1`) and shared protocol helpers.
//!
//! Records contain hashes and UTC ticks, never prompts, tool arguments, or secrets.
//! Expiration is permitted only for explicitly time-limited informational notes.

use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use nhm_core::clock::Utc;
use nhm_core::hash::sha256_hex;
use nhm_core::json_io::{acquire_file_lock, field};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use uuid::Uuid;

use crate::client::{client_label, get_hook_client_id};
use crate::stop_ledger::get_stop_agent_key;

pub(crate) const DOTNET_UNIX_EPOCH_TICKS: i64 = 621_355_968_000_000_000;
pub(crate) const DOTNET_MAX_TICKS: i64 = 3_155_378_975_999_999_999;
pub(crate) const TICKS_PER_SECOND: i64 = 10_000_000;

const MAX_STATE_BYTES: u64 = 1_048_576;
const MAX_ENTRIES: usize = 1024;
const LOCK_TIMEOUT_MS: u64 = 2000;

/// Outcome returned by [`invoke_delivery_claim`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct DeliveryClaimOutcome {
    pub ok: bool,
    pub admitted: bool,
    pub reason: String,
}

impl DeliveryClaimOutcome {
    pub(crate) fn failed(reason: &str) -> Self {
        Self {
            ok: false,
            admitted: false,
            reason: reason.to_owned(),
        }
    }

    fn resolved(admitted: bool, reason: &str) -> Self {
        Self {
            ok: true,
            admitted,
            reason: reason.to_owned(),
        }
    }
}

/// Computes lowercase SHA-256 hex digest of UTF-8 text (`Get-DeliveryHash`).
pub fn get_delivery_hash(value: &str) -> String {
    sha256_hex(value.as_bytes())
}

/// Builds the opaque delivery reservation identity JSON string (`Get-DeliveryIdentity`).
pub fn get_delivery_identity(hook_input: &Value) -> String {
    let Some(session) = field(Some(hook_input), "session_id").and_then(Value::as_str) else {
        return String::new();
    };
    let Some(client) = get_hook_client_id() else {
        return String::new();
    };
    if session.trim().is_empty() {
        return String::new();
    }
    let agent = get_stop_agent_key(hook_input);
    serde_json::to_string(&[client.as_str(), session, &agent]).unwrap_or_default()
}

/// Atomically checks and reserves a delivery claim under `<path>.lock` (`Invoke-DeliveryClaim`).
///
/// `cooldown_minutes` must be in `-1..=1440` (`-1` means persistent per-actor suppression,
/// `0` means no delay).
pub fn invoke_delivery_claim(
    path: &Path,
    identity: &str,
    fingerprint: &str,
    cooldown_minutes: i64,
    force: bool,
) -> Result<DeliveryClaimOutcome, String> {
    invoke_delivery_claim_then(path, identity, fingerprint, cooldown_minutes, force, || {
        Ok(())
    })
}

/// Keeps the claim lock until delivery completes, writing a receipt only after the callback succeeds.
pub(crate) fn invoke_delivery_claim_then(
    path: &Path,
    identity: &str,
    fingerprint: &str,
    cooldown_minutes: i64,
    force: bool,
    deliver: impl FnOnce() -> std::io::Result<()>,
) -> Result<DeliveryClaimOutcome, String> {
    if !(-1..=1440).contains(&cooldown_minutes) {
        return Err(format!(
            "CooldownMinutes {cooldown_minutes} is outside valid range -1..=1440"
        ));
    }
    if identity.trim().is_empty() || fingerprint.trim().is_empty() {
        return Ok(DeliveryClaimOutcome::failed("identity-unavailable"));
    }
    if path.parent().is_none_or(|p| p.as_os_str().is_empty()) {
        return Ok(DeliveryClaimOutcome::failed("state-unavailable"));
    }

    let now_utc = Utc::now();
    let now = datetime_to_dotnet_ticks(now_utc);
    let max_reserved = datetime_to_dotnet_ticks(now_utc + nhm_core::clock::Duration::from_mins(5));

    let _lock = match acquire_file_lock(path, LOCK_TIMEOUT_MS) {
        Ok(guard) => guard,
        Err(err) if err.starts_with("timed out acquiring lock") => {
            return Ok(DeliveryClaimOutcome::failed("busy"));
        }
        Err(_) => return Ok(DeliveryClaimOutcome::failed("state-unavailable")),
    };

    let mut entries = match read_delivery_entries(path) {
        Ok(map) => map,
        Err(reason) => return Ok(DeliveryClaimOutcome::failed(reason)),
    };

    if entries.len() > MAX_ENTRIES {
        return Ok(DeliveryClaimOutcome::failed("capacity"));
    }

    let mut expired_keys = Vec::new();
    for (key, entry) in &entries {
        if !is_hex64(key) {
            return Ok(DeliveryClaimOutcome::failed("invalid-state"));
        }
        let fp = ps_field_str(Some(entry), "fingerprint");
        let Ok(reserved) = ps_field_str(Some(entry), "reservedTicks").parse::<i64>() else {
            return Ok(DeliveryClaimOutcome::failed("invalid-state"));
        };
        let Ok(expires) = ps_field_str(Some(entry), "expiresTicks").parse::<i64>() else {
            return Ok(DeliveryClaimOutcome::failed("invalid-state"));
        };
        if !is_hex64(&fp)
            || reserved <= 0
            || reserved > max_reserved
            || (expires != 0 && (expires < reserved || expires > DOTNET_MAX_TICKS))
        {
            return Ok(DeliveryClaimOutcome::failed("invalid-state"));
        }
        if expires > 0 && expires <= now {
            expired_keys.push(key.clone());
        }
    }
    for key in expired_keys {
        entries.remove(&key);
    }

    let key = get_delivery_hash(identity);
    let fingerprint_hash = get_delivery_hash(fingerprint);
    let prior = entries.get(&key);
    if !force
        && cooldown_minutes != 0
        && let Some(prev) = prior
        && ps_field_str(Some(prev), "fingerprint") == fingerprint_hash
    {
        return Ok(DeliveryClaimOutcome::resolved(false, "already-reserved"));
    }

    if prior.is_none() && entries.len() >= MAX_ENTRIES {
        return Ok(DeliveryClaimOutcome::failed("capacity"));
    }

    let expires = if cooldown_minutes < 0 {
        0
    } else {
        now.saturating_add(cooldown_minutes.saturating_mul(60 * TICKS_PER_SECOND))
    };
    entries.insert(
        key,
        json!({
            "fingerprint": fingerprint_hash,
            "reservedTicks": now.to_string(),
            "expiresTicks": expires.to_string(),
        }),
    );

    let document = json!({
        "schema": 1,
        "entries": Value::Object(entries),
    });
    let Ok(serialized) = serde_json::to_string(&document) else {
        return Ok(DeliveryClaimOutcome::failed("state-unavailable"));
    };
    if serialized.len() as u64 > MAX_STATE_BYTES {
        return Ok(DeliveryClaimOutcome::failed("capacity"));
    }

    let temp_path = append_extension(path, &format!(".{}.tmp", Uuid::new_v4().simple()));
    if write_utf8_no_bom(&temp_path, &serialized).is_err() {
        let _ = fs::remove_file(&temp_path);
        return Ok(DeliveryClaimOutcome::failed("state-unavailable"));
    }
    if let Err(error) = deliver() {
        let _ = fs::remove_file(&temp_path);
        return Err(format!("delivery-write: {error}"));
    }
    if fs::rename(&temp_path, path).is_err() {
        let _ = fs::remove_file(&temp_path);
        return Ok(DeliveryClaimOutcome::failed("state-unavailable"));
    }

    Ok(DeliveryClaimOutcome::resolved(true, "reserved"))
}

/// Recognizes a proven duplicate in a legacy project-wide claim file without admitting a new row.
pub(crate) fn legacy_delivery_duplicate(
    path: &Path,
    identity: &str,
    fingerprint: &str,
) -> Result<bool, &'static str> {
    if !path.exists() {
        return Ok(false);
    }
    let _lock = acquire_file_lock(path, LOCK_TIMEOUT_MS).map_err(|_| "busy")?;
    let entries = read_delivery_entries(path)?;
    let Some(entry) = entries.get(&get_delivery_hash(identity)) else {
        return Ok(false);
    };
    let reserved = ps_field_str(Some(entry), "reservedTicks")
        .parse::<i64>()
        .map_err(|_| "invalid-state")?;
    let expires = ps_field_str(Some(entry), "expiresTicks")
        .parse::<i64>()
        .map_err(|_| "invalid-state")?;
    let now = datetime_to_dotnet_ticks(Utc::now());
    if reserved <= 0
        || reserved > now.saturating_add(5 * 60 * TICKS_PER_SECOND)
        || (expires != 0 && (expires < reserved || expires > DOTNET_MAX_TICKS))
    {
        return Err("invalid-state");
    }
    Ok((expires == 0 || expires > now)
        && ps_field_str(Some(entry), "fingerprint") == get_delivery_hash(fingerprint))
}

fn read_delivery_entries(path: &Path) -> Result<Map<String, Value>, &'static str> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Map::new()),
        Err(_) => return Err("state-unavailable"),
    };
    if crate::scope::is_reparse_metadata(&meta) || !meta.is_file() {
        return Err("state-unavailable");
    }
    if meta.len() > MAX_STATE_BYTES {
        return Err("capacity");
    }
    let Ok(raw) = fs::read_to_string(path) else {
        return Err("state-unavailable");
    };
    let raw = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
    let Ok(doc) = serde_json::from_str::<Value>(raw) else {
        return Err("invalid-state");
    };
    let Some(obj) = doc.as_object() else {
        return Err("invalid-state");
    };
    if obj.get("schema").and_then(Value::as_i64) != Some(1) {
        return Err("invalid-state");
    }
    let Some(entries) = obj.get("entries").and_then(Value::as_object) else {
        return Err("invalid-state");
    };
    Ok(entries.clone())
}

// ---------------------------------------------------------------------------
// Shared internal helpers used across Wave 1C protocol modules
// ---------------------------------------------------------------------------

pub(crate) fn current_client_label() -> &'static str {
    client_label(get_hook_client_id())
}

pub(crate) fn is_hex64(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(crate) fn is_hex32(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// PowerShell `[string](Get-Field $obj $name)` coercion (`"True"`/`"False"` for bools).
pub(crate) fn ps_field_str(obj: Option<&Value>, name: &str) -> String {
    match field(obj, name) {
        None | Some(Value::Null) => String::new(),
        Some(Value::String(s)) => s.clone(),
        Some(Value::Bool(true)) => "True".to_owned(),
        Some(Value::Bool(false)) => "False".to_owned(),
        Some(Value::Number(n)) => n.to_string(),
        Some(_) => String::new(),
    }
}

pub(crate) fn value_to_ps_bool(val: Option<&Value>) -> bool {
    match val {
        None | Some(Value::Null) => false,
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_f64().is_some_and(|x| x != 0.0),
        Some(Value::String(s)) => !s.is_empty(),
        Some(Value::Array(a)) => !a.is_empty(),
        Some(Value::Object(_)) => true,
    }
}

pub(crate) fn hookmaker_state_dir() -> Option<PathBuf> {
    nhm_core::paths::hookmaker_state_dir(dirs::data_local_dir)
}

pub(crate) fn append_extension(path: &Path, suffix: &str) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

pub(crate) fn write_utf8_no_bom(path: &Path, content: &str) -> std::io::Result<()> {
    let mut file = File::create(path)?;
    file.write_all(content.as_bytes())?;
    file.flush()?;
    file.sync_all()
}

pub(crate) fn datetime_to_dotnet_ticks(dt: Utc) -> i64 {
    let secs = dt.timestamp();
    let subsec_ticks = i64::from(dt.timestamp_subsec_nanos() / 100);
    DOTNET_UNIX_EPOCH_TICKS
        .saturating_add(secs.saturating_mul(TICKS_PER_SECOND))
        .saturating_add(subsec_ticks)
}

pub(crate) fn utc_now_iso() -> String {
    Utc::now().utc_nanos()
}
