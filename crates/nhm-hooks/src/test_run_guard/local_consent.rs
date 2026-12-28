//! V106 task-scoped and repository-scoped local CI/build/test consent (`_localconsent.ps1`).
//!
//! Only the latest non-tool user transcript turn bound to the active task's `promptFingerprint`
//! can authorize `::allow-local-ci "<abs-root>" test|build|ci`.

use std::borrow::Cow;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::LazyLock;

use nhm_core::clock::Utc;
use nhm_core::hash::short_hash;
use nhm_core::json_io::{acquire_file_lock, field};
use nhm_core::paths::{is_path_inside, normalize_path, resolve_real_directory_path};
use nhm_protocol::client::{ClientId, client_label, get_hook_client_id};
use nhm_protocol::scope::is_reparse_or_symlink;
use nhm_protocol::task_identity::{
    get_task_prompt_fingerprint, get_task_scope, read_task_identity_record,
};
use regex::Regex;
use serde_json::{Map, Value, json};

use super::state_io::guard_state_dir;

const CONSENT_TAIL_MAX_BYTES: u64 = 2_097_152;
const CONSENT_SCHEMA: i64 = 1;
const CONSENT_MAX_BYTES: u64 = 65_536;

static RE_ALLOW_LOCAL_CI_ENTRY: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?i)::allow-local-ci[ \t]+["']([^"'\r\n]+)["'][ \t]+(test|build|ci|all)(?:[ \t]*@\[[^\]]*\])?(?:[ \t]*(?:[,;&|+]|&&)[ \t]*|[ \t]+(?:\band\b|و)[ \t]+|[ \t]+|$)"#,
    )
    .ok()
});
static RE_ALLOW_LOCAL_CI_ANY: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)::allow-local-ci\b"#).ok());

fn unwrap_antigravity_user_request(content: &str) -> &str {
    const OPEN: &str = "<USER_REQUEST>";
    const CLOSE: &str = "</USER_REQUEST>";
    let trimmed = content.trim();
    if let Some(open_idx) = trimmed.find(OPEN) {
        let after_open = &trimmed[open_idx + OPEN.len()..];
        if let Some(end_idx) = after_open.find(CLOSE) {
            return after_open[..end_idx].trim_matches(|c| c == '\r' || c == '\n');
        }
    }
    content
}

fn is_windows_drive_path(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/')
}

fn strings_path_eq(a: &str, b: &str) -> bool {
    if cfg!(windows) || (is_windows_drive_path(a) && is_windows_drive_path(b)) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn paths_equivalent(a: &str, b: &str) -> bool {
    let norm_a = normalize_path(a);
    let norm_b = normalize_path(b);
    if norm_a.is_empty() || norm_b.is_empty() {
        return false;
    }
    if strings_path_eq(&norm_a, &norm_b) {
        return true;
    }
    let real_a = resolve_real_directory_path(&norm_a);
    let real_b = resolve_real_directory_path(&norm_b);
    !real_a.is_empty() && !real_b.is_empty() && strings_path_eq(&real_a, &real_b)
}

fn is_filesystem_root(path: &str) -> bool {
    let trimmed = path.trim_end_matches(['\\', '/']);
    if trimmed.is_empty() {
        return true;
    }
    let b = trimmed.as_bytes();
    b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':'
}

fn consent_root_matches(consented_root: &str, project_root: &str) -> bool {
    let trimmed = consented_root.trim();
    if trimmed.is_empty() {
        return false;
    }
    let is_abs = Path::new(trimmed).is_absolute() || is_windows_drive_path(trimmed);
    if !is_abs {
        return false;
    }
    let norm_c = normalize_path(trimmed);
    let norm_p = normalize_path(project_root);
    if norm_c.is_empty() || norm_p.is_empty() || is_filesystem_root(&norm_c) {
        return false;
    }
    if paths_equivalent(&norm_c, &norm_p) || is_path_inside(&norm_p, &norm_c) {
        return true;
    }
    let real_c = resolve_real_directory_path(&norm_c);
    let real_p = resolve_real_directory_path(&norm_p);
    !real_c.is_empty()
        && !real_p.is_empty()
        && !is_filesystem_root(&real_c)
        && is_path_inside(&real_p, &real_c)
}

use nhm_protocol::client::HookInput;

fn canonical_consent_root(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    if trimmed.is_empty() {
        return None;
    }
    let is_abs = Path::new(trimmed).is_absolute() || is_windows_drive_path(trimmed);
    if !is_abs {
        return None;
    }
    let norm = normalize_path(trimmed);
    if norm.is_empty() || is_filesystem_root(&norm) {
        return None;
    }
    let real = resolve_real_directory_path(&norm);
    let chosen = if !real.is_empty() && !is_filesystem_root(&real) {
        real
    } else {
        norm
    };
    let unified = chosen.replace('\\', "/");
    let stripped = unified.trim_end_matches('/');
    if stripped.is_empty() || is_filesystem_root(stripped) {
        return None;
    }
    if cfg!(windows) || is_windows_drive_path(stripped) {
        Some(stripped.to_ascii_lowercase())
    } else {
        Some(stripped.to_owned())
    }
}

fn consent_root_matches_canonical(consented_key: &str, project_key: &str) -> bool {
    consented_key == project_key
        || project_key
            .strip_prefix(consented_key)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn merge_scope_flags(flags: &mut (bool, bool), op: &str) {
    match op {
        "ci" | "all" => {
            flags.0 = true;
            flags.1 = true;
        }
        "build" => flags.0 = true,
        "test" => flags.1 = true,
        _ => {}
    }
}

fn scope_from_flags(build: bool, test: bool) -> &'static str {
    match (build, test) {
        (true, true) => "ci",
        (true, false) => "build",
        (false, true) => "test",
        (false, false) => "",
    }
}

/// Extracts `(raw_root, normalized_op)` directives from lines starting with `::allow-local-ci`.
/// Multiple directives on the same line separated by whitespace, `,`, `;`, `&`, `&&`, `|`, `+`,
/// `and`, or Persian `و` are all parsed. Mid-sentence prose mentions stay ignored.
fn extract_consent_entries(extracted: &str) -> Vec<(String, String)> {
    let Some(re) = RE_ALLOW_LOCAL_CI_ENTRY.as_ref() else {
        return Vec::new();
    };
    let mut entries = Vec::new();
    for raw_line in extracted.lines() {
        let mut rest = raw_line.trim();
        if !rest
            .get(..16)
            .is_some_and(|p| p.eq_ignore_ascii_case("::allow-local-ci"))
        {
            continue;
        }
        while !rest.is_empty() {
            let Some(caps) = re.captures(rest) else {
                break;
            };
            let Some(m) = caps.get(0) else { break };
            if m.start() != 0 {
                break;
            }
            let op_low = caps[2].to_ascii_lowercase();
            let norm_op = if op_low == "all" {
                "ci".to_owned()
            } else {
                op_low
            };
            entries.push((caps[1].to_owned(), norm_op));
            rest = rest[m.end()..].trim_start();
            if rest.starts_with("@[") {
                break;
            }
            if !rest.is_empty()
                && !rest
                    .get(..16)
                    .is_some_and(|p| p.eq_ignore_ascii_case("::allow-local-ci"))
            {
                break;
            }
        }
    }
    entries
}

fn extract_consent_for_root(extracted: &str, project_root: &str) -> String {
    let mut flags = (false, false);
    for (raw_root, op) in extract_consent_entries(extracted) {
        if consent_root_matches(&raw_root, project_root) {
            merge_scope_flags(&mut flags, &op);
            if flags == (true, true) {
                return "ci".to_owned();
            }
        }
    }
    scope_from_flags(flags.0, flags.1).to_owned()
}

fn consent_state_path(client: ClientId, session_id: &str) -> std::path::PathBuf {
    let label = client_label(Some(client));
    guard_state_dir().join(format!(
        "TestRunGuard-consent-{}.json",
        short_hash(&format!("{label}|{session_id}"))
    ))
}

fn resolve_client(client_override: Option<ClientId>) -> Option<ClientId> {
    client_override.or_else(get_hook_client_id)
}

/// Parses and persists conversation-scoped `::allow-local-ci "<abs-root>" test|build|ci|all`
/// consent from a Claude-shaped `UserPromptSubmit` JSON payload. Returns `true` if any valid
/// directive was recorded. Emits concise secret-free diagnostics to `stderr` on failure.
pub fn record_local_ci_consent_from_value(
    payload: &Value,
    client_override: Option<ClientId>,
) -> bool {
    let raw_prompt = field(Some(payload), "prompt")
        .and_then(Value::as_str)
        .unwrap_or("");
    let unwrapped = unwrap_antigravity_user_request(raw_prompt);
    let mentions_directive = RE_ALLOW_LOCAL_CI_ANY
        .as_ref()
        .is_some_and(|re| re.is_match(unwrapped));
    let entries = extract_consent_entries(unwrapped);

    let Some(client) = resolve_client(client_override) else {
        if mentions_directive {
            eprintln!("Test-Run-Guard consent: not recorded (reason=missing-client)");
        }
        return false;
    };
    let c_label = client_label(Some(client));
    let session_id = field(Some(payload), "session_id")
        .and_then(Value::as_str)
        .map(str::trim)
        .unwrap_or("");
    let sid_hash = if session_id.is_empty() {
        "none".to_owned()
    } else {
        short_hash(session_id)
    };

    if entries.is_empty() {
        if mentions_directive {
            eprintln!(
                "Test-Run-Guard consent: not recorded (reason=no-valid-directive, client={c_label}, session={sid_hash})"
            );
        }
        return false;
    }
    if session_id.is_empty() {
        eprintln!(
            "Test-Run-Guard consent: not recorded (reason=missing-session, client={c_label}, session=none)"
        );
        return false;
    }

    let mut normalized_entries: Vec<(String, String)> = Vec::new();
    for (raw_root, op) in entries {
        if let Some(key) = canonical_consent_root(&raw_root) {
            normalized_entries.push((key, op));
        }
    }
    if normalized_entries.is_empty() {
        eprintln!(
            "Test-Run-Guard consent: not recorded (reason=invalid-root, client={c_label}, session={sid_hash})"
        );
        return false;
    }

    let path = consent_state_path(client, session_id);
    if let Some(parent) = path.parent()
        && (is_reparse_or_symlink(parent) || fs::create_dir_all(parent).is_err())
    {
        eprintln!(
            "Test-Run-Guard consent: not recorded (reason=state-dir-unavailable, client={c_label}, session={sid_hash})"
        );
        return false;
    }
    if is_reparse_or_symlink(&path) {
        eprintln!(
            "Test-Run-Guard consent: not recorded (reason=linked-state-file, client={c_label}, session={sid_hash})"
        );
        return false;
    }

    let Ok(lock) = acquire_file_lock(&path, 2000) else {
        eprintln!(
            "Test-Run-Guard consent: not recorded (reason=lock-timeout, client={c_label}, session={sid_hash})"
        );
        return false;
    };

    let mut roots_obj = Map::new();
    if let Ok(meta) = fs::symlink_metadata(&path)
        && meta.is_file()
        && meta.len() <= CONSENT_MAX_BYTES
        && let Ok(raw) = fs::read_to_string(&path)
        && let Ok(doc) = serde_json::from_str::<Value>(&raw)
        && doc.get("schema").and_then(Value::as_i64) == Some(CONSENT_SCHEMA)
        && doc.get("client").and_then(Value::as_str) == Some(c_label)
        && doc.get("sessionId").and_then(Value::as_str) == Some(session_id)
        && let Some(existing) = doc.get("roots").and_then(Value::as_object)
    {
        for (k, v) in existing {
            roots_obj.insert(k.clone(), v.clone());
        }
    }

    for (key, op) in normalized_entries {
        let cur = roots_obj.get(&key);
        let mut flags = (
            cur.and_then(|v| v.get("build"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
            cur.and_then(|v| v.get("test"))
                .and_then(Value::as_bool)
                .unwrap_or(false),
        );
        merge_scope_flags(&mut flags, &op);
        roots_obj.insert(key, json!({ "build": flags.0, "test": flags.1 }));
    }

    let doc = json!({
        "schema": CONSENT_SCHEMA,
        "client": c_label,
        "sessionId": session_id,
        "updatedUtc": Utc::now().to_rfc3339(),
        "roots": Value::Object(roots_obj),
    });
    if lock.write_json_atomic(doc).is_err() {
        eprintln!(
            "Test-Run-Guard consent: not recorded (reason=write-failed, client={c_label}, session={sid_hash})"
        );
        return false;
    }
    true
}

/// Persists conversation-scoped `::allow-local-ci` consent from a `HookInput`.
pub fn record_local_ci_consent_from_input(input: &HookInput, client: Option<ClientId>) -> bool {
    let val = input.to_value();
    record_local_ci_consent_from_value(&val, client)
}

fn read_persisted_local_ci_consent(input: &HookInput, project_root: &str) -> (bool, bool) {
    let Some(client) = resolve_client(None) else {
        return (false, false);
    };
    let c_label = client_label(Some(client));
    let session_id = input.session_id_str().trim();
    if session_id.is_empty() {
        return (false, false);
    }
    let path = consent_state_path(client, session_id);
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return (false, false);
    };
    if !meta.is_file() || meta.len() > CONSENT_MAX_BYTES || is_reparse_or_symlink(&path) {
        return (false, false);
    }
    let Ok(raw) = fs::read_to_string(&path) else {
        return (false, false);
    };
    let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
        eprintln!(
            "Test-Run-Guard consent: lookup miss (client={c_label}, session={}, reason=corrupt-state)",
            short_hash(session_id)
        );
        return (false, false);
    };
    if doc.get("schema").and_then(Value::as_i64) != Some(CONSENT_SCHEMA)
        || doc.get("client").and_then(Value::as_str) != Some(c_label)
        || doc.get("sessionId").and_then(Value::as_str) != Some(session_id)
    {
        return (false, false);
    }
    let Some(roots) = doc.get("roots").and_then(Value::as_object) else {
        return (false, false);
    };
    let Some(proj_key) = canonical_consent_root(project_root) else {
        return (false, false);
    };
    let mut flags = (false, false);
    for (stored_key, val) in roots {
        if consent_root_matches_canonical(stored_key, &proj_key) {
            if val.get("build").and_then(Value::as_bool) == Some(true) {
                flags.0 = true;
            }
            if val.get("test").and_then(Value::as_bool) == Some(true) {
                flags.1 = true;
            }
        }
    }
    if flags == (false, false) && !roots.is_empty() {
        eprintln!(
            "Test-Run-Guard consent: lookup miss (client={c_label}, session={}, stored_roots={}, matched_scope=none)",
            short_hash(session_id),
            roots.len()
        );
    }
    flags
}

/// Validates V106 task-scoped and conversation-scoped `::allow-local-ci "<abs-root>" test|build|ci`
/// consent against persisted `UserPromptSubmit` state and the latest non-tool user transcript turn.
pub fn get_local_ci_consent(hook_input: Option<&HookInput>, project_root: &str) -> String {
    let Some(input) = hook_input else {
        return String::new();
    };
    let mut flags = read_persisted_local_ci_consent(input, project_root);
    if flags == (true, true) {
        return "ci".to_owned();
    }
    let tx_scope = get_transcript_local_ci_consent(input, project_root);
    merge_scope_flags(&mut flags, &tx_scope);
    scope_from_flags(flags.0, flags.1).to_owned()
}

fn get_transcript_local_ci_consent(input: &HookInput, project_root: &str) -> String {
    let input_val = input.to_value();
    let Some(scope) = get_task_scope(Some(&input_val)) else {
        return String::new();
    };
    let Some(task) = read_task_identity_record(Path::new(&scope.path)) else {
        return String::new();
    };
    if task.phase != "working" || task.client != scope.client || task.session_id != scope.session {
        return String::new();
    }
    if scope.client == "codex" {
        let turn_id = input.field_str("turn_id").unwrap_or("");
        if task.dispatch_id.is_empty() || task.dispatch_id != turn_id {
            return String::new();
        }
    }

    let transcript_path = input.transcript_path_str();
    if transcript_path.is_empty() || !Path::new(transcript_path).is_absolute() {
        return String::new();
    }
    let path = Path::new(transcript_path);
    let Ok(meta) = fs::symlink_metadata(path) else {
        return String::new();
    };
    if meta.is_dir() || is_reparse_or_symlink(path) {
        return String::new();
    }
    let Ok(mut file) = File::open(path) else {
        return String::new();
    };
    let Ok(file_len) = file.metadata().map(|m| m.len()) else {
        return String::new();
    };
    let size = file_len.min(CONSENT_TAIL_MAX_BYTES) as usize;
    if size == 0 {
        return String::new();
    }
    let offset = file_len - size as u64;
    if file.seek(SeekFrom::Start(offset)).is_err() {
        return String::new();
    }
    let mut bytes = vec![0u8; size];
    if file.read_exact(&mut bytes).is_err() {
        return String::new();
    }
    let start = if offset > 0 {
        let Some(nl) = bytes.iter().position(|&b| b == b'\n') else {
            return String::new();
        };
        nl + 1
    } else {
        0
    };
    let Ok(text_block) = std::str::from_utf8(&bytes[start..]) else {
        return String::new();
    };
    let text_block = text_block.strip_prefix('\u{FEFF}').unwrap_or(text_block);
    let lines: Vec<&str> = text_block
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let norm_root = normalize_path(project_root);

    for line in lines.into_iter().rev() {
        if line.trim().is_empty() {
            continue;
        }
        let Ok(record) = serde_json::from_str::<Value>(line) else {
            return String::new();
        };
        let kind = field(Some(&record), "type")
            .and_then(Value::as_str)
            .unwrap_or("");
        let mut agy_prompt: Option<&str> = None;
        let text_val = if scope.client != "codex" {
            if kind == "USER_INPUT" {
                let src = field(Some(&record), "source")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if src != "USER_EXPLICIT" {
                    continue;
                }
                let Some(raw_content) = field(Some(&record), "content").and_then(Value::as_str)
                else {
                    return String::new();
                };
                agy_prompt = Some(unwrap_antigravity_user_request(raw_content));
                None
            } else {
                if kind != "user" {
                    continue;
                }
                let message = field(Some(&record), "message");
                let content = field(message, "content");
                let has_tool_result = content.and_then(Value::as_array).is_some_and(|arr| {
                    arr.iter().any(|item| {
                        field(Some(item), "type").and_then(Value::as_str) == Some("tool_result")
                    })
                });
                if field(Some(&record), "toolUseResult").is_some() || has_tool_result {
                    continue;
                }
                let is_meta = field(Some(&record), "isMeta").and_then(Value::as_bool) == Some(true)
                    || field(message, "isMeta").and_then(Value::as_bool) == Some(true);
                let role = field(message, "role").and_then(Value::as_str).unwrap_or("");
                let rec_session = field(Some(&record), "sessionId")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                let rec_cwd = field(Some(&record), "cwd")
                    .and_then(Value::as_str)
                    .unwrap_or("");
                if is_meta
                    || field(Some(&record), "source").is_some()
                    || field(Some(&record), "sourceToolAssistantUUID").is_some()
                    || role != "user"
                    || rec_session != scope.session
                    || !(paths_equivalent(rec_cwd, &norm_root)
                        || is_path_inside(&norm_root, &normalize_path(rec_cwd)))
                {
                    return String::new();
                }
                content
            }
        } else {
            let payload = field(Some(&record), "payload");
            let ptype = field(payload, "type").and_then(Value::as_str).unwrap_or("");
            if kind != "event_msg" || ptype != "user_message" {
                continue;
            }
            field(payload, "message")
        };

        let extracted: Cow<'_, str> = if let Some(p) = agy_prompt {
            Cow::Borrowed(p)
        } else {
            match text_val {
                Some(Value::String(s)) => Cow::Borrowed(s.as_str()),
                Some(Value::Array(parts)) if !parts.is_empty() => {
                    let mut collected = Vec::new();
                    for part in parts {
                        if field(Some(part), "annotations").is_some() {
                            return String::new();
                        }
                        if field(Some(part), "type").and_then(Value::as_str) == Some("text")
                            && let Some(s) = field(Some(part), "text").and_then(Value::as_str)
                        {
                            collected.push(s);
                        }
                    }
                    if collected.is_empty() {
                        return String::new();
                    }
                    Cow::Owned(collected.join("\n"))
                }
                _ => return String::new(),
            }
        };

        if get_task_prompt_fingerprint(&extracted) != task.prompt_fingerprint {
            return String::new();
        }
        return extract_consent_for_root(&extracted, project_root);
    }

    String::new()
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/run_guard_consent.rs"]
mod coverage_run_guard_consent;
