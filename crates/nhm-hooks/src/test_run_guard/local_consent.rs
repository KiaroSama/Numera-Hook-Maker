//! V106 task-scoped and repository-scoped local CI/build/test consent (`_localconsent.ps1`).
//!
//! Only the latest non-tool user transcript turn bound to the active task's `promptFingerprint`
//! can authorize `::allow-local-ci "<abs-root>" test|build|ci`.

use std::borrow::Cow;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::LazyLock;

use nhm_core::json_io::field;
use nhm_core::paths::{is_path_inside, normalize_path, resolve_real_directory_path};
use nhm_protocol::client::HookInput;
use nhm_protocol::scope::is_reparse_or_symlink;
use nhm_protocol::task_identity::{
    get_task_prompt_fingerprint, get_task_scope, read_task_identity_record,
};
use regex::Regex;
use serde_json::Value;

const CONSENT_TAIL_MAX_BYTES: u64 = 2_097_152;

static RE_ALLOW_LOCAL_CI: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?i)^::allow-local-ci[ \t]+["']([^"'\r\n]+)["'][ \t]+(test|build|ci|all)(?:[ \t]*$|[ \t]*@\[)"#).ok()
});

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

fn extract_consent_for_root(extracted: &str, project_root: &str) -> String {
    let Some(re) = RE_ALLOW_LOCAL_CI.as_ref() else {
        return String::new();
    };
    let mut best = String::new();
    for line in extracted.lines() {
        let Some(caps) = re.captures(line.trim()) else {
            continue;
        };
        if !consent_root_matches(&caps[1], project_root) {
            continue;
        }
        let op = caps[2].to_ascii_lowercase();
        let normalized = if op == "all" { "ci" } else { op.as_str() };
        if normalized == "ci" {
            return "ci".to_owned();
        }
        if best.is_empty() {
            best = normalized.to_owned();
        }
    }
    best
}

/// Validates V106 task-scoped and repository-scoped `::allow-local-ci "<abs-root>" test|build|ci`
/// consent against the active task identity record and latest non-tool user transcript turn.
pub fn get_local_ci_consent(hook_input: Option<&HookInput>, project_root: &str) -> String {
    let Some(input) = hook_input else {
        return String::new();
    };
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
