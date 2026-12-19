//! V106 task-scoped and repository-scoped local CI/build/test consent (`_localconsent.ps1`).
//!
//! Only the latest non-tool user transcript turn bound to the active task's `promptFingerprint`
//! can authorize `::allow-local-ci "<abs-root>" test|build|ci`.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::LazyLock;

use nhm_core::json_io::field;
use nhm_core::paths::normalize_path;
use nhm_protocol::client::HookInput;
use nhm_protocol::scope::is_reparse_or_symlink;
use nhm_protocol::task_identity::{
    get_task_prompt_fingerprint, get_task_scope, read_task_identity_record,
};
use regex::Regex;
use serde_json::Value;

const CONSENT_TAIL_MAX_BYTES: u64 = 2_097_152;

static RE_ALLOW_LOCAL_CI: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"^::allow-local-ci "([^"\r\n]+)" (test|build|ci|all)\r?\n?$"#).ok()
});

fn unwrap_antigravity_user_request(content: &str) -> &str {
    const OPEN: &str = "<USER_REQUEST>";
    const CLOSE: &str = "</USER_REQUEST>";
    let trimmed = content.trim();
    if let Some(after_open) = trimmed.strip_prefix(OPEN)
        && let Some(end_idx) = after_open.find(CLOSE)
    {
        return after_open[..end_idx].trim_matches(|c| c == '\r' || c == '\n');
    }
    content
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
        let text_val = if scope.client == "claude" {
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
                    || !normalize_path(rec_cwd).eq_ignore_ascii_case(&norm_root)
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

        let extracted = if let Some(p) = agy_prompt {
            p
        } else {
            match text_val {
                Some(Value::String(s)) => s.as_str(),
                Some(Value::Array(parts)) if parts.len() == 1 => {
                    let p0 = &parts[0];
                    if field(Some(p0), "type").and_then(Value::as_str) != Some("text")
                        || field(Some(p0), "annotations").is_some()
                    {
                        return String::new();
                    }
                    let Some(s) = field(Some(p0), "text").and_then(Value::as_str) else {
                        return String::new();
                    };
                    s
                }
                _ => return String::new(),
            }
        };

        if get_task_prompt_fingerprint(extracted) != task.prompt_fingerprint {
            return String::new();
        }
        if let Some(caps) = RE_ALLOW_LOCAL_CI
            .as_ref()
            .and_then(|re| re.captures(extracted))
        {
            let consented_root = &caps[1];
            if Path::new(consented_root).is_absolute()
                && normalize_path(consented_root).eq_ignore_ascii_case(&norm_root)
            {
                return if &caps[2] == "all" {
                    "ci".to_owned()
                } else {
                    caps[2].to_owned()
                };
            }
        }
        return String::new();
    }

    String::new()
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/run_guard_consent.rs"]
mod coverage_run_guard_consent;
