//! Session reply-language tracking (`hooks/_replylanguage.ps1`).
//!
//! Records the language of the typed prompt (`UserPromptSubmit`) so compaction,
//! skill expansions, or Stop blocks do not flip Persian sessions back to English.

use std::fs;
use std::path::{Path, PathBuf};

use nhm_core::clock::{Duration, Utc};
use nhm_core::hash::short_hash;
use serde_json::Value;
use uuid::Uuid;

use crate::delivery::{ps_field_str, write_utf8_no_bom};

pub const REPLY_LANGUAGE_LINE: &str = "LANGUAGE: replies/progress Persian; tool labels, commands, code/comments, files/commits English. Output is untranslated.";

const REPLY_LANGUAGE_MAX_AGE_DAYS: i64 = 7;

const INJECTED_PROMPT_MARKERS: &[&str] = &[
    "Base directory for this skill",
    "(Re-invocation of",
    "This session is being continued from a previous conversation",
    "Stop hook feedback:",
    "[HOOKMAKER-CORRECTION:",
    "<system-reminder>",
    "<task-notification>",
    "[SYSTEM NOTIFICATION",
];

fn test_injected_prompt_text(text: &str) -> bool {
    INJECTED_PROMPT_MARKERS
        .iter()
        .any(|marker| text.contains(marker))
}

fn is_arabic_script_codepoint(ch: char) -> bool {
    matches!(
        ch as u32,
        0x0600..=0x06FF
            | 0x0750..=0x077F
            | 0x08A0..=0x08FF
            | 0xFB50..=0xFDFF
            | 0xFE70..=0xFEFF
    )
}

/// Detects `'persian'`, `'english'`, or `''` when the typed prompt does not decide it.
///
/// Mirrors `Get-TypedPromptLanguage` in `hooks/_replylanguage.ps1`.
pub fn get_typed_prompt_language(text: &str) -> &'static str {
    if text.trim().is_empty() || test_injected_prompt_text(text) {
        return "";
    }
    let mut arabic = 0usize;
    let mut latin = 0usize;
    for ch in text.chars() {
        if is_arabic_script_codepoint(ch) && ch.is_alphabetic() {
            arabic += 1;
        } else if ch.is_ascii_alphabetic() {
            latin += 1;
        }
    }
    if arabic > latin {
        return "persian";
    }
    if arabic == 0 && latin > 0 {
        return "english";
    }
    ""
}

fn get_reply_language_state_path(hook_input: Option<&Value>) -> Option<PathBuf> {
    let session_id = ps_field_str(hook_input, "session_id");
    if session_id.trim().is_empty() {
        return None;
    }
    let local_app_data = std::env::var("LOCALAPPDATA")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let base = if cfg!(windows) {
        PathBuf::from(local_app_data?)
    } else {
        local_app_data
            .map(PathBuf::from)
            .or_else(dirs::data_local_dir)?
    };
    Some(
        base.join("HookMaker")
            .join("state")
            .join(format!("ReplyLanguage-{}.txt", short_hash(&session_id))),
    )
}

/// Reads the recorded session reply language (`'persian'`, `'english'`, or `''`).
pub fn read_reply_language(hook_input: Option<&Value>) -> String {
    let Some(path) = get_reply_language_state_path(hook_input) else {
        return String::new();
    };
    if !path.is_file() {
        return String::new();
    }
    fs::read_to_string(&path)
        .map(|text| text.trim().to_owned())
        .unwrap_or_default()
}

/// Updates the recorded language from a `UserPromptSubmit` event and returns the active language.
pub fn update_reply_language(hook_input: Option<&Value>) -> String {
    let current = read_reply_language(hook_input);
    let prompt = ps_field_str(hook_input, "prompt");
    let detected = get_typed_prompt_language(&prompt);
    if detected.is_empty() || detected == current {
        return current;
    }
    // English is the default: a file is written only to record Persian,
    // or to switch a session that had recorded it back.
    if detected == "english" && current.is_empty() {
        return detected.to_owned();
    }
    let Some(path) = get_reply_language_state_path(hook_input) else {
        return detected.to_owned();
    };
    let Some(dir) = path.parent() else {
        return detected.to_owned();
    };
    if fs::create_dir_all(dir).is_ok() {
        let mut tmp_os = path.as_os_str().to_os_string();
        tmp_os.push(format!(".{}.tmp", Uuid::new_v4().simple()));
        let tmp_path = PathBuf::from(tmp_os);
        if write_utf8_no_bom(&tmp_path, detected).is_ok() {
            if fs::rename(&tmp_path, &path).is_err() {
                let _ = fs::remove_file(&tmp_path);
            } else {
                prune_old_reply_language_files(dir);
            }
        } else {
            let _ = fs::remove_file(&tmp_path);
        }
    }
    detected.to_owned()
}

fn prune_old_reply_language_files(dir: &Path) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let cutoff = Utc::now() - Duration::from_hours(24 * REPLY_LANGUAGE_MAX_AGE_DAYS);
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("ReplyLanguage-") || !name.ends_with(".txt") {
            continue;
        }
        let Ok(meta) = entry.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        let modified_utc: nhm_core::clock::Utc = modified.into();
        if modified_utc < cutoff {
            let _ = fs::remove_file(&path);
        }
    }
}

/// Returns the fixed `LANGUAGE` line when the session language is `'persian'`, else `''`.
pub fn get_reply_language_line(hook_input: Option<&Value>, prefix: &str) -> String {
    if read_reply_language(hook_input) != "persian" {
        return String::new();
    }
    format!("{prefix}{REPLY_LANGUAGE_LINE}")
}
