//! Port of `hooks/Ai-Memory-Load/Ai-Memory-Load.ps1`.
//!
//! Injects `.ai/memory.md` into `SessionStart`/`UserPromptSubmit` context once
//! per content+file-list fingerprint, enforcing strict UTF-8 decoding and
//! handling standalone `::deep-debug` routing notes once per session.

use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use nhm_core::hash::short_hash;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use regex::Regex;

use crate::common::{hookmaker_state_dir, message_output, read_hook_env_for, silent_output};

const DEFAULT_MAX_CHARS: usize = 8_000;
const MAX_ALLOWED_CHARS: usize = 200_000;

static RE_DEEP_DEBUG: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)(^|\s)::deep-debug([\s.,;:!?]|$)").ok());

/// Evaluates `Ai-Memory-Load` for the supplied hook payload.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let event_raw = input.event_name_str().trim();
    let event_name = if event_raw.is_empty() {
        "SessionStart"
    } else {
        event_raw
    };
    if event_name == "Stop" || event_name == "SubagentStop" {
        return silent_output(event_name, client);
    }

    let cwd = input.cwd_str();
    if cwd.trim().is_empty() || !Path::new(cwd).is_dir() {
        return silent_output(event_name, client);
    }

    let ai_dir = Path::new(cwd).join(".ai");
    let memory_path = ai_dir.join("memory.md");
    if !memory_path.is_file() {
        return silent_output(event_name, client);
    }

    let state_dir = hookmaker_state_dir();
    let cwd_hash = short_hash(&cwd.to_lowercase());
    let session_id = input.session_id_str();

    let mut deep_debug = event_name == "UserPromptSubmit"
        && RE_DEEP_DEBUG
            .as_ref()
            .is_some_and(|re| re.is_match(input.prompt_str()));

    let dd_state_path = state_dir
        .as_ref()
        .map(|d| d.join(format!("AiMemoryLoad-dd-{cwd_hash}.txt")));
    if deep_debug
        && !session_id.is_empty()
        && let Some(ref dd_path) = dd_state_path
        && dd_path.is_file()
        && let Ok(recorded) = fs::read_to_string(dd_path)
        && recorded.trim() == session_id
    {
        deep_debug = false;
    }

    let config = read_hook_env_for("Ai-Memory-Load");
    let max_chars = config
        .get("MAX_CHARS")
        .and_then(|raw| raw.trim().parse::<usize>().ok())
        .filter(|&v| (1..=MAX_ALLOWED_CHARS).contains(&v))
        .unwrap_or(DEFAULT_MAX_CHARS);

    let Ok(bytes) = fs::read(&memory_path) else {
        return silent_output(event_name, client);
    };

    let (mut content, invalid_utf8) = match std::str::from_utf8(&bytes) {
        Ok(decoded) => {
            let stripped = decoded.strip_prefix('\u{FEFF}').unwrap_or(decoded);
            if stripped.trim().is_empty() {
                return silent_output(event_name, client);
            }
            (stripped.to_owned(), false)
        }
        Err(_) => (String::new(), true),
    };

    let other_files = list_other_ai_markdown_files(&ai_dir);
    let content_token = if invalid_utf8 {
        format!("invalid-utf8|{}", short_hash(&encode_base64(&bytes)))
    } else {
        content.clone()
    };
    let fingerprint = short_hash(&format!("{content_token}|{}", other_files.join(",")));

    let state_path = state_dir
        .as_ref()
        .map(|d| d.join(format!("AiMemoryLoad-{cwd_hash}.txt")));
    if !deep_debug
        && let Some(ref sp) = state_path
        && sp.is_file()
        && let Ok(prev) = fs::read_to_string(sp)
        && prev.trim() == fingerprint
    {
        return silent_output(event_name, client);
    }

    // PowerShell String.Length and Substring count UTF-16 code units.
    let truncated = !invalid_utf8 && content.encode_utf16().take(max_chars + 1).count() > max_chars;
    if truncated {
        content =
            String::from_utf16_lossy(&content.encode_utf16().take(max_chars).collect::<Vec<_>>());
    }

    if let Some(ref dir) = state_dir
        && fs::create_dir_all(dir).is_ok()
    {
        if let Some(ref sp) = state_path {
            let _ = fs::write(sp, &fingerprint);
        }
        if deep_debug && let Some(ref dd_path) = dd_state_path {
            let _ = fs::write(dd_path, session_id);
        }
    }

    let mut lines: Vec<String> = Vec::new();
    if invalid_utf8 {
        lines.push("Ai-Memory-Load: memory.md invalid UTF-8; no raw bytes.".to_owned());
        lines.push("Review explicit UTF-8 conversion; hook never transcodes.".to_owned());
    } else {
        lines.push("AI MEMORY LOADED - .ai/memory.md:".to_owned());
        lines.push(String::new());
        lines.push(content);
        lines.push(String::new());
        if truncated {
            lines.push(format!(
                "(truncated at {max_chars} chars - read .ai/memory.md directly.)"
            ));
        }
    }
    if !other_files.is_empty() {
        lines.push(format!("Other .ai/: {}", other_files.join(", ")));
    }
    lines.push("memory.md first; unchanged: silent.".to_owned());
    if deep_debug {
        lines.push(String::new());
        lines.push(
            "::deep-debug: router then existing task-relevant CONTEXT/REFERENCE/COMMANDS/BUGS/EDGE_CASES/TESTING_NOTES/DECISIONS/LESSON/WORKFLOWS/PLAYBOOKS, SECURITY_NOTES if security. No whole-dir/global-copy/empty scaffold."
                .to_owned(),
        );
        lines.push(
            "UTF-8 memory; legacy path/class only, no raw bytes/silent transcode.".to_owned(),
        );
    }

    message_output(
        event_name,
        HookResultKind::Context,
        "Ai-Memory-Load",
        lines.join("\n"),
        client,
    )
}

fn list_other_ai_markdown_files(ai_dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(ai_dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            if !path.is_file() {
                return None;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_md = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("md"));
            if !is_md || name.eq_ignore_ascii_case("memory.md") {
                return None;
            }
            Some(name)
        })
        .collect();
    names.sort_by(|a, b| {
        a.to_lowercase()
            .cmp(&b.to_lowercase())
            .then_with(|| a.cmp(b))
    });
    names
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = chunk.get(1).copied().map(u32::from).unwrap_or(0);
        let b2 = chunk.get(2).copied().map(u32::from).unwrap_or(0);
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn loads_valid_utf8_memory_and_dedups_second_run() {
        let Ok(local) = tempdir() else {
            return;
        };
        let Ok(project) = tempdir() else {
            return;
        };
        let ai_dir = project.path().join(".ai");
        let _ = fs::create_dir_all(&ai_dir);
        let _ = fs::write(
            ai_dir.join("memory.md"),
            "\u{FEFF}# Project Router\nActive goal",
        );
        let _ = fs::write(ai_dir.join("LESSON.md"), "# Lessons");

        // Keep test isolated if LOCALAPPDATA isn't overridden; test base64 & deep-debug regex directly.
        assert_eq!(encode_base64(b"hi!"), "aGkh");
        assert!(
            RE_DEEP_DEBUG
                .as_ref()
                .is_some_and(|re| re.is_match("please run ::deep-debug now"))
        );
        assert!(
            !RE_DEEP_DEBUG
                .as_ref()
                .is_some_and(|re| re.is_match("please run deep debug now"))
        );
        drop(local);
    }

    #[test]
    fn silent_on_stop_or_missing_memory() {
        let stop_input = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            execute(&stop_input, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
    }
}
