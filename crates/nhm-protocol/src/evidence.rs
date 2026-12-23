use std::collections::HashSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};

use nhm_core::hash::short_hash;
use regex::{Regex, RegexBuilder};
use serde_json::Value;

use crate::delivery::{hookmaker_state_dir, ps_field_str, write_utf8_no_bom};
use crate::stop_ledger::{get_stop_ledger_keys, get_stop_ledger_path};
use crate::stop_ledger_closing::{
    ClosingAssistantText, get_closing_assistant_text, test_closing_summary_published,
    test_task_summary_already_published,
};

/// Alias for closing evidence returned by [`get_task_closing_evidence`].
pub type ClosingEvidence = ClosingAssistantText;

/// Placeholder tokens that carry the shape of a closing declaration without real content.
pub const CLOSING_PLACEHOLDERS: &[&str] = &[
    "tbd", "todo", "n/a", "na", "none yet", "tbc", "...", "-", "--",
];

const MAX_PUBLISHED_SUMMARY_CHARS: usize = 16_384;
const MAX_ADDED_CHARS: usize = 16_000;
const DEFAULT_TAIL_BYTES: i64 = 262_144;

/// Result of checking whether a closing declaration line is present and substantive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosingDeclarationResult {
    pub present: bool,
    pub value: String,
    pub substantive: bool,
    pub reason: String,
}

/// Normalized event kinds extracted from a Claude Code JSONL transcript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TranscriptEventKind {
    Compact,
    Prompt,
    Skill,
    Read,
    Write,
    Synapse,
    Shell,
    Cbm,
}

/// One parsed prompt or tool-use event from a transcript.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranscriptToolEvent {
    pub kind: TranscriptEventKind,
    pub value: String,
    pub added: String,
}

/// Result of scanning a transcript for tool and prompt evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TranscriptToolEvidence {
    pub ok: bool,
    pub partial: bool,
    pub events: Vec<TranscriptToolEvent>,
}

/// Finding emitted when 3+ project files were edited after the last structural index refresh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StructuralRefreshFinding {
    pub edit_count: usize,
    pub first_prompt: String,
    pub fingerprint: String,
}

/// Returns `true` when `text` contains an unquoted summary label (e.g. `DONE:` / `REMAINING:`).
pub fn test_additional_summary_label(text: &str, label_pattern: &str) -> bool {
    let effective_label = if label_pattern.trim().is_empty() {
        "DONE|REMAINING"
    } else {
        label_pattern
    };
    let Ok(quote_re) = Regex::new(r#"`[^`]*`|"[^"]*"|'[^']*'|\u{00ab}[^\u{00bb}]*\u{00bb}"#) else {
        return false;
    };
    let unquoted = quote_re.replace_all(text, " ");
    let pattern = format!(r"(?:{effective_label})(?:\*{{1,2}}|_{{1,2}})?[ \t]*:");
    let Ok(label_re) = RegexBuilder::new(&pattern).case_insensitive(true).build() else {
        return false;
    };
    for m in label_re.find_iter(&unquoted) {
        let preceded_by_word = unquoted[..m.start()]
            .chars()
            .next_back()
            .is_some_and(|ch| ch.is_alphanumeric() || ch == '_');
        if !preceded_by_word {
            return true;
        }
    }
    false
}

/// Extracts the value portion of a closing declaration line outside quotes and fenced code blocks.
pub fn get_closing_declaration_line(
    text: &str,
    label_pattern: &str,
    summary_label: bool,
) -> Option<String> {
    if text.trim().is_empty() {
        return None;
    }
    let pattern = if summary_label {
        format!(
            r"^ {{0,3}}(?:[-+*#]+[ \t]+)?(?:\*{{1,2}}|_{{1,2}})?(?:{label_pattern})(?:\*{{1,2}}|_{{1,2}})?[ \t]*(?::(.*)|$)$"
        )
    } else {
        format!(r"^ {{0,3}}(?:[-*#]+[ \t]{{0,4}})?(?:\*\*)?(?:{label_pattern})[ \t]*:(.*)$")
    };
    let line_re = RegexBuilder::new(&pattern)
        .case_insensitive(true)
        .build()
        .ok()?;
    let bidi_strip_re = Regex::new(r"^[\u{200f}\u{2067}]+|\u{2069}[ \t]*$").ok()?;
    let quote_re = Regex::new(r"^[ \t]*>").ok()?;
    let indent_re = Regex::new(r"^(?: {4}|\t)").ok()?;
    let fence_re = Regex::new(r"^ {0,3}(`{3,}|~{3,})(.*)$").ok()?;
    let break_re = if summary_label {
        Regex::new(r"\r?\n").ok()?
    } else {
        Regex::new(r"(?:\r?\n|\\n)").ok()?
    };

    let mut fence_char: Option<char> = None;
    let mut fence_len: usize = 0;

    for raw in break_re.split(text) {
        let line_cow = if summary_label {
            bidi_strip_re.replace_all(raw, "")
        } else {
            std::borrow::Cow::Borrowed(raw)
        };
        let line = line_cow.as_ref();

        if quote_re.is_match(line) || (summary_label && indent_re.is_match(line)) {
            continue;
        }
        if let Some(caps) = fence_re.captures(line) {
            let marker = caps.get(1).map_or("", |m| m.as_str());
            let rest = caps.get(2).map_or("", |m| m.as_str());
            if let Some(ch) = marker.chars().next() {
                if fence_char.is_none() {
                    fence_char = Some(ch);
                    fence_len = marker.len();
                } else if fence_char == Some(ch)
                    && marker.len() >= fence_len
                    && rest.trim().is_empty()
                {
                    fence_char = None;
                    fence_len = 0;
                }
            }
            continue;
        }
        if fence_char.is_some() {
            continue;
        }
        if let Some(caps) = line_re.captures(line) {
            let value = caps.get(1).map_or("", |m| m.as_str()).to_owned();
            if summary_label && test_additional_summary_label(&value, "DONE|REMAINING") {
                continue;
            }
            return Some(value);
        }
    }
    None
}

/// Evaluates whether a closing declaration line is both present and substantive.
pub fn test_closing_declaration(
    text: &str,
    label_pattern: &str,
    allow_none_with_reason: bool,
) -> ClosingDeclarationResult {
    let Some(value) = get_closing_declaration_line(text, label_pattern, false) else {
        return ClosingDeclarationResult {
            present: false,
            value: String::new(),
            substantive: false,
            reason: "absent".to_owned(),
        };
    };
    let trimmed = value.trim().trim_matches('*').trim();
    if trimmed.is_empty() {
        return ClosingDeclarationResult {
            present: true,
            value: String::new(),
            substantive: false,
            reason: "empty".to_owned(),
        };
    }
    let lowered = trimmed.to_ascii_lowercase();
    if CLOSING_PLACEHOLDERS.contains(&lowered.as_str())
        || Regex::new(r"^<[^>]*>$").is_ok_and(|re| re.is_match(trimmed))
    {
        return ClosingDeclarationResult {
            present: true,
            value: trimmed.to_owned(),
            substantive: false,
            reason: "placeholder".to_owned(),
        };
    }
    if RegexBuilder::new(r"^none\b")
        .case_insensitive(true)
        .build()
        .is_ok_and(|re| re.is_match(trimmed))
    {
        let rest = trimmed[4..]
            .trim()
            .trim_start_matches(['-', '\u{2013}', '\u{2014}', ':', ',', '.', ' ']);
        let rest_lower = rest.to_ascii_lowercase();
        if !allow_none_with_reason
            || rest.chars().count() < 3
            || CLOSING_PLACEHOLDERS.contains(&rest_lower.as_str())
        {
            return ClosingDeclarationResult {
                present: true,
                value: trimmed.to_owned(),
                substantive: false,
                reason: "none-without-reason".to_owned(),
            };
        }
    }
    ClosingDeclarationResult {
        present: true,
        value: trimmed.to_owned(),
        substantive: true,
        reason: "ok".to_owned(),
    }
}

/// Computes the per-task published wrap-up cache file path (`Get-PublishedSummaryPath`).
pub fn get_published_summary_path(hook_input: &Value) -> Option<PathBuf> {
    let ledger = get_stop_ledger_path(&ps_field_str(Some(hook_input), "cwd"))?;
    let keys = get_stop_ledger_keys(hook_input, "summary-state");
    let parent = ledger.parent()?;
    Some(parent.join(format!(
        "published-summary-{}.txt",
        short_hash(&keys.chain_key)
    )))
}

/// Resolves closing evidence for the current task, persisting or combining a published wrap-up.
pub fn get_task_closing_evidence(hook_input: &Value) -> ClosingEvidence {
    let evidence = get_closing_assistant_text(hook_input, DEFAULT_TAIL_BYTES);
    if !evidence.known {
        return evidence;
    }
    if let Some(path) = get_published_summary_path(hook_input) {
        if test_closing_summary_published(&evidence.text) {
            let chars_count = evidence.text.chars().count();
            let slice = if chars_count > MAX_PUBLISHED_SUMMARY_CHARS {
                evidence
                    .text
                    .chars()
                    .skip(chars_count - MAX_PUBLISHED_SUMMARY_CHARS)
                    .collect::<String>()
            } else {
                evidence.text.clone()
            };
            if let Some(parent) = path.parent() {
                let _ = fs::create_dir_all(parent);
            }
            let _ = write_utf8_no_bom(&path, &slice);
        } else if test_task_summary_already_published(hook_input)
            && let Ok(published) = fs::read_to_string(&path)
        {
            return ClosingAssistantText {
                text: format!("{}\n{}", evidence.text, published),
                source: format!("{}+published", evidence.source),
                known: true,
            };
        }
    }
    evidence
}

/// Scans a Claude JSONL transcript into ordered prompt, skill, read, write, synapse, shell, and CBM events.
pub fn get_transcript_tool_evidence(path: &Path, max_bytes: u64) -> TranscriptToolEvidence {
    let none = TranscriptToolEvidence {
        ok: false,
        partial: false,
        events: Vec::new(),
    };
    let Ok(meta) = fs::metadata(path) else {
        return none;
    };
    if !meta.is_file() {
        return none;
    }
    if meta.len() > max_bytes {
        return TranscriptToolEvidence {
            ok: true,
            partial: true,
            events: Vec::new(),
        };
    }
    let Ok(file) = File::open(path) else {
        return none;
    };
    let Ok(strip_tag_re) = RegexBuilder::new(
        r"<system-reminder>.*?</system-reminder>|<command-[a-z-]+>.*?</command-[a-z-]+>",
    )
    .case_insensitive(true)
    .dot_matches_new_line(true)
    .build() else {
        return none;
    };
    let Ok(synapse_re) = RegexBuilder::new(
        r"^mcp__[A-Za-z0-9_.\-]*synapse[A-Za-z0-9_.\-]*__memory_(digest|retrieve|write)$",
    )
    .case_insensitive(true)
    .build() else {
        return none;
    };
    let Ok(cbm_re) = RegexBuilder::new(
        r"^mcp__[A-Za-z0-9_.\-]*codebase[-_]?memory[A-Za-z0-9_.\-]*__([A-Za-z0-9_]+)$",
    )
    .case_insensitive(true)
    .build() else {
        return none;
    };

    let mut events = Vec::new();
    let mut tool_ids: Vec<(usize, String)> = Vec::new();
    let mut failed_tools = HashSet::new();
    let mut reader = BufReader::new(file.take(max_bytes.saturating_add(1)));
    let mut raw_bytes = Vec::new();
    let mut total_bytes = 0u64;
    loop {
        raw_bytes.clear();
        let Ok(n) = reader.read_until(b'\n', &mut raw_bytes) else {
            return none;
        };
        if n == 0 {
            break;
        }
        total_bytes = total_bytes.saturating_add(n as u64);
        if total_bytes > max_bytes {
            return none;
        }
        let Ok(line) = std::str::from_utf8(&raw_bytes) else {
            continue;
        };
        let Ok(doc) = serde_json::from_str::<Value>(line.trim_start_matches('\u{FEFF}')) else {
            continue;
        };
        if doc.get("isCompactSummary") == Some(&Value::Bool(true)) {
            events.push(TranscriptToolEvent {
                kind: TranscriptEventKind::Compact,
                value: "compact".to_owned(),
                added: String::new(),
            });
            continue;
        }
        let role = doc.get("type").and_then(Value::as_str).unwrap_or("");
        let Some(content) = doc.get("message").and_then(|m| m.get("content")) else {
            continue;
        };
        let parts = content.as_array();
        if let Some(parts) = parts {
            for part in parts {
                if part.get("type").and_then(Value::as_str) == Some("tool_result")
                    && part.get("is_error") == Some(&Value::Bool(true))
                    && let Some(id) = part.get("tool_use_id").and_then(Value::as_str)
                {
                    failed_tools.insert(id.to_owned());
                }
            }
        }
        let is_prompt = role == "user"
            && doc.get("isMeta") != Some(&Value::Bool(true))
            && !parts.is_some_and(|items| {
                items
                    .iter()
                    .any(|part| part.get("type").and_then(Value::as_str) == Some("tool_result"))
            });
        if is_prompt {
            let mut raw_text = String::new();
            if let Some(s) = content.as_str() {
                raw_text.push_str(s);
            } else if let Some(arr) = content.as_array() {
                for part in arr {
                    if part.get("type").and_then(Value::as_str) == Some("text")
                        && let Some(t) = part.get("text").and_then(Value::as_str)
                    {
                        raw_text.push('\n');
                        raw_text.push_str(t);
                    }
                }
            }
            let cleaned = strip_tag_re.replace_all(&raw_text, " ").trim().to_owned();
            if !cleaned.is_empty() {
                events.push(TranscriptToolEvent {
                    kind: TranscriptEventKind::Prompt,
                    value: cleaned,
                    added: String::new(),
                });
            }
            continue;
        }
        if role != "assistant" {
            continue;
        }
        let Some(parts) = content.as_array() else {
            continue;
        };
        for part in parts {
            if part.get("type").and_then(Value::as_str) != Some("tool_use") {
                continue;
            }
            let name = part
                .get("name")
                .or_else(|| part.get("tool_name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let tool_input = part.get("input");
            let get_in = |k: &str| -> String {
                tool_input
                    .and_then(|v| v.get(k))
                    .and_then(Value::as_str)
                    .unwrap_or("")
                    .to_owned()
            };
            let (kind, value) = match name {
                "Skill" => (TranscriptEventKind::Skill, get_in("skill")),
                "Read" => (TranscriptEventKind::Read, get_in("file_path")),
                "Edit" | "Write" | "MultiEdit" | "NotebookEdit" => {
                    let fp = get_in("file_path");
                    let path_val = if fp.is_empty() {
                        get_in("notebook_path")
                    } else {
                        fp
                    };
                    (TranscriptEventKind::Write, path_val)
                }
                "Bash" | "PowerShell" => (TranscriptEventKind::Shell, get_in("command")),
                _ => {
                    if let Some(caps) = synapse_re.captures(name) {
                        let op = caps.get(1).map_or("", |m| m.as_str()).to_ascii_lowercase();
                        (TranscriptEventKind::Synapse, op)
                    } else if let Some(caps) = cbm_re.captures(name) {
                        let op = caps.get(1).map_or("", |m| m.as_str()).to_ascii_lowercase();
                        (TranscriptEventKind::Cbm, op)
                    } else {
                        continue;
                    }
                }
            };
            if value.is_empty() {
                continue;
            }
            let added = if kind == TranscriptEventKind::Write {
                let ns = get_in("new_string");
                let raw_added = if ns.is_empty() { get_in("content") } else { ns };
                raw_added.chars().take(MAX_ADDED_CHARS).collect()
            } else {
                String::new()
            };
            if let Some(id) = part.get("id").and_then(Value::as_str) {
                tool_ids.push((events.len(), id.to_owned()));
            }
            events.push(TranscriptToolEvent { kind, value, added });
        }
    }
    for (index, id) in tool_ids.into_iter().rev() {
        if failed_tools.contains(&id) {
            events.remove(index);
        }
    }
    TranscriptToolEvidence {
        ok: true,
        partial: false,
        events,
    }
}

/// Checks whether a structural index refresh (Graphify or Codebase Memory) ran after 3+ edits.
pub fn get_structural_refresh_finding(
    hook_input: &Value,
    events: &[TranscriptToolEvent],
    refresh_kind: &TranscriptEventKind,
    refresh_pattern: &str,
    exempt_label: &str,
    own_message_pattern: &str,
) -> Option<StructuralRefreshFinding> {
    let cwd = ps_field_str(Some(hook_input), "cwd");
    if cwd.trim().is_empty() {
        return None;
    }
    let refresh_re = Regex::new(refresh_pattern).ok()?;
    let own_re = Regex::new(own_message_pattern).ok()?;
    let ignored_sub_re = RegexBuilder::new(r"^(?:\.ai|\.claude|plans|specs|\.specify)[\\/]")
        .case_insensitive(true)
        .build()
        .ok()?;

    let sep = std::path::MAIN_SEPARATOR;
    let mut root_norm = nhm_core::paths::normalize_path(&cwd)
        .trim_end_matches(['/', '\\'])
        .to_owned();
    root_norm.push(sep);
    let root_lower = root_norm.to_ascii_lowercase();

    let mut prompts: Vec<String> = Vec::new();
    let mut edited: HashSet<String> = HashSet::new();
    let mut last_edit: isize = -1;
    let mut last_refresh: isize = -1;

    for (idx, item) in events.iter().enumerate() {
        let index = (idx + 1) as isize;
        if item.kind == TranscriptEventKind::Prompt {
            if !own_re.is_match(&item.value)
                && crate::scope::test_project_changing_prompt(&item.value)
            {
                prompts.push(item.value.clone());
            }
        } else if &item.kind == refresh_kind && refresh_re.is_match(&item.value) {
            last_refresh = index;
        } else if item.kind == TranscriptEventKind::Write {
            let candidate = Path::new(&item.value);
            let joined = if candidate.is_absolute() {
                candidate.to_path_buf()
            } else {
                Path::new(&cwd).join(candidate)
            };
            let full = nhm_core::paths::normalize_path(&joined.to_string_lossy());
            let (full_cmp, root_cmp) = if cfg!(windows) {
                (full.to_ascii_lowercase(), root_lower.clone())
            } else {
                (full.clone(), root_norm.clone())
            };
            if !full_cmp.starts_with(&root_cmp) {
                continue;
            }
            let rel = &full[root_norm.len()..];
            if ignored_sub_re.is_match(rel) {
                continue;
            }
            edited.insert(full_cmp);
            last_edit = index;
        }
    }

    if prompts.is_empty() || edited.len() < 3 || last_refresh > last_edit {
        return None;
    }

    let closing = get_task_closing_evidence(hook_input);
    if closing.known {
        let decl = test_closing_declaration(&closing.text, exempt_label, true);
        if decl.present
            && let Ok(exempt_re) =
                RegexBuilder::new(r"^not[ \t]+refreshed[ \t]*[-:][ \t]*(.*\S.*)$")
                    .case_insensitive(true)
                    .build()
            && let Some(caps) = exempt_re.captures(decl.value.trim())
            && caps.get(1).is_some_and(|m| m.as_str().trim().len() >= 6)
        {
            return None;
        }
    }

    let ws_re = Regex::new(r"\s+").ok()?;
    let flat = ws_re.replace_all(&prompts[0], " ");
    let first_prompt = if flat.chars().count() > 120 {
        format!("{}...", flat.chars().take(120).collect::<String>())
    } else {
        flat.into_owned()
    };
    let mut hashes: Vec<String> = prompts.iter().map(|p| short_hash(p)).collect();
    hashes.sort();
    let session_id = ps_field_str(Some(hook_input), "session_id");
    let fingerprint = short_hash(&format!("{session_id}|{}", hashes.join(",")));
    Some(StructuralRefreshFinding {
        edit_count: edited.len(),
        first_prompt,
        fingerprint,
    })
}

/// Emits `true` the first time `fingerprint` is seen for `(name, cwd)`, persisting it.
pub fn test_new_gate_fingerprint(name: &str, cwd: &str, fingerprint: &str) -> bool {
    let Some(dir) = hookmaker_state_dir() else {
        return true;
    };
    let path = dir.join(format!(
        "{name}-gate-{}.txt",
        crate::stop_ledger::get_local_project_key(cwd)
    ));
    if let Ok(existing) = fs::read_to_string(&path)
        && existing.trim() == fingerprint
    {
        return false;
    }
    if fs::create_dir_all(&dir).is_ok() {
        let _ = write_utf8_no_bom(&path, fingerprint);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn closing_declaration_ignores_fences_and_rejects_placeholders() {
        let text = "```md\nSkills used: real-skill\n```\n> MCP used: quoted\nMCP used: tbd\nSkills used: none - pure Rust edit";
        let mcp = test_closing_declaration(text, r"MCP[ \t]+used", true);
        assert!(mcp.present);
        assert!(!mcp.substantive);
        assert_eq!(mcp.reason, "placeholder");

        let skills = test_closing_declaration(text, r"Skills[ \t]+used", true);
        assert!(skills.present);
        assert!(skills.substantive);
        assert_eq!(skills.reason, "ok");
    }

    #[test]
    fn summary_label_detection_handles_bidi_and_inline_code() {
        assert!(test_additional_summary_label(
            "hello DONE: ok",
            "DONE|REMAINING"
        ));
        assert!(!test_additional_summary_label(
            "hello `DONE:` ok",
            "DONE|REMAINING"
        ));
    }
}

#[cfg(test)]
#[path = "../tests/coverage_cases/evidence.rs"]
mod coverage_evidence_tests;
