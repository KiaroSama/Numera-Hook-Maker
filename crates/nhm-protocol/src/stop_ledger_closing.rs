//! Closing assistant evidence and finalization barrier (`hooks/_stoplib.ps1`, part 2).
//!
//! Splits transcript inspection and wrap-up tracking from `stop_ledger.rs` so each
//! file stays well under the size ceiling.

use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

use nhm_core::json_io::field;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::delivery::{ps_field_str, utc_now_iso, value_to_ps_bool};
use crate::stop_ledger::{
    get_stop_event_id, get_stop_ledger_keys, get_stop_ledger_path, insert_ledger_map_entry,
    invoke_stop_ledger_update, read_stop_ledger, resolve_stop_chain,
};

const MAX_TAIL_BYTES: i64 = 1_048_576;

/// Closing assistant message extracted from event payload or transcript tail (`Get-ClosingAssistantText`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ClosingAssistantText {
    pub text: String,
    pub source: String,
    pub known: bool,
}

impl ClosingAssistantText {
    fn unknown() -> Self {
        Self {
            text: String::new(),
            source: String::new(),
            known: false,
        }
    }
}

/// Returns the transcript path for the current Stop or SubagentStop (`Get-EvidenceTranscriptPath`).
pub fn get_evidence_transcript_path(hook_input: &Value) -> String {
    let field_name = if ps_field_str(Some(hook_input), "hook_event_name") == "SubagentStop" {
        "agent_transcript_path"
    } else {
        "transcript_path"
    };
    match field(Some(hook_input), field_name) {
        Some(Value::String(s)) => s.clone(),
        _ => String::new(),
    }
}

/// Extracts the newest assistant message text from JSONL transcript lines (`Get-LastAssistantTextFromJsonl`).
pub fn get_last_assistant_text_from_jsonl(tail: &str, truncated: bool) -> Option<String> {
    if tail.trim().is_empty() {
        return None;
    }
    let mut lines: Vec<&str> = tail.split('\n').collect();
    if truncated {
        if lines.len() <= 1 {
            return None;
        }
        lines.remove(0);
    }

    for raw_line in lines.into_iter().rev() {
        let line = raw_line.trim().trim_start_matches('\u{FEFF}');
        if line.is_empty() {
            continue;
        }
        let Ok(record) = serde_json::from_str::<Value>(line) else {
            return None;
        };
        if !record.is_object() {
            return None;
        }
        let record_type = ps_field_str(Some(&record), "type");
        let message: Option<&Value> = match record_type.as_str() {
            "user" => return None,
            "assistant" => field(Some(&record), "message"),
            "response_item" => {
                let payload = field(Some(&record), "payload");
                if ps_field_str(payload, "type") != "message"
                    || ps_field_str(payload, "role") != "assistant"
                {
                    return None;
                }
                payload
            }
            "event_msg" => {
                let payload = field(Some(&record), "payload");
                if ps_field_str(payload, "type") != "agent_message" {
                    return None;
                }
                if let Some(Value::String(msg)) = field(payload, "message")
                    && !msg.trim().is_empty()
                {
                    return Some(msg.clone());
                }
                return None;
            }
            "progress" | "file-history-snapshot" | "queue-operation" => continue,
            _ => return None,
        };

        let content = field(message, "content");
        let mut parts: Vec<String> = Vec::new();
        match content {
            Some(Value::String(s)) => parts.push(s.clone()),
            Some(Value::Array(blocks)) => {
                for block in blocks {
                    if let Some(s) = block.as_str() {
                        parts.push(s.to_owned());
                        continue;
                    }
                    let kind = ps_field_str(Some(block), "type");
                    if matches!(kind.as_str(), "text" | "output_text")
                        && let Some(Value::String(text)) = field(Some(block), "text")
                    {
                        parts.push(text.clone());
                    }
                }
            }
            Some(block) if block.is_object() => {
                let kind = ps_field_str(Some(block), "type");
                if matches!(kind.as_str(), "text" | "output_text")
                    && let Some(Value::String(text)) = field(Some(block), "text")
                {
                    parts.push(text.clone());
                }
            }
            _ => {}
        }

        let answer = parts.join("\n");
        if answer.trim().is_empty() {
            return None;
        }
        return Some(answer);
    }

    None
}

/// Resolves the closing assistant text from `last_assistant_message` or transcript tail (`Get-ClosingAssistantText`).
pub fn get_closing_assistant_text(hook_input: &Value, tail_bytes: i64) -> ClosingAssistantText {
    if let Some(obj) = hook_input.as_object()
        && obj.contains_key("last_assistant_message")
    {
        return match obj.get("last_assistant_message") {
            Some(Value::String(direct)) if !direct.trim().is_empty() => ClosingAssistantText {
                text: direct.clone(),
                source: "event".to_owned(),
                known: true,
            },
            _ => ClosingAssistantText::unknown(),
        };
    }

    if tail_bytes <= 0 || tail_bytes > MAX_TAIL_BYTES {
        return ClosingAssistantText::unknown();
    }
    let path = get_evidence_transcript_path(hook_input);
    if path.trim().is_empty() {
        return ClosingAssistantText::unknown();
    }

    let Ok(mut file) = nhm_core::verified_file::open_regular(Path::new(&path)) else {
        return ClosingAssistantText::unknown();
    };
    let Ok(meta) = file.metadata() else {
        return ClosingAssistantText::unknown();
    };
    let length = meta.len();
    let mtime = meta.modified().ok();
    let take = (tail_bytes as u64).min(length) as usize;
    if take == 0 {
        return ClosingAssistantText::unknown();
    }
    let truncated = length > take as u64;
    if truncated && file.seek(SeekFrom::End(-(take as i64))).is_err() {
        return ClosingAssistantText::unknown();
    }

    let mut buffer = vec![0u8; take];
    let mut filled = 0usize;
    while filled < take {
        match file.read(&mut buffer[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(_) => return ClosingAssistantText::unknown(),
        }
    }
    let Ok(after_meta) = file.metadata() else {
        return ClosingAssistantText::unknown();
    };
    if filled != take || after_meta.len() != length || after_meta.modified().ok() != mtime {
        return ClosingAssistantText::unknown();
    }

    let mut offset = 0usize;
    if truncated {
        while offset < filled && buffer[offset] != b'\n' {
            offset += 1;
        }
        offset += 1;
    }
    if offset >= filled {
        return ClosingAssistantText::unknown();
    }
    let Ok(tail) = std::str::from_utf8(&buffer[offset..filled]) else {
        return ClosingAssistantText::unknown();
    };

    let Some(answer) = get_last_assistant_text_from_jsonl(tail, false) else {
        return ClosingAssistantText::unknown();
    };
    ClosingAssistantText {
        text: answer,
        source: "transcript".to_owned(),
        known: true,
    }
}

/// Checks whether closing assistant text published both `DONE:` and `REMAINING:` (`Test-ClosingSummaryPublished`).
pub fn test_closing_summary_published(text: &str) -> bool {
    if text.trim().is_empty() {
        return false;
    }
    get_summary_declaration_line(text, "DONE").is_some()
        && get_summary_declaration_line(text, "REMAINING").is_some()
}

fn get_summary_declaration_line(text: &str, label: &str) -> Option<String> {
    let pattern = format!(
        r"(?i)^ {{0,3}}(?:[-+*#]+[ \t]+)?(?:\*{{1,2}}|_{{1,2}})?{label}(?:\*{{1,2}}|_{{1,2}})?[ \t]*(?::(.*)|$)$"
    );
    let decl_re = Regex::new(&pattern).ok()?;
    let fence_re = Regex::new(r"^ {0,3}(`{3,}|~{3,})(.*)$").ok()?;
    let bidi_prefix_re = Regex::new(r"^[\u{200f}\u{2067}]+").ok()?;
    let bidi_suffix_re = Regex::new(r"\u{2069}[ \t]*$").ok()?;
    let line_break_re = Regex::new(r"\r?\n").ok()?;
    let quote_re = Regex::new(r"^[ \t]*>").ok()?;
    let indent_re = Regex::new(r"^(?: {4}|\t)").ok()?;

    let mut fence_char: Option<u8> = None;
    let mut fence_len: usize = 0;

    for raw in line_break_re.split(text) {
        let stripped = bidi_prefix_re.replace(raw, "");
        let line = bidi_suffix_re.replace(&stripped, "");
        if quote_re.is_match(&line) || indent_re.is_match(&line) {
            continue;
        }
        if let Some(caps) = fence_re.captures(&line) {
            let marker = caps.get(1).map_or("", |m| m.as_str());
            let rest = caps.get(2).map_or("", |m| m.as_str());
            let marker_byte = marker.as_bytes().first().copied();
            if fence_char.is_none() {
                fence_char = marker_byte;
                fence_len = marker.len();
            } else if marker_byte == fence_char
                && marker.len() >= fence_len
                && rest.trim().is_empty()
            {
                fence_char = None;
                fence_len = 0;
            }
            continue;
        }
        if fence_char.is_some() {
            continue;
        }
        if let Some(caps) = decl_re.captures(&line) {
            let value = caps.get(1).map_or("", |m| m.as_str()).to_owned();
            if test_additional_summary_label(&value) {
                continue;
            }
            return Some(value);
        }
    }
    None
}

fn test_additional_summary_label(text: &str) -> bool {
    let Ok(quote_span_re) = Regex::new(r#"`[^`]*`|"[^"]*"|'[^']*'|\u{00ab}[^\u{00bb}]*\u{00bb}"#)
    else {
        return false;
    };
    let unquoted = quote_span_re.replace_all(text, " ");
    let Ok(label_re) = Regex::new(r"(?i)(?:DONE|REMAINING)(?:\*{1,2}|_{1,2})?[ \t]*:") else {
        return false;
    };
    for m in label_re.find_iter(&unquoted) {
        let start = m.start();
        let preceded_by_word = unquoted[..start]
            .chars()
            .next_back()
            .is_some_and(|c| c.is_alphanumeric() || c == '_');
        if !preceded_by_word {
            return true;
        }
    }
    false
}

/// Records that the current task published its wrap-up (`Set-TaskSummaryPublished`).
pub fn set_task_summary_published(hook_input: &Value) {
    let Some(path) = get_stop_ledger_path(&ps_field_str(Some(hook_input), "cwd")) else {
        return;
    };
    let keys = get_stop_ledger_keys(hook_input, "summary-state");
    let is_continuation = value_to_ps_bool(field(Some(hook_input), "stop_hook_active"));
    let event_id = get_stop_event_id(hook_input);
    let session = ps_field_str(Some(hook_input), "session_id");

    let _ = invoke_stop_ledger_update(&path, &session, |ledger| {
        let mut chain = resolve_stop_chain(ledger, &keys.chain_key, is_continuation, &event_id)?;
        if let Some(obj) = chain.as_object_mut() {
            obj.insert(
                "summaryPublishedUtc".to_owned(),
                Value::String(utc_now_iso()),
            );
        }
        insert_ledger_map_entry(ledger, "chains", &keys.chain_key, chain);
        Ok(())
    });
}

/// Checks whether the current task already published its wrap-up (`Test-TaskSummaryAlreadyPublished`).
pub fn test_task_summary_already_published(hook_input: &Value) -> bool {
    let Some(path) = get_stop_ledger_path(&ps_field_str(Some(hook_input), "cwd")) else {
        return false;
    };
    if !path.is_file() {
        return false;
    }
    let ledger = read_stop_ledger(&path);
    let keys = get_stop_ledger_keys(hook_input, "summary-state");
    let Some(chain) = ledger.get("chains").and_then(|c| c.get(&keys.chain_key)) else {
        return false;
    };
    if ps_field_str(Some(chain), "event") != get_stop_event_id(hook_input) {
        return false;
    }
    !ps_field_str(Some(chain), "summaryPublishedUtc")
        .trim()
        .is_empty()
}

/// Returns the finalization clause attached to Stop blocks (`Get-StopFinalizationClause`).
pub fn get_stop_finalization_clause(hook_input: &Value) -> String {
    let mut published = test_task_summary_already_published(hook_input);
    if !published {
        let evidence = get_closing_assistant_text(hook_input, 262_144);
        if evidence.known && test_closing_summary_published(&evidence.text) {
            published = true;
            set_task_summary_published(hook_input);
        }
    }
    if published {
        "FINALIZATION: DONE / REMAINING already published; CORRECTION only. Resolve named issue, stop; no second wrap-up. Changed published claim? Correct in one line only.".to_owned()
    } else {
        "FINALIZATION: no DONE / REMAINING in correction. Clear remaining gates, then exactly one wrap-up, last.".to_owned()
    }
}

#[cfg(test)]
#[path = "../tests/coverage_cases/stop_ledger_closing.rs"]
mod coverage_stop_ledger_closing_tests;
