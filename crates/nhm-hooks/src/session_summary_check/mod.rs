//! Port of `hooks/Session-Summary-Check/Session-Summary-Check.ps1`.
//!
//! Delivers the closing `DONE:` / `REMAINING:` wrap-up requirement before tasks
//! (`SessionStart` / `UserPromptSubmit`) with atomic delivery reservations, and
//! silently records closing observations on `Stop` / `SubagentStop`.

pub mod generation;
pub mod generation_schema;

use std::collections::BTreeSet;
use std::fs;
use std::sync::LazyLock;

use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use nhm_protocol::delivery::{get_delivery_identity, invoke_delivery_claim};
use nhm_protocol::reply_lang::{get_reply_language_line, update_reply_language};
use nhm_protocol::stop_ledger::{get_stop_project_key, get_stop_session_gate_history};
use regex::Regex;

use crate::common::{
    hookmaker_state_dir, is_injected_prompt_text, message_output, read_hook_env_for, silent_output,
};
use generation::{observe_generation_summary, read_generation_failure_once};

const DEFAULT_COOLDOWN_MINUTES: i64 = 15;
const MAX_COOLDOWN_MINUTES: i64 = 1_440;

static RE_NON_ALNUM: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"[^A-Za-z0-9]+").ok());

/// Returns sorted unique gate names that blocked earlier in this session.
pub fn get_blocked_gate_names(cwd: &str, project_key: &str, session_id: &str) -> Vec<String> {
    if session_id.trim().is_empty() {
        return Vec::new();
    }
    let mut names: BTreeSet<String> = BTreeSet::new();
    for hook in get_stop_session_gate_history(cwd, session_id) {
        let safe = match RE_NON_ALNUM.as_ref() {
            Some(re) => re.replace_all(&hook, "").into_owned(),
            None => hook.chars().filter(char::is_ascii_alphanumeric).collect(),
        };
        if !safe.trim().is_empty() {
            names.insert(safe);
        }
    }

    if let Some(dir) = hookmaker_state_dir()
        && dir.is_dir()
        && let Ok(entries) = fs::read_dir(&dir)
    {
        let prefix = "StopBlock-";
        let suffix = format!("-{project_key}.txt");
        for entry in entries.flatten() {
            let path = entry.path();
            if !path.is_file() {
                continue;
            }
            let Some(fname) = path.file_name().and_then(|n| n.to_str()) else {
                continue;
            };
            if !fname.starts_with(prefix) || !fname.ends_with(&suffix) {
                continue;
            }
            let Ok(recorded) = fs::read_to_string(&path) else {
                continue;
            };
            if recorded.trim() != session_id {
                continue;
            }
            let stem_len = fname.len() - ".txt".len();
            let min_len = prefix.len() + project_key.len() + 1;
            if stem_len <= min_len {
                continue;
            }
            let gate_name = &fname[prefix.len()..(stem_len - project_key.len() - 1)];
            if !gate_name.trim().is_empty() {
                names.insert(gate_name.to_owned());
            }
        }
    }
    names.into_iter().collect()
}

/// Evaluates `Session-Summary-Check` for the supplied hook payload.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let event_raw = input.event_name_str().trim();
    let event_name = if event_raw.is_empty() {
        "SessionStart"
    } else {
        event_raw
    };
    let is_stop_event = event_name == "Stop" || event_name == "SubagentStop";
    if !is_stop_event && event_name != "SessionStart" && event_name != "UserPromptSubmit" {
        return silent_output(event_name, client);
    }

    let val = input.to_value();
    if is_stop_event {
        observe_generation_summary(&val, None);
        return silent_output(event_name, client);
    }

    let cwd = input.cwd_str();
    let session_id = input.session_id_str();
    let project_key = nhm_protocol::stop_ledger::get_local_project_key(cwd);
    let state_key = get_stop_project_key(cwd);

    let mut language_line = String::new();
    if event_name == "UserPromptSubmit" {
        if !is_injected_prompt_text(input.prompt_str())
            && update_reply_language(Some(&val)) == "persian"
        {
            language_line = nhm_protocol::reply_lang::REPLY_LANGUAGE_LINE.to_owned();
        }
    } else if matches!(input.source.as_deref(), Some("compact" | "resume")) {
        language_line = get_reply_language_line(Some(&val), "");
    }

    let warn = |warning: String| {
        let text = if language_line.is_empty() {
            warning
        } else {
            format!("{language_line}\n{warning}")
        };
        system_warning_out(text, client)
    };
    let config = read_hook_env_for("Session-Summary-Check");
    let cooldown_minutes = config
        .get("COOLDOWN_MINUTES")
        .and_then(|raw| raw.trim().parse::<i64>().ok())
        .filter(|&v| (0..=MAX_COOLDOWN_MINUTES).contains(&v))
        .unwrap_or(DEFAULT_COOLDOWN_MINUTES);

    let Some(sdir) = hookmaker_state_dir() else {
        return warn(
            "SESSION SUMMARY: reservation UNVERIFIED: state-unavailable; no completion.".to_owned(),
        );
    };
    let claim_path = sdir.join(format!("SessionSummary-{state_key}.txt.claims.json"));
    let identity = get_delivery_identity(&val);
    let claim = match invoke_delivery_claim(
        &claim_path,
        &identity,
        "session-summary-policy-v2",
        cooldown_minutes,
        event_name == "SessionStart",
    ) {
        Ok(outcome) => outcome,
        Err(reason) => {
            return warn(format!(
                "SESSION SUMMARY: reservation UNVERIFIED: {reason}; no completion."
            ));
        }
    };
    if !claim.ok {
        return warn(format!(
            "SESSION SUMMARY: reservation UNVERIFIED: {}; no completion.",
            claim.reason
        ));
    }
    if !claim.admitted {
        if !language_line.is_empty() {
            return message_output(
                event_name,
                HookResultKind::Context,
                "Session-Summary-Check",
                language_line,
                client,
            );
        }
        return silent_output(event_name, client);
    }

    let blocked = get_blocked_gate_names(cwd, &project_key, session_id);
    let mut lines: Vec<String> = Vec::new();
    if !language_line.is_empty() {
        lines.push(language_line);
        lines.push(String::new());
    }
    lines.push("Session-Summary-Check: advisory, one brief wrap-up at task end. Put both completed and remaining status lines in bold plain Markdown paragraphs (**...**), never in a fenced or indented code block, box, blockquote, table, or inline join using |, /, or ;. Leave 1 blank line before the completed paragraph, 2 full blank lines between the paragraphs, and 1 blank line after the remaining paragraph. Match both labels and text to the user's conversation language. Use plain everyday language and minimal prose. Skip filler; account for each numbered item.".to_owned());
    lines.push("Published: fix changed claims once, no second wrap-up. Verify memory/Git/exact-SHA CI/docs/tests/cleanup/secrets or state gap.".to_owned());
    lines.push("English: **DONE: verified work/checks/gates.** and **REMAINING: open required items/blockers/untested paths with reasons.** Persian: **انجام شد: کارهای تأییدشده.** and **باقی‌مانده: کارهای باز و علت آن‌ها.** Use natural equivalents in other languages. History != open gate. Follow these paragraphs with plain English technical footer lines (Spec Kit:, MCP used:, Skills used:).".to_owned());

    let past_failure = read_generation_failure_once(&val);
    if !past_failure.trim().is_empty() {
        lines.push(String::new());
        lines.push(format!("NOTED ONCE: wrap-up UNVERIFIED ({past_failure})."));
        lines.push("Already displayed; no action.".to_owned());
    }

    if !blocked.is_empty() {
        lines.push(String::new());
        lines.push(format!(
            "Blocked earlier in this session: {}.",
            blocked.join(", ")
        ));
        lines.push("Historical markers != current open gates.".to_owned());
        lines.push("Recheck each: resolved -> DONE; unresolved -> REMAINING.".to_owned());
    }

    message_output(
        event_name,
        HookResultKind::Context,
        "Session-Summary-Check",
        lines.join("\n"),
        client,
    )
}

fn system_warning_out(msg: String, client: Option<ClientId>) -> HookOutput {
    let mut out = HookOutput::new("Stop", HookResultKind::Advisory).with_message(msg);
    if let Some(c) = client {
        out = out.with_client(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::generation::test_generation_summary_text;
    use super::generation_schema::test_generation_key_shape;
    use serde_json::json;

    #[test]
    fn validates_summary_text_english_and_persian() {
        for text in [
            "**DONE: fixed bug**\n\n\n**REMAINING: none**",
            "**DONE: fixed bug**\n\n**REMAINING: none**",
            "**انجام شد: کار تمام شد**\n\n\n**باقی‌مانده: موردی نماند**",
            "\u{200f}\u{2067}**انجام شده: کار تمام شد**\u{2069}\n\n\n\u{200f}\u{2067}**باقی‌مانده: موردی نماند**\u{2069}",
            "**چی شد: کار تمام شد**\n\n\n**چی موند: موردی نماند**",
            "**Выполнено: исправлена ошибка**\n\n\n**Осталось: ничего**",
            "Fixed the hook.\r\n\r\n**DONE: fixed bug**\r\n\r\n\r\n**REMAINING: none**\r\n\r\nSpec Kit: CHAIN",
        ] {
            assert!(test_generation_summary_text(text), "{text}");
        }
        for text in [
            "DONE: fixed bug\nREMAINING: none",
            "**DONE: fixed bug**\n**REMAINING: none**",
            "DONE: fixed bug\n\n\nREMAINING: none",
            "**DONE:** fixed bug\n\n\n**REMAINING:** none",
            "**DONE: TBD**\n\n\n**REMAINING: none**",
            "```md\n**DONE: x**\n\n\n**REMAINING: y**\n```",
            "> **DONE: x**\n\n\n> **REMAINING: y**",
            "    **DONE: x**\n\n\n    **REMAINING: y**",
            "\t**DONE: x**\n\n\n\t**REMAINING: y**",
            "<div class=\"box\">\n\n**DONE: x**\n\n\n**REMAINING: y**\n\n</div>",
            "<pre>\n\n**DONE: x**\n\n\n**REMAINING: y**\n\n</pre>",
            "| **DONE: x** |\n\n\n| **REMAINING: y** |",
            "- **DONE: x**\n\n\n- **REMAINING: y**",
            "### **DONE: x**\n\n\n### **REMAINING: y**",
            "Text before\n**DONE: x**\n\n\n**REMAINING: y**",
            "**DONE: x**\n\n\n**REMAINING: y**\nSpec Kit: CHAIN",
            "**DONE: x**\n\nOther prose\n\n**REMAINING: y**",
            "**DONE: x** | **REMAINING: y**\n\n\n**REMAINING: open**",
            "**DONE: fixed bug | REMAINING: none**\n\n\n**REMAINING: open**",
            "**DONE: fixed bug / REMAINING: none**\n\n\n**REMAINING: open**",
            "**DONE: fixed bug ; REMAINING: none**\n\n\n**REMAINING: open**",
            "**DONE: fixed bug | REMAINING - none**\n\n\n**REMAINING: open**",
            "**انجام شد: کار تمام شد | باقی‌مانده: هیچ**\n\n\n**باقی‌مانده: بررسی**",
            "**Выполнено: исправлено / Осталось — ничего**\n\n\n**Осталось: проверить**",
            "**DONE: fixed bug**\n\n\n**باقی‌مانده: موردی نماند**",
        ] {
            assert!(!test_generation_summary_text(text), "{text}");
        }
    }

    #[test]
    fn validates_generation_key_shape() {
        assert!(
            test_generation_key_shape(&json!({"taskId": "task_1-a.b", "actor": "main"})).is_ok()
        );
        assert!(test_generation_key_shape(&json!({"taskId": "bad id!", "actor": "main"})).is_err());
    }
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/generation_document.rs"]
mod coverage_generation_document;
