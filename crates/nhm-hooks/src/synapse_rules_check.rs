//! Port of `hooks/Synapse-Rules-Check/Synapse-Rules-Check.ps1`.

use std::fs;
use std::path::{Path, PathBuf};

use nhm_core::hash::short_hash;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use nhm_protocol::evidence::{
    TranscriptEventKind, get_task_closing_evidence, get_transcript_tool_evidence,
    test_closing_declaration,
};
use regex::Regex;

use crate::common::{
    GateReceiptGuard, StopTarget, hookmaker_state_dir, message_output, read_hook_env_for,
    read_transcript_tail, silent_output, stop_block_output, test_stop_stand_down,
};

const HOOK_NAME: &str = "Synapse-Rules-Check";
const DEFAULT_MAX_TRANSCRIPT_BYTES: u64 = 20_000_000;
const USER_PROMPT_TAIL_BYTES: usize = 262_144;

fn is_synapse_configured(synapse_home: &str) -> bool {
    let mut saw_env_home = false;
    for key in ["HOME", "USERPROFILE"] {
        if let Ok(val) = std::env::var(key)
            && !val.trim().is_empty()
        {
            saw_env_home = true;
            if Path::new(&val)
                .join(".synapse")
                .join("synapse.db")
                .is_file()
            {
                return true;
            }
        }
    }
    if !saw_env_home
        && let Some(home) = dirs::home_dir()
        && home.join(".synapse").join("synapse.db").is_file()
    {
        return true;
    }
    !synapse_home.trim().is_empty() && Path::new(synapse_home).is_dir()
}

fn is_ignored_rel(rel: &str) -> bool {
    let lower = rel.replace('\\', "/").to_ascii_lowercase();
    for prefix in [".ai/", ".claude/", "plans/", "specs/", ".specify/"] {
        if lower.starts_with(prefix) {
            return true;
        }
    }
    false
}

/// Executes `Synapse-Rules-Check` for the supplied hook input and resolved client.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let raw_event = input.hook_event_name.as_deref().unwrap_or("").trim();
    let event_name = if raw_event.is_empty() {
        "SessionStart"
    } else {
        raw_event
    };
    if !matches!(
        event_name,
        "SessionStart" | "UserPromptSubmit" | "Stop" | "SubagentStop"
    ) || event_name == "SubagentStop"
    {
        return silent_output(event_name, client);
    }
    if event_name == "Stop" && input.stop_hook_active.unwrap_or(false) {
        return silent_output(event_name, client);
    }

    let config = read_hook_env_for(HOOK_NAME);
    let synapse_home = config.get("SYNAPSE_HOME").map(String::as_str).unwrap_or("");
    if !is_synapse_configured(synapse_home) {
        return silent_output(event_name, client);
    }

    let cwd = input.cwd_str();
    let session_id = input.session_id.as_deref().unwrap_or("");
    let project_key = short_hash(&cwd.to_ascii_lowercase());
    let state_dir = hookmaker_state_dir();

    if event_name == "SessionStart" {
        let note = "Synapse-Rules-Check: ENFORCED at Stop. (1) Before first edit: memory_digest once with tokenBudget, index id/type/preview then full task matches; memory_retrieve minScore0.65 OR project:<slug> tags, never both. (2) Before close: memory_write facts/decisions/commands (entityKey/project tag), or `Synapse: none - <reason>`. Recall != canonical policy or consent; no secrets.";
        return message_output(
            event_name,
            HookResultKind::Context,
            HOOK_NAME,
            note.to_owned(),
            client,
        );
    }

    if event_name == "UserPromptSubmit" {
        if config.get("MID_SESSION_REMINDER").map(String::as_str) == Some("0")
            || session_id.is_empty()
        {
            return silent_output(event_name, client);
        }
        let transcript = input.transcript_path.as_deref().unwrap_or("");
        let tail_text = if transcript.is_empty() {
            String::new()
        } else {
            read_transcript_tail(Path::new(transcript), USER_PROMPT_TAIL_BYTES).unwrap_or_default()
        };
        let consulted = Regex::new(
            r#"(?i)"(?:name|tool_name)"[ \t]*:[ \t]*"mcp__[A-Za-z0-9_.\-]*synapse[A-Za-z0-9_.\-]*__memory_(digest|retrieve|write)""#,
        )
        .ok()
        .is_some_and(|re| re.is_match(&tail_text));
        let worked = Regex::new(r#""name"[ \t]*:[ \t]*"(Write|Edit|MultiEdit|NotebookEdit)""#)
            .ok()
            .is_some_and(|re| re.is_match(&tail_text));
        if consulted || !worked {
            return silent_output(event_name, client);
        }
        let Some(ref dir) = state_dir else {
            return silent_output(event_name, client);
        };
        let mid_path = dir.join(format!("SynapseRulesCheck-mid-{project_key}.txt"));
        let mid_key = short_hash(&format!("{session_id}|mid|unread-after-work"));
        if let Ok(prev) = fs::read_to_string(&mid_path)
            && prev.trim() == mid_key
        {
            return silent_output(event_name, client);
        }
        if fs::create_dir_all(dir).is_err() || fs::write(&mid_path, &mid_key).is_err() {
            return silent_output(event_name, client);
        }
        return message_output(
            event_name,
            HookResultKind::Context,
            HOOK_NAME,
            "SYNAPSE: files changed without store read. Run `memory_digest` + `tokenBudget`, read matches.".to_owned(),
            client,
        );
    }

    let guard = GateReceiptGuard::start(input, HOOK_NAME);
    if test_stop_stand_down(input, HOOK_NAME) || cwd.trim().is_empty() {
        return guard.finish(silent_output(event_name, client));
    }

    let max_bytes = config
        .get("MAX_TRANSCRIPT_BYTES")
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&v| v >= 100_000)
        .unwrap_or(DEFAULT_MAX_TRANSCRIPT_BYTES);
    let transcript = input.transcript_path.as_deref().unwrap_or("");
    let evidence = get_transcript_tool_evidence(Path::new(transcript), max_bytes);
    if !evidence.ok || evidence.partial {
        return guard.finish(silent_output(event_name, client));
    }

    let root = Path::new(cwd);
    let root_norm = root
        .to_string_lossy()
        .replace('\\', "/")
        .to_ascii_lowercase();
    let root_prefix = format!("{}/", root_norm.trim_end_matches('/'));

    let mut first_edit: Option<usize> = None;
    let mut first_read: Option<usize> = None;
    let mut edit_count = 0usize;
    let mut wrote = false;

    for (idx, ev) in evidence.events.iter().enumerate() {
        match ev.kind {
            TranscriptEventKind::Synapse => {
                if first_read.is_none() {
                    first_read = Some(idx);
                }
                if ev.value == "write" {
                    wrote = true;
                }
            }
            TranscriptEventKind::Write => {
                let p = Path::new(&ev.value);
                let full: PathBuf = if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    root.join(p)
                };
                let full_norm = full
                    .to_string_lossy()
                    .replace('\\', "/")
                    .to_ascii_lowercase();
                if let Some(rel) = full_norm.strip_prefix(&root_prefix)
                    && !is_ignored_rel(rel)
                {
                    edit_count += 1;
                    if first_edit.is_none() {
                        first_edit = Some(idx);
                    }
                }
            }
            _ => {}
        }
    }

    if edit_count == 0 {
        return guard.finish(silent_output(event_name, client));
    }

    let input_val = input.to_value();
    let mut opt_out = false;
    if !wrote {
        let closing = get_task_closing_evidence(&input_val);
        if closing.known {
            let decl = test_closing_declaration(&closing.text, "Synapse", true);
            if decl.present
                && let Ok(re) = Regex::new(
                    r"(?i)^(?:none|no[ \t]+durable[ \t]+learning)[ \t]*[-:][ \t]*(.*\S.*)$",
                )
                && let Some(caps) = re.captures(decl.value.trim())
                && caps[1].trim().len() >= 6
            {
                opt_out = true;
            }
        }
    }

    let missing_read = first_read.is_none();
    let missing_write = !wrote && !opt_out;
    let late = matches!((first_read, first_edit), (Some(r), Some(e)) if r > e);
    if !missing_read && !missing_write && !late {
        return guard.finish(silent_output(event_name, client));
    }

    let fp = short_hash(&format!(
        "{session_id}|{missing_read}|{missing_write}|{late}"
    ));
    if let Some(ref dir) = state_dir {
        let gate_path = dir.join(format!("SynapseRulesCheck-gate-{project_key}.txt"));
        if let Ok(prev) = fs::read_to_string(&gate_path)
            && prev.trim() == fp
        {
            return guard.finish(silent_output(event_name, client));
        }
        let _ = fs::create_dir_all(dir);
        let _ = fs::write(&gate_path, &fp);
    }

    if !missing_read && !missing_write {
        let msg = format!(
            "Synapse-Rules-Check: read after first of {edit_count} edits. Next session: memory_digest first."
        );
        return guard.finish(message_output(
            event_name,
            HookResultKind::Advisory,
            HOOK_NAME,
            msg,
            client,
        ));
    }

    let mut lines = vec![format!("SYNAPSE RULES CHECK: {edit_count} project edits.")];
    if missing_read {
        lines.push(
            "Read duty: no memory_digest/memory_retrieve. Run `memory_digest` with `tokenBudget`."
                .to_owned(),
        );
    }
    if missing_write {
        lines.push("Write duty: no memory_write. Save facts/decisions (entityKey+project tag; no secrets), or `Synapse: none - <reason>`.".to_owned());
    }

    let out = stop_block_output(
        input,
        StopTarget {
            hook_name: HOOK_NAME,
            event_name,
            finding_fingerprint: &fp,
            condition: "required-workflow",
        },
        lines.join("\n"),
        &config,
        client,
    );
    guard.finish(out)
}
