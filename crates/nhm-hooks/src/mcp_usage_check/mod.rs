//! Port of `hooks/Mcp-Usage-Check/` (`Mcp-Usage-Check.ps1`,
//! `_connectortriggers.ps1`, `_desktoproute.ps1`).

mod triggers;

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use nhm_core::hash::short_hash;
use nhm_core::json_io::{read_json_file, write_json_file_atomic};
use nhm_core::mcp_disable::{get_project_disabled_mcp_servers, test_mcp_server_disabled};
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind, get_hook_client_id};
use nhm_protocol::delivery::{get_delivery_identity, invoke_delivery_claim};
use nhm_protocol::evidence::{get_task_closing_evidence, test_closing_declaration};
use nhm_protocol::scope::{get_operation_mcp_reminder, test_project_changing_prompt};
use nhm_protocol::stop_ledger_closing::get_evidence_transcript_path;
use regex::Regex;
use serde_json::{Map, Value, json};

use crate::common::{
    GateReceiptGuard, StopTarget, get_suppression_identity, hookmaker_state_dir, message_output,
    read_hook_env_for, read_transcript_tail, silent_output, stop_block_output,
    test_stop_stand_down,
};

use triggers::{
    TRIGGERS, connector_pretool_notes, get_connector_trigger_keys, get_connector_trigger_line,
    get_disabled_connector_prompt_advisory,
};

const HOOK_NAME: &str = "Mcp-Usage-Check";
const RESEARCH_REMINDER: &str = "RESEARCH: substantive task: global-research-rules.md FULL; live official + three GitHub passes -> .ai/RESEARCH/ digest.
- Calls/old notes != research; source failure blocks dependents only. Hook proves nothing.";

fn should_report(
    input: &HookInput,
    gate_path: Option<&Path>,
    event_name: &str,
    token: &str,
) -> bool {
    let Some(gp) = gate_path else {
        return true;
    };
    let scope_ev = if event_name == "PreToolUse" {
        "PreToolUse"
    } else if matches!(event_name, "Stop" | "SubagentStop") {
        "Stop"
    } else {
        event_name
    };
    let mut cpath = gp.as_os_str().to_os_string();
    cpath.push(".claims.json");
    let val = input.to_value();
    let fp = format!("{}|{scope_ev}|{token}", get_suppression_identity(input));
    match invoke_delivery_claim(
        Path::new(&cpath),
        &get_delivery_identity(&val),
        &fp,
        -1,
        false,
    ) {
        Ok(c) => c.admitted,
        Err(_) => false,
    }
}

/// Executes `Mcp-Usage-Check` for the supplied hook input and resolved client.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let raw_event = input.hook_event_name.as_deref().unwrap_or("").trim();
    let event_name = if raw_event.is_empty() {
        "SessionStart"
    } else {
        raw_event
    };
    if !matches!(
        event_name,
        "SessionStart" | "UserPromptSubmit" | "PreToolUse" | "Stop" | "SubagentStop"
    ) {
        return silent_output(event_name, client);
    }

    let guard = GateReceiptGuard::start(input, HOOK_NAME);
    if event_name == "PreToolUse" {
        let tool = input.tool_name.as_deref().unwrap_or("");
        let pre_ok = Regex::new(
            r"(?i)^(?:mcp__(?:Scrapling[-_]?Server|plugin_slint_slint-(?:docs|preview)__|Numera-Gen-mcp__|(?:plugin_[A-Za-z0-9_.\-]*_)?(?:playwright|(?:rust|fast)[-_]?anything|cloudflare)|[A-Za-z0-9_.\-]*(?:computer[-_]?use|agent[-_]?desktop))|computer$|Edit$|Write$|MultiEdit$)",
        )
        .ok()
        .is_some_and(|re| re.is_match(tool));
        if !pre_ok {
            return guard.finish(silent_output(event_name, client));
        }
    }

    if matches!(event_name, "Stop" | "SubagentStop") && test_stop_stand_down(input, HOOK_NAME) {
        return guard.finish(silent_output(event_name, client));
    }

    let config = read_hook_env_for(HOOK_NAME);
    let enforcement = config
        .get("MCP_SUMMARY_ENFORCEMENT")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| matches!(s.as_str(), "advisory" | "block" | "off"))
        .unwrap_or_else(|| "advisory".to_owned());

    let cwd = input.cwd_str();
    let session_id = input.session_id.as_deref().unwrap_or("");
    let project_key = short_hash(&cwd.to_ascii_lowercase());
    let state_dir = hookmaker_state_dir();
    let session_path = state_dir
        .as_ref()
        .map(|d| d.join(format!("McpUsageCheck-{project_key}.json")));
    let gate_path = state_dir
        .as_ref()
        .map(|d| d.join(format!("McpUsageCheck-close-{project_key}.txt")));
    let trigger_path = state_dir
        .as_ref()
        .map(|d| d.join(format!("McpUsageCheck-trigger-{project_key}.json")));
    let requirement = "Final standalone: \"MCP used: <servers>\" or \"MCP used: none - <reason>\".";
    let input_val = input.to_value();

    if event_name == "PreToolUse" {
        let tool = input.tool_name.as_deref().unwrap_or("");
        let disabled = get_project_disabled_mcp_servers(cwd, "", &[]);
        let raw_tail = read_transcript_tail(
            Path::new(&get_evidence_transcript_path(&input_val)),
            262_144,
        )
        .unwrap_or_default();
        let mut pre_notes = Vec::new();
        for pn in connector_pretool_notes(tool, input.tool_input.as_ref(), &raw_tail, &disabled) {
            let tok = if pn.starts_with("DESKTOP ROUTE:") {
                "desktop-route".to_owned()
            } else if pn.starts_with("DESKTOP HEADLESS:") {
                "desktop-headless".to_owned()
            } else {
                format!("pairing|{}", pn.split(':').next().unwrap_or(""))
            };
            if pn.starts_with("DESKTOP HEADED:")
                || should_report(input, gate_path.as_deref(), event_name, &tok)
            {
                pre_notes.push(pn);
            }
        }
        return guard.finish(if pre_notes.is_empty() {
            silent_output(event_name, client)
        } else {
            message_output(
                event_name,
                HookResultKind::Advisory,
                HOOK_NAME,
                pre_notes.join("\n"),
                client,
            )
        });
    }

    if event_name == "SessionStart" {
        let note = format!(
            "Mcp-Usage-Check: advisory connector review (21 live connectors in Steering V105; verify local exposure):\n- BEFORE selection: global-mcp-rules.md/global-mcp-server-contracts.md FULL; research owner FULL, live docs/GitHub -> .ai/RESEARCH/.\n- Smallest verifying connector; else explain none.\n{requirement}"
        );
        return guard.finish(message_output(
            event_name,
            HookResultKind::Context,
            HOOK_NAME,
            note,
            client,
        ));
    }

    if event_name == "UserPromptSubmit" {
        let prompt = input.prompt.as_deref().unwrap_or("");
        let client_str = client
            .or_else(get_hook_client_id)
            .map(|c| c.as_str())
            .unwrap_or("unknown");
        let empty_sdir = Path::new("");
        let op_note = get_operation_mcp_reminder(
            &input_val,
            client_str,
            cwd,
            state_dir.as_deref().unwrap_or(empty_sdir),
        );
        let disabled = get_project_disabled_mcp_servers(cwd, "", &[]);
        let text_only = Regex::new(
            r"(?i)\b(typos?|spelling|misspell\w*|punctuation|wording|rephrase|reword)\b",
        )
        .ok()
        .is_some_and(|re| re.is_match(prompt));
        let trigger_prompt = if text_only { "" } else { prompt };
        let raw_trigger_line = get_connector_trigger_line(trigger_prompt, &disabled, cwd);
        let cur_triggers = get_connector_trigger_keys(trigger_prompt, &disabled, cwd);
        let raw_disabled_note = get_disabled_connector_prompt_advisory(trigger_prompt, &disabled);
        let prompt_hash = short_hash(&format!("{session_id}|{prompt}"));
        let mut same_trigger_prompt = false;

        if let Some(ref tp) = trigger_path {
            let mut sess_map: Map<String, Value> = Map::new();
            if let Ok(old) = read_json_file(tp.to_string_lossy().into_owned())
                && let Some(sessions) = old.get("sessions").and_then(Value::as_object)
            {
                for (k, v) in sessions {
                    if k != session_id {
                        sess_map.insert(k.clone(), v.clone());
                    } else if v.get("promptHash").and_then(Value::as_str) == Some(&prompt_hash) {
                        same_trigger_prompt = true;
                    }
                }
            }
            if !session_id.is_empty() {
                while sess_map.len() >= 16 {
                    if let Some(first) = sess_map.keys().next().cloned() {
                        sess_map.remove(&first);
                    } else {
                        break;
                    }
                }
                sess_map.insert(
                    session_id.to_owned(),
                    json!({ "triggers": cur_triggers, "promptHash": prompt_hash }),
                );
            }
            let _ = write_json_file_atomic(
                json!({ "schema": 2, "sessionId": session_id, "triggers": cur_triggers, "sessions": Value::Object(sess_map) }),
                tp.to_string_lossy().into_owned(),
            );
        }

        let trigger_line = if same_trigger_prompt {
            String::new()
        } else {
            raw_trigger_line.clone()
        };
        let disabled_prompt_note = if same_trigger_prompt {
            String::new()
        } else {
            raw_disabled_note
        };
        let rel_re = Regex::new(
            r"(?i)\b(library|framework|sdk\b|api\b|package|dependency|dependencies|browser|screenshot|website|webpage|\burl\b|database|\bdb\b|\bsql\b|github|pull request|\bpr\b|issue\b|deploy|endpoint|documentation|\bdocs?\b|integrat|webhook|scrape|crawl)\b",
        )
        .ok();
        let relevant = !op_note.is_empty()
            || !raw_trigger_line.is_empty()
            || rel_re.is_some_and(|r| r.is_match(prompt));

        let mut research_due = false;
        if !prompt.trim().is_empty()
            && !text_only
            && (relevant || test_project_changing_prompt(prompt))
        {
            let rkey = short_hash(&format!("{session_id}|{prompt}"));
            if let Some(ref dir) = state_dir {
                let rpath = dir.join(format!("McpUsageCheck-research-{project_key}.txt"));
                let seen = fs::read_to_string(&rpath).unwrap_or_default();
                if seen.trim() != rkey {
                    research_due = true;
                    let _ = fs::create_dir_all(dir);
                    let _ = fs::write(&rpath, &rkey);
                }
            }
        }

        if !relevant {
            let mut extra = Vec::new();
            if !trigger_line.is_empty() {
                extra.push(trigger_line);
            }
            if !disabled_prompt_note.is_empty() {
                extra.push(disabled_prompt_note);
            }
            if research_due {
                extra.push(RESEARCH_REMINDER.to_owned());
            }
            return guard.finish(if extra.is_empty() {
                silent_output(event_name, client)
            } else {
                message_output(
                    event_name,
                    HookResultKind::Context,
                    HOOK_NAME,
                    extra.join("\n"),
                    client,
                )
            });
        }

        let mut already_reminded = false;
        if let Some(ref sp) = session_path {
            if let Ok(m) = read_json_file(sp.to_string_lossy().into_owned())
                && !session_id.is_empty()
                && m.get("sessionId").and_then(Value::as_str) == Some(session_id)
            {
                already_reminded = true;
            }
            let _ = write_json_file_atomic(
                json!({ "schema": 1, "sessionId": session_id, "relevant": true, "recordedUtc": chrono::Utc::now().to_rfc3339() }),
                sp.to_string_lossy().into_owned(),
            );
        }

        let mut note_lines = if already_reminded {
            Vec::new()
        } else {
            vec![
                "Mcp-Usage-Check: advisory connector match.".to_owned(),
                "- BEFORE selection: global-mcp-rules.md/global-mcp-server-contracts.md FULL; live docs, not guess.".to_owned(),
                "- Smallest verifying tool.".to_owned(),
                requirement.to_owned(),
            ]
        };
        if !trigger_line.is_empty() {
            note_lines.push(trigger_line);
        }
        if !disabled_prompt_note.is_empty() {
            note_lines.push(disabled_prompt_note);
        }
        if research_due {
            note_lines.push(RESEARCH_REMINDER.to_owned());
        }
        if !op_note.is_empty() {
            note_lines.push(op_note);
        }
        return guard.finish(if note_lines.is_empty() {
            silent_output(event_name, client)
        } else {
            message_output(
                event_name,
                HookResultKind::Context,
                HOOK_NAME,
                note_lines.join("\n"),
                client,
            )
        });
    }

    if enforcement == "off" {
        return guard.finish(silent_output(event_name, client));
    }

    let closing = get_task_closing_evidence(&input_val);
    if !closing.known {
        return guard.finish(silent_output(event_name, client));
    }
    let tail = closing.text;
    let session_relevant = session_path
        .as_ref()
        .and_then(|sp| read_json_file(sp.to_string_lossy().into_owned()).ok())
        .is_some_and(|m| {
            !session_id.is_empty()
                && m.get("sessionId").and_then(Value::as_str) == Some(session_id)
                && m.get("relevant").and_then(Value::as_bool) == Some(true)
        });

    let mcp_decl = test_closing_declaration(
        &tail,
        r"MCP[ \t]+(?:servers?[ \t]+|tools?[ \t]+)?used",
        false,
    );
    let has_summary_line = mcp_decl.substantive;

    let raw_tail = read_transcript_tail(
        Path::new(&get_evidence_transcript_path(&input_val)),
        262_144,
    )
    .unwrap_or_default();

    let disabled_stop = get_project_disabled_mcp_servers(cwd, "", &[]);
    let mut trigger_keys = String::new();
    if let Some(ref tp) = trigger_path
        && let Ok(tr) = read_json_file(tp.to_string_lossy().into_owned())
        && !session_id.is_empty()
    {
        if let Some(tk) = tr
            .get("sessions")
            .and_then(|s| s.get(session_id))
            .and_then(|e| e.get("triggers"))
            .and_then(Value::as_str)
        {
            trigger_keys = tk.to_owned();
        } else if tr.get("sessionId").and_then(Value::as_str) == Some(session_id) {
            trigger_keys = tr
                .get("triggers")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
        }
    }

    let mut trigger_list: Vec<String> = trigger_keys
        .split(',')
        .filter(|s| !s.is_empty())
        .filter(|k| {
            TRIGGERS.iter().find(|t| t.key == *k).is_none_or(|t| {
                t.connector.is_empty() || !test_mcp_server_disabled(&disabled_stop, t.connector)
            })
        })
        .map(str::to_owned)
        .collect();

    if trigger_list.iter().any(|k| k == "rust-anything") {
        let ra_mcp = Regex::new(r#"(?i)"(?:name|tool_name)"[ \t]*:[ \t]*"mcp__(?:plugin_[A-Za-z0-9_.\-]*_)?rust[-_]?anything__"#).ok();
        let ra_cli_base = Regex::new(r#"(?i)"command"[ \t]*:[ \t]*"(?:\\.|[^"\\])*\brust-anything(?:\.exe)?\b(?:\\.|[^"\\])*""#).ok();
        let ra_cli_help = Regex::new(r"(?i)\b(?:setup|--help|-h)\b").ok();
        let ra_opt_out = has_summary_line
            && Regex::new(r"(?i)(?:^none\b|\brust-anything\b[^.\n]*\bnone[ \t]*[-:][ \t]*\S)")
                .ok()
                .is_some_and(|r| r.is_match(&mcp_decl.value));
        let ra_ok = ra_mcp.is_some_and(|r| r.is_match(&raw_tail))
            || ra_cli_base.is_some_and(|r| {
                r.find_iter(&raw_tail)
                    .any(|m| !ra_cli_help.as_ref().is_some_and(|h| h.is_match(m.as_str())))
            })
            || ra_opt_out;
        if !ra_ok {
            let fp = short_hash(&format!("trigger-rust-anything|{session_id}"));
            let reason = "Connector trigger matched (rust-anything); no rust-anything MCP/CLI call or opt-out.\nLoad rust-anything:rust-anything + rust-anything MCP/CLI, or close \"MCP used: none - <reason>\".";
            return guard.finish(stop_block_output(
                input,
                StopTarget {
                    hook_name: HOOK_NAME,
                    event_name,
                    finding_fingerprint: &fp,
                    condition: "required-workflow",
                },
                reason.to_owned(),
                &config,
                client,
            ));
        }
        trigger_list.retain(|k| k != "rust-anything");
    }

    if has_summary_line {
        return guard.finish(silent_output(event_name, client));
    }

    let mut servers: Vec<String> = Vec::new();
    if let Ok(srv_re) =
        Regex::new(r#""(?:name|tool_name)"[ \t]*:[ \t]*"mcp__([A-Za-z0-9_.\-]+?)__"#)
    {
        for caps in srv_re.captures_iter(&raw_tail) {
            let id = &caps[1];
            if !id.is_empty() && !servers.iter().any(|x| x == id) {
                servers.push(id.to_owned());
                if servers.len() >= 8 {
                    break;
                }
            }
        }
    }

    if !servers.is_empty() {
        servers.sort();
        let names = servers.join(", ");
        if !should_report(
            input,
            gate_path.as_deref(),
            event_name,
            &format!("missing|{names}"),
        ) {
            return guard.finish(silent_output(event_name, client));
        }
        let reason = format!(
            "MCP calls; final server names missing.\nServers observed in this session: {names}.\nFinal standalone actual servers: \"MCP used: {names}\".\nActual calls only."
        );
        if enforcement == "advisory" {
            return guard.finish(message_output(
                event_name,
                HookResultKind::Advisory,
                HOOK_NAME,
                reason,
                client,
            ));
        }
        return guard.finish(stop_block_output(
            input,
            StopTarget {
                hook_name: HOOK_NAME,
                event_name,
                finding_fingerprint: "",
                condition: "required-workflow",
            },
            reason,
            &config,
            client,
        ));
    }

    let remaining_keys = trigger_list.join(",");
    if !remaining_keys.is_empty() {
        let fp = short_hash(&format!("trigger-none|{session_id}|{remaining_keys}"));
        let reason = format!(
            "Connector trigger matched ({remaining_keys}); no MCP call or line.\nUse it, or \"MCP used: none - <reason>\"."
        );
        return guard.finish(stop_block_output(
            input,
            StopTarget {
                hook_name: HOOK_NAME,
                event_name,
                finding_fingerprint: &fp,
                condition: "required-workflow",
            },
            reason,
            &config,
            client,
        ));
    }

    if !session_relevant || !should_report(input, gate_path.as_deref(), event_name, "none-used") {
        return guard.finish(silent_output(event_name, client));
    }

    let note = format!(
        "MCP task; no connected tool called.\nBEFORE answering: global-mcp-rules.md/global-research-rules.md FULL.\nFinal: {requirement}"
    );
    let _ = HashSet::<String>::new();
    guard.finish(message_output(
        event_name,
        HookResultKind::Advisory,
        HOOK_NAME,
        note,
        client,
    ))
}
