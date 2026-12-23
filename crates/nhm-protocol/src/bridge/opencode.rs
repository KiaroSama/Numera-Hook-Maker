use super::{
    ClaudeHandlerSpec, ClaudeHookExecutionResult, DEFAULT_HANDLER_TIMEOUT_SEC,
    OpenCodeBridgeResult, TranslatedClaudeCall, base_claude_payload, interpret_claude_item,
    map_fields, map_opencode_tool_name, truncate_merged_context,
};
use regex::Regex;
use serde_json::{Value, json};
use std::collections::HashSet;
use std::fs;
use std::path::Path;

/// Translates an OpenCode plugin event JSON object into a Claude Code hook invocation payload.
pub fn translate_opencode_to_claude(
    oc_json: &Value,
    project_root: &Path,
) -> Option<TranslatedClaudeCall> {
    let ev = oc_json
        .get("hook")
        .and_then(Value::as_str)
        .or_else(|| oc_json.get("hookEventName").and_then(Value::as_str))
        .filter(|s| !s.is_empty())
        .unwrap_or("session.context");
    let session_id = oc_json
        .get("sessionID")
        .and_then(Value::as_str)
        .or_else(|| oc_json.get("session_id").and_then(Value::as_str))
        .unwrap_or("");
    let transcript = oc_json
        .get("transcriptPath")
        .or_else(|| oc_json.get("transcript_path"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let mut payload = base_claude_payload(session_id, transcript, project_root);

    match ev {
        "session.context" | "session.generate" | "SessionStart" => {
            payload.insert(
                "hook_event_name".to_owned(),
                Value::String("SessionStart".to_owned()),
            );
            payload.insert("source".to_owned(), Value::String("startup".to_owned()));
            Some(TranslatedClaudeCall {
                original_event: ev.to_owned(),
                claude_event: "SessionStart".to_owned(),
                match_target: "startup".to_owned(),
                payload: Value::Object(payload),
                deduped: false,
            })
        }
        "session.prompt" | "prompt" | "PreInvocation" | "UserPromptSubmit" => {
            let prompt_text = oc_json
                .get("prompt")
                .and_then(|p| p.get("text").and_then(Value::as_str).or_else(|| p.as_str()))
                .or_else(|| oc_json.get("text").and_then(Value::as_str))
                .or_else(|| oc_json.get("lastUserInput").and_then(Value::as_str))
                .unwrap_or("");
            payload.insert(
                "hook_event_name".to_owned(),
                Value::String("UserPromptSubmit".to_owned()),
            );
            payload.insert("prompt".to_owned(), Value::String(prompt_text.to_owned()));
            Some(TranslatedClaudeCall {
                original_event: ev.to_owned(),
                claude_event: "UserPromptSubmit".to_owned(),
                match_target: String::new(),
                payload: Value::Object(payload),
                deduped: false,
            })
        }
        "tool.execute.before"
        | "execute.before"
        | "PreToolUse"
        | "tool.execute.after"
        | "execute.after"
        | "PostToolUse" => {
            let is_after = matches!(ev, "tool.execute.after" | "execute.after" | "PostToolUse");
            let claude_event = if is_after {
                "PostToolUse"
            } else {
                "PreToolUse"
            };
            let cc_tool =
                map_opencode_tool_name(oc_json.get("tool").and_then(Value::as_str).unwrap_or(""));
            let tool_use_id = oc_json.get("id").and_then(Value::as_str).unwrap_or("");
            let tool_input = map_fields(
                oc_json.get("input"),
                &[
                    ("filePath", "file_path"),
                    ("path", "file_path"),
                    ("oldString", "old_string"),
                    ("newString", "new_string"),
                ],
            );
            payload.insert(
                "hook_event_name".to_owned(),
                Value::String(claude_event.to_owned()),
            );
            payload.insert("tool_name".to_owned(), Value::String(cc_tool.clone()));
            payload.insert(
                "tool_use_id".to_owned(),
                Value::String(tool_use_id.to_owned()),
            );
            payload.insert("tool_input".to_owned(), tool_input);
            if is_after {
                let resp = match oc_json.get("error") {
                    Some(err)
                        if !err.is_null()
                            && err.as_str() != Some("")
                            && err.as_bool() != Some(false) =>
                    {
                        json!({ "error": err, "is_error": true })
                    }
                    _ => json!({}),
                };
                payload.insert("tool_response".to_owned(), resp);
            }
            Some(TranslatedClaudeCall {
                original_event: ev.to_owned(),
                claude_event: claude_event.to_owned(),
                match_target: cc_tool,
                payload: Value::Object(payload),
                deduped: false,
            })
        }
        "session.idle" | "Stop" => {
            payload.insert(
                "hook_event_name".to_owned(),
                Value::String("Stop".to_owned()),
            );
            payload.insert("stop_hook_active".to_owned(), Value::Bool(false));
            if let Some(message) = oc_json
                .get("lastAssistantMessage")
                .or_else(|| oc_json.get("last_assistant_message"))
            {
                payload.insert("last_assistant_message".to_owned(), message.clone());
            }
            Some(TranslatedClaudeCall {
                original_event: ev.to_owned(),
                claude_event: "Stop".to_owned(),
                match_target: String::new(),
                payload: Value::Object(payload),
                deduped: false,
            })
        }
        _ => None,
    }
}

/// Translates Claude Code hook outputs back into the OpenCode bridge decision payload.
pub fn translate_claude_results_to_opencode(
    results: &[ClaudeHookExecutionResult],
) -> OpenCodeBridgeResult {
    let mut block_reason: Option<String> = None;
    let mut hard_stop_reason: Option<String> = None;
    let mut seen = HashSet::new();
    let mut msgs = Vec::new();

    for res in results {
        let item = interpret_claude_item(res);
        if item.blocked && block_reason.is_none() {
            let r = if item.reason.trim().is_empty() {
                "Blocked by project hook"
            } else {
                &item.reason
            };
            block_reason = Some(r.to_owned());
        }
        if item.hard_stop && hard_stop_reason.is_none() {
            let r = if item.reason.trim().is_empty() {
                "Terminated by project hook"
            } else {
                &item.reason
            };
            hard_stop_reason = Some(r.to_owned());
        }
        if !item.ctx.is_empty() && seen.insert(item.ctx.clone()) {
            msgs.push(item.ctx);
        }
    }

    let merged = truncate_merged_context(msgs.join("\n\n").trim().to_owned());
    let system_prompt =
        (!merged.is_empty()).then(|| format!("Project hook instructions:\n{merged}"));
    OpenCodeBridgeResult {
        merged_context: merged,
        system_prompt,
        block_reason,
        hard_stop_reason,
    }
}

fn read_json_safe(path: &Path) -> Option<Value> {
    use std::io::Read;
    const MAX_JSON_BYTES: u64 = 2 * 1024 * 1024;
    let meta = fs::symlink_metadata(path).ok()?;
    if crate::scope::is_reparse_metadata(&meta) || !meta.is_file() || meta.len() > MAX_JSON_BYTES {
        return None;
    }
    let file = fs::File::open(path).ok()?;
    let mut raw = String::new();
    file.take(MAX_JSON_BYTES + 1)
        .read_to_string(&mut raw)
        .ok()?;
    if raw.len() as u64 > MAX_JSON_BYTES {
        return None;
    }
    serde_json::from_str::<Value>(raw.trim_start_matches('\u{FEFF}')).ok()
}

fn collect_handlers_from_cfg<'a>(
    cfg: &'a Value,
    claude_event: &str,
    match_target: &str,
    seen: &mut HashSet<String>,
    out: &mut Vec<&'a Value>,
) {
    let Some(entries) = cfg
        .get("hooks")
        .and_then(|h| h.get(claude_event))
        .and_then(Value::as_array)
    else {
        return;
    };
    for entry in entries {
        let Some(entry_obj) = entry.as_object() else {
            continue;
        };
        if let Some(matcher) = entry_obj.get("matcher").and_then(Value::as_str)
            && !matcher.trim().is_empty()
            && !Regex::new(matcher).is_ok_and(|re| re.is_match(match_target))
        {
            continue;
        }
        let nested: Vec<&Value> = match entry_obj.get("hooks").and_then(Value::as_array) {
            Some(arr) => arr.iter().collect(),
            None => vec![entry],
        };
        for h in nested {
            if h.get("type").and_then(Value::as_str) != Some("command") {
                continue;
            }
            let Some(cmd) = h.get("command").and_then(Value::as_str).map(str::trim) else {
                continue;
            };
            if cmd.is_empty() {
                continue;
            }
            let dedupe_key = cmd
                .replace("--client antigravity", "--client claude")
                .replace("--client opencode", "--client claude");
            if !seen.insert(dedupe_key) {
                continue;
            }
            out.push(h);
        }
    }
}

/// Collects matching command hook handlers from `.claude/settings.json` and
/// `.claude/settings.local.json`, respecting `disableAllHooks: true`, regex `matcher`
/// filtering, and exact command deduplication.
pub fn collect_upstream_claude_handlers(
    project_root: &Path,
    claude_event: &str,
    match_target: &str,
) -> Vec<ClaudeHandlerSpec> {
    collect_bridge_handlers(project_root, "", claude_event, match_target)
}

/// Collects matching command hook handlers for an Antigravity or OpenCode bridge from both
/// `.claude/settings*.json` (when not disabled) and the standalone client manifest
/// (`.agents/numera-hooks.json` or `.opencode/numera-hooks.json`), deduplicating normalized
/// commands so `All` installs never double-execute hooks while standalone installs work
/// without any `.claude/` directory.
pub fn collect_bridge_handlers(
    project_root: &Path,
    client_name: &str,
    claude_event: &str,
    match_target: &str,
) -> Vec<ClaudeHandlerSpec> {
    let configs: Vec<_> = bridge_registration_paths(project_root, client_name)
        .into_iter()
        .map(|path| read_json_safe(&path))
        .collect();
    collect_bridge_handlers_from_configs(&configs, claude_event, match_target)
        .into_iter()
        .map(|handler| ClaudeHandlerSpec {
            command: handler["command"]
                .as_str()
                .unwrap_or_default()
                .trim()
                .to_owned(),
            timeout_sec: handler
                .get("timeout")
                .and_then(Value::as_u64)
                .filter(|&t| t > 0)
                .unwrap_or(DEFAULT_HANDLER_TIMEOUT_SEC),
        })
        .collect()
}

pub(crate) fn bridge_registration_paths(
    project_root: &Path,
    client_name: &str,
) -> Vec<std::path::PathBuf> {
    let claude_dir = project_root.join(".claude");
    let mut paths = vec![
        claude_dir.join("settings.json"),
        claude_dir.join("settings.local.json"),
    ];
    if client_name.eq_ignore_ascii_case("antigravity") {
        paths.push(project_root.join(".agents").join("numera-hooks.json"));
    } else if client_name.eq_ignore_ascii_case("opencode") {
        paths.push(project_root.join(".opencode").join("numera-hooks.json"));
    }
    paths
}

pub(crate) fn collect_bridge_handlers_from_configs<'a>(
    configs: &'a [Option<Value>],
    claude_event: &str,
    match_target: &str,
) -> Vec<&'a Value> {
    let disabled = |cfg: &Value| cfg.get("disableAllHooks").and_then(Value::as_bool) == Some(true);
    let claude_disabled = configs.iter().take(2).flatten().any(disabled);
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    if !claude_disabled {
        for cfg in configs.iter().take(2).flatten() {
            collect_handlers_from_cfg(cfg, claude_event, match_target, &mut seen, &mut out);
        }
    }
    if let Some(cfg) = configs.get(2).and_then(Option::as_ref)
        && !disabled(cfg)
    {
        collect_handlers_from_cfg(cfg, claude_event, match_target, &mut seen, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::*;
    use uuid::Uuid;

    #[test]
    fn translates_antigravity_and_opencode_events_and_results() {
        let root = Path::new("/tmp/project");
        let agy_tool = json!({
            "hookEventName": "PreToolUse",
            "conversationId": "c1",
            "toolCall": { "name": "run_command", "id": "t1", "args": { "CommandLine": "echo hi" } }
        });
        let translated = translate_antigravity_to_claude(&agy_tool, root);
        assert!(translated.is_some());
        if let Some(call) = translated {
            assert_eq!(call.claude_event, "PreToolUse");
            assert_eq!(call.match_target, "Bash");
            assert_eq!(call.payload["tool_input"]["command"], "echo hi");
        }

        let deny_res = vec![ClaudeHookExecutionResult {
            exit_code: 2,
            stdout: String::new(),
            stderr: "blocked command".to_owned(),
        }];
        let agy_out = translate_claude_results_to_antigravity("PreToolUse", &deny_res);
        assert_eq!(agy_out["decision"], "deny");
        assert_eq!(agy_out["reason"], "blocked command");

        let oc_ev = json!({
            "hook": "tool.execute.before",
            "sessionID": "oc1",
            "tool": "edit",
            "input": { "filePath": "a.rs", "oldString": "x", "newString": "y" }
        });
        let oc_call = translate_opencode_to_claude(&oc_ev, root);
        assert!(oc_call.is_some());
        if let Some(call) = oc_call {
            assert_eq!(call.claude_event, "PreToolUse");
            assert_eq!(call.match_target, "Edit");
            assert_eq!(call.payload["tool_input"]["file_path"], "a.rs");
        }
        let oc_out = translate_claude_results_to_opencode(&[ClaudeHookExecutionResult {
            exit_code: 0,
            stdout: r#"{"hookSpecificOutput":{"additionalContext":"note"}}"#.to_owned(),
            stderr: String::new(),
        }]);
        assert_eq!(oc_out.merged_context, "note");
        assert!(oc_out.system_prompt.is_some());
    }

    #[test]
    fn collects_handlers_with_matcher_dedupe_and_disable_all_hooks() {
        let base = std::env::temp_dir().join(format!("nhm_bridge_{}", Uuid::new_v4().simple()));
        let claude = base.join(".claude");
        assert!(fs::create_dir_all(&claude).is_ok());
        assert!(
            fs::write(
                claude.join("settings.json"),
                r#"{"hooks":{"PreToolUse":[{"matcher":"Bash|Edit","hooks":[{"type":"command","command":"nhm hook Guard","timeout":10}]}]}}"#
            )
            .is_ok()
        );
        assert!(
            fs::write(
                claude.join("settings.local.json"),
                r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"nhm hook Guard"},{"type":"command","command":"nhm hook Second"}]}]}}"#
            )
            .is_ok()
        );

        let bash_handlers = collect_upstream_claude_handlers(&base, "PreToolUse", "Bash");
        assert_eq!(bash_handlers.len(), 2);
        assert_eq!(bash_handlers[0].command, "nhm hook Guard");
        assert_eq!(bash_handlers[0].timeout_sec, 10);
        assert_eq!(bash_handlers[1].command, "nhm hook Second");
        assert!(collect_upstream_claude_handlers(&base, "PreToolUse", "Read").is_empty());

        assert!(
            fs::write(
                claude.join("settings.local.json"),
                r#"{"disableAllHooks":true}"#
            )
            .is_ok()
        );
        assert!(collect_upstream_claude_handlers(&base, "PreToolUse", "Bash").is_empty());

        // Standalone Antigravity manifest still resolves even when Claude hooks are disabled,
        // and deduplicates normalized --client commands when both are active.
        let agents_dir = base.join(".agents");
        assert!(fs::create_dir_all(&agents_dir).is_ok());
        assert!(
            fs::write(
                agents_dir.join("numera-hooks.json"),
                r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"\"nhm\" hook Guard --client antigravity","timeout":15}]}]}}"#
            )
            .is_ok()
        );
        let standalone = collect_bridge_handlers(&base, "antigravity", "PreToolUse", "Bash");
        assert_eq!(standalone.len(), 1);
        assert!(standalone[0].command.contains("--client antigravity"));

        let _ = fs::remove_file(claude.join("settings.json"));
        assert!(
            fs::write(
                claude.join("settings.local.json"),
                r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"\"nhm\" hook Guard --client claude","timeout":15}]}]}}"#
            )
            .is_ok()
        );
        let merged = collect_bridge_handlers(&base, "antigravity", "PreToolUse", "Bash");
        assert_eq!(merged.len(), 1);
        let _ = fs::remove_dir_all(&base);
    }
}
