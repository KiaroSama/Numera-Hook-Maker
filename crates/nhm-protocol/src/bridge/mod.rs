use std::collections::HashSet;
use std::fs;
use std::path::Path;

use nhm_core::hash::sha256_hex;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

const MAX_CONTEXT_CHARS: usize = 12_000;
const DEFAULT_HANDLER_TIMEOUT_SEC: u64 = 15;

/// Raw upstream bridge payload arriving from Antigravity or OpenCode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "client", rename_all = "lowercase")]
pub enum UpstreamBridgePayload {
    Antigravity {
        #[serde(rename = "hookEventName")]
        hook_event_name: Option<String>,
        #[serde(rename = "conversationId")]
        conversation_id: Option<String>,
        cwd: Option<String>,
        #[serde(rename = "workspacePaths")]
        workspace_paths: Option<Vec<String>>,
        #[serde(rename = "lastUserInput")]
        last_user_input: Option<String>,
        #[serde(rename = "toolCall")]
        tool_call: Option<Value>,
        #[serde(rename = "continuationActive")]
        continuation_active: Option<bool>,
        #[serde(flatten)]
        extra: Map<String, Value>,
    },
    OpenCode {
        hook: Option<String>,
        #[serde(rename = "sessionID")]
        session_id: Option<String>,
        directory: Option<String>,
        prompt: Option<Value>,
        tool: Option<String>,
        input: Option<Value>,
        error: Option<Value>,
        #[serde(flatten)]
        extra: Map<String, Value>,
    },
}

/// Claude Code hook event and stdin payload produced by translating an upstream event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TranslatedClaudeCall {
    pub original_event: String,
    pub claude_event: String,
    pub match_target: String,
    pub payload: Value,
    pub deduped: bool,
}

/// Command hook entry collected from `.claude/settings.json` and `.claude/settings.local.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaudeHandlerSpec {
    pub command: String,
    pub timeout_sec: u64,
}

/// Captured stdout/stderr/exit-code result from running a Claude Code hook handler.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClaudeHookExecutionResult {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Merged OpenCode bridge decision returned to `.opencode/plugins/numera-hook-maker-bridge/index.js`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct OpenCodeBridgeResult {
    pub merged_context: String,
    pub system_prompt: Option<String>,
    pub block_reason: Option<String>,
    pub hard_stop_reason: Option<String>,
}

/// Maps an Antigravity tool name to its Claude Code equivalent.
pub fn map_antigravity_tool_name(tool_name: &str) -> String {
    match tool_name {
        "run_command" => "Bash",
        "edit_file" => "Edit",
        "write_file" => "Write",
        "read_file" | "view_file" => "Read",
        "search_web" => "WebSearch",
        "grep_search" => "Grep",
        "find_by_name" => "Glob",
        "invoke_subagent" => "Agent",
        other => other,
    }
    .to_owned()
}

/// Maps an OpenCode tool name (case-insensitive) to its Claude Code equivalent.
pub fn map_opencode_tool_name(tool_name: &str) -> String {
    match tool_name.to_ascii_lowercase().as_str() {
        "bash" => "Bash",
        "edit" => "Edit",
        "write" => "Write",
        "read" => "Read",
        "glob" => "Glob",
        "grep" => "Grep",
        "webfetch" => "WebFetch",
        "websearch" => "WebSearch",
        "task" | "subagent" => "Agent",
        _ => tool_name,
    }
    .to_owned()
}

pub(super) fn map_fields(args: Option<&Value>, pairs: &[(&str, &str)]) -> Value {
    let Some(Value::Object(src)) = args else {
        return json!({});
    };
    let mut mapped = src.clone();
    for &(from, to) in pairs {
        if let Some(val) = src.get(from)
            && !mapped.contains_key(to)
        {
            mapped.insert(to.to_owned(), val.clone());
        }
    }
    Value::Object(mapped)
}

pub(super) fn resolve_antigravity_transcript_path(session_id: &str) -> Option<String> {
    if session_id.is_empty()
        || !session_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return None;
    }
    let candidate = dirs::home_dir()?
        .join(".gemini")
        .join("antigravity")
        .join("brain")
        .join(session_id)
        .join(".system_generated")
        .join("logs")
        .join("transcript.jsonl");
    let meta = fs::symlink_metadata(&candidate).ok()?;
    if meta.is_file() && !meta.file_type().is_symlink() {
        Some(candidate.to_string_lossy().into_owned())
    } else {
        None
    }
}

pub(super) fn base_claude_payload(
    session_id: &str,
    transcript_path: &str,
    project_root: &Path,
) -> Map<String, Value> {
    let mut payload = Map::new();
    if !session_id.trim().is_empty() {
        payload.insert(
            "session_id".to_owned(),
            Value::String(session_id.to_owned()),
        );
    }
    payload.insert(
        "transcript_path".to_owned(),
        Value::String(transcript_path.to_owned()),
    );
    payload.insert(
        "cwd".to_owned(),
        Value::String(project_root.to_string_lossy().into_owned()),
    );
    payload.insert(
        "permission_mode".to_owned(),
        Value::String("default".to_owned()),
    );
    payload
}

/// Unwraps `<USER_REQUEST>...</USER_REQUEST>` tags when present in Antigravity prompts.
pub(super) fn unwrap_user_request_tags(raw: &str) -> &str {
    const OPEN: &str = "<USER_REQUEST>";
    const CLOSE: &str = "</USER_REQUEST>";
    let trimmed = raw.trim();
    if let Some(open_idx) = trimmed.find(OPEN) {
        let after_open = &trimmed[open_idx + OPEN.len()..];
        if let Some(end_idx) = after_open.find(CLOSE) {
            return after_open[..end_idx].trim_matches(|c| c == '\r' || c == '\n');
        }
    }
    raw
}

/// Computes the deterministic SHA-256 prompt signature for Antigravity `PreInvocation` dedupe.
pub fn antigravity_prompt_signature(project_root: &Path, prompt: &str) -> String {
    sha256_hex(format!("{}\n{}", project_root.display(), prompt).as_bytes())
}

/// Deduplicates repeated Antigravity `PreInvocation` calls for the same `(conversationId, projectRoot, prompt)`.
pub fn should_dedupe_antigravity_pre_invocation(agy_json: &Value, project_root: &Path) -> bool {
    let Some(conversation) = agy_json
        .get("conversationId")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
    else {
        return false;
    };
    let Some(invocation) = agy_json
        .get("invocationId")
        .filter(|v| v.as_str().is_some_and(|s| !s.trim().is_empty()) || v.is_number())
    else {
        return false;
    };
    let prompt = agy_json
        .get("lastUserInput")
        .and_then(Value::as_str)
        .unwrap_or("");
    let sig = sha256_hex(
        format!(
            "{invocation}|{}",
            antigravity_prompt_signature(project_root, prompt)
        )
        .as_bytes(),
    );
    let scope = sha256_hex(format!("{}|{conversation}", project_root.display()).as_bytes());
    let Some(dir) = crate::delivery::hookmaker_state_dir() else {
        return false;
    };
    if dir.ancestors().any(crate::scope::is_reparse_or_symlink) || fs::create_dir_all(&dir).is_err()
    {
        return false;
    }
    let stamp_path = dir.join(format!("AntigravityPrompt-{scope}-{sig}.stamp"));
    match fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&stamp_path)
    {
        Ok(_) => false,
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            !crate::scope::is_reparse_or_symlink(&stamp_path)
                && fs::symlink_metadata(stamp_path).is_ok_and(|meta| meta.is_file())
        }
        Err(_) => false,
    }
}

/// Translates an Antigravity camelCase protojson event into a Claude Code hook invocation payload.
pub fn translate_antigravity_to_claude(
    agy_json: &Value,
    project_root: &Path,
) -> Option<TranslatedClaudeCall> {
    let ev = agy_json
        .get("hookEventName")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("SessionStart");
    let session_id = agy_json
        .get("conversationId")
        .and_then(Value::as_str)
        .unwrap_or("");
    let explicit_transcript = agy_json
        .get("transcriptPath")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let resolved_transcript = explicit_transcript
        .or_else(|| resolve_antigravity_transcript_path(session_id))
        .unwrap_or_default();
    let mut payload = base_claude_payload(session_id, &resolved_transcript, project_root);

    match ev {
        "SessionStart" => {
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
        "PreInvocation" => {
            let deduped = should_dedupe_antigravity_pre_invocation(agy_json, project_root);
            let raw_prompt = agy_json
                .get("lastUserInput")
                .and_then(Value::as_str)
                .unwrap_or("");
            let prompt = unwrap_user_request_tags(raw_prompt);
            payload.insert(
                "hook_event_name".to_owned(),
                Value::String("UserPromptSubmit".to_owned()),
            );
            payload.insert("prompt".to_owned(), Value::String(prompt.to_owned()));
            Some(TranslatedClaudeCall {
                original_event: ev.to_owned(),
                claude_event: "UserPromptSubmit".to_owned(),
                match_target: String::new(),
                payload: Value::Object(payload),
                deduped,
            })
        }
        "PreToolUse" | "PostToolUse" => {
            let tc = agy_json.get("toolCall");
            let cc_tool = map_antigravity_tool_name(
                tc.and_then(|v| v.get("name"))
                    .and_then(Value::as_str)
                    .unwrap_or(""),
            );
            let tool_use_id = tc
                .and_then(|v| v.get("id"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let tool_input = map_fields(
                tc.and_then(|v| v.get("args")),
                &[
                    ("CommandLine", "command"),
                    ("Path", "file_path"),
                    ("TargetFile", "file_path"),
                    ("Content", "content"),
                    ("Target", "old_string"),
                    ("Replacement", "new_string"),
                    ("Pattern", "pattern"),
                    ("Query", "pattern"),
                    ("SearchPath", "path"),
                    ("SearchDirectory", "path"),
                    ("Prompt", "prompt"),
                ],
            );
            payload.insert("hook_event_name".to_owned(), Value::String(ev.to_owned()));
            payload.insert("tool_name".to_owned(), Value::String(cc_tool.clone()));
            payload.insert(
                "tool_use_id".to_owned(),
                Value::String(tool_use_id.to_owned()),
            );
            payload.insert("tool_input".to_owned(), tool_input);
            if ev == "PostToolUse"
                && let Some(err) = agy_json.get("error")
                && !err.is_null()
                && err.as_str() != Some("")
                && err.as_bool() != Some(false)
            {
                payload.insert(
                    "tool_response".to_owned(),
                    json!({ "error": err, "is_error": true }),
                );
            }
            Some(TranslatedClaudeCall {
                original_event: ev.to_owned(),
                claude_event: ev.to_owned(),
                match_target: cc_tool,
                payload: Value::Object(payload),
                deduped: false,
            })
        }
        "Stop" => {
            let active = agy_json
                .get("continuationActive")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            payload.insert(
                "hook_event_name".to_owned(),
                Value::String("Stop".to_owned()),
            );
            payload.insert("stop_hook_active".to_owned(), Value::Bool(active));
            if let Some(message) = agy_json
                .get("lastAssistantMessage")
                .or_else(|| agy_json.get("last_assistant_message"))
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

fn parse_stdout_json(raw: &str) -> Option<Value> {
    let trimmed = raw.trim();
    if trimmed.starts_with('{') {
        serde_json::from_str::<Value>(trimmed).ok()
    } else {
        None
    }
}

fn extract_context_text(parsed: Option<&Value>, raw_stdout: &str) -> String {
    let mut parts = Vec::new();
    if let Some(Value::Object(obj)) = parsed {
        for key in ["systemMessage", "additionalContext"] {
            if let Some(s) = obj.get(key).and_then(Value::as_str)
                && !s.trim().is_empty()
            {
                parts.push(s.trim().to_owned());
            }
        }
        if let Some(Value::Object(hso)) = obj.get("hookSpecificOutput") {
            for key in ["additionalContext", "permissionDecisionReason"] {
                if let Some(s) = hso.get(key).and_then(Value::as_str)
                    && !s.trim().is_empty()
                {
                    parts.push(s.trim().to_owned());
                }
            }
        }
        if parts.is_empty()
            && let Some(reason) = obj.get("reason").and_then(Value::as_str)
            && !reason.trim().is_empty()
        {
            parts.push(reason.trim().to_owned());
        }
    } else if !raw_stdout.trim().is_empty() {
        parts.push(raw_stdout.trim().to_owned());
    }
    parts.join("\n\n").trim().to_owned()
}

pub(super) struct InterpretedHookItem {
    parsed: Option<Value>,
    ctx: String,
    blocked: bool,
    ask: bool,
    hard_stop: bool,
    reason: String,
}

pub(super) fn interpret_claude_item(res: &ClaudeHookExecutionResult) -> InterpretedHookItem {
    let parsed = parse_stdout_json(&res.stdout);
    let ctx = extract_context_text(
        parsed.as_ref(),
        if parsed.is_some() { "" } else { &res.stdout },
    );
    let decision = parsed
        .as_ref()
        .and_then(|v| v.get("decision"))
        .and_then(Value::as_str);
    let hard_stop = parsed
        .as_ref()
        .and_then(|v| v.get("continue"))
        .and_then(Value::as_bool)
        == Some(false);
    let perm = parsed
        .as_ref()
        .and_then(|v| v.get("hookSpecificOutput"))
        .and_then(|h| h.get("permissionDecision"))
        .and_then(Value::as_str);
    let blocked =
        res.exit_code == 2 || decision == Some("block") || hard_stop || perm == Some("deny");
    let ask = perm == Some("ask");
    let reason = parsed
        .as_ref()
        .and_then(|v| {
            v.get("reason").and_then(Value::as_str).or_else(|| {
                v.get("hookSpecificOutput")
                    .and_then(|h| h.get("permissionDecisionReason"))
                    .and_then(Value::as_str)
            })
        })
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .or_else(|| {
            let err = res.stderr.trim();
            (!err.is_empty()).then(|| err.to_owned())
        })
        .unwrap_or_else(|| ctx.clone());

    InterpretedHookItem {
        parsed,
        ctx,
        blocked,
        ask,
        hard_stop,
        reason,
    }
}

pub(super) fn truncate_merged_context(merged: String) -> String {
    if merged.chars().count() > MAX_CONTEXT_CHARS {
        let prefix: String = merged.chars().take(MAX_CONTEXT_CHARS).collect();
        format!("{prefix}\n...(truncated)")
    } else {
        merged
    }
}

/// Translates Claude Code hook outputs back into Antigravity protojson.
pub fn translate_claude_results_to_antigravity(
    event: &str,
    results: &[ClaudeHookExecutionResult],
) -> Value {
    let items: Vec<InterpretedHookItem> = results.iter().map(interpret_claude_item).collect();
    match event {
        "PreToolUse" => {
            if let Some(b) = items.iter().find(|x| x.blocked) {
                let r = if b.reason.trim().is_empty() {
                    "Blocked by project hook"
                } else {
                    &b.reason
                };
                return json!({ "decision": "deny", "reason": r });
            }
            if let Some(a) = items.iter().find(|x| x.ask) {
                let r = if a.reason.trim().is_empty() {
                    "Confirmation requested by project hook"
                } else {
                    &a.reason
                };
                return json!({ "decision": "ask", "reason": r });
            }
            json!({ "decision": "allow" })
        }
        "PostToolUse" => json!({}),
        "Stop" => {
            if let Some(b) = items.iter().find(|x| x.blocked) {
                let r = if b.reason.trim().is_empty() {
                    "Continue requested by project hook"
                } else {
                    &b.reason
                };
                return json!({ "decision": "continue", "reason": r });
            }
            json!({})
        }
        "SessionStart" | "PreInvocation" => {
            if event == "PreInvocation"
                && let Some(h) = items.iter().find(|x| x.parsed.is_some() && x.hard_stop)
            {
                let r = if h.reason.trim().is_empty() {
                    "Terminated by project hook"
                } else {
                    &h.reason
                };
                return json!({ "decision": "terminate", "reason": r });
            }
            let mut seen = HashSet::new();
            let mut msgs = Vec::new();
            for item in &items {
                let text = if !item.ctx.is_empty() {
                    item.ctx.as_str()
                } else if item.blocked && !item.reason.is_empty() {
                    item.reason.as_str()
                } else {
                    ""
                };
                if !text.is_empty() && seen.insert(text.to_owned()) {
                    msgs.push(text.to_owned());
                }
            }
            let merged = msgs.join("\n\n").trim().to_owned();
            if merged.is_empty() {
                json!({})
            } else {
                json!({ "injectSteps": [{ "systemMessage": { "systemMessage": truncate_merged_context(merged) } }] })
            }
        }
        _ => json!({}),
    }
}

pub mod opencode;
pub use opencode::{
    collect_bridge_handlers, collect_upstream_claude_handlers,
    translate_claude_results_to_opencode, translate_opencode_to_claude,
};

#[cfg(test)]
#[path = "../../tests/coverage_cases/bridge.rs"]
mod coverage_bridge_tests;

pub(crate) use opencode::{bridge_registration_paths, collect_bridge_handlers_from_configs};
