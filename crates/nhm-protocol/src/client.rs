use std::fmt;
use std::io::{self, Read, Write};
use std::path::Path;
use std::str::FromStr;

use crate::delivery::{get_delivery_identity, hookmaker_state_dir, invoke_delivery_claim};
use nhm_core::hash::short_hash;
use nhm_core::paths::normalize_path;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

/// Supported hook host clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ClientId {
    Claude,
    Codex,
    Antigravity,
    OpenCode,
}

impl ClientId {
    /// Canonical lowercase identifier used in state keys, config maps, and env overrides.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claude => "claude",
            Self::Codex => "codex",
            Self::Antigravity => "antigravity",
            Self::OpenCode => "opencode",
        }
    }

    /// Events for which this client documents a native blocking/denying mechanism.
    pub fn block_capable_events(self) -> &'static [&'static str] {
        match self {
            Self::Claude => &[
                "UserPromptSubmit",
                "PreToolUse",
                "PostToolUse",
                "Stop",
                "SubagentStop",
                "PreCompact",
                "PermissionRequest",
            ],
            Self::Codex => &["UserPromptSubmit", "PreToolUse", "Stop", "SubagentStop"],
            Self::Antigravity => &["PreInvocation", "PreToolUse", "Stop"],
            Self::OpenCode => &["UserPromptSubmit", "PreToolUse", "Stop"],
        }
    }

    /// Returns true if this client supports blocking on `event_name`.
    pub fn can_block_event(self, event_name: &str) -> bool {
        self.block_capable_events().contains(&event_name)
    }

    /// Events where Codex accepts `systemMessage` instead of `additionalContext`.
    pub fn uses_system_message_for_event(self, event_name: &str) -> bool {
        matches!(event_name, "Stop" | "SubagentStop")
            && matches!(
                self,
                Self::Codex | Self::Claude | Self::Antigravity | Self::OpenCode
            )
    }
}

impl fmt::Display for ClientId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for ClientId {
    type Err = String;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "claude" => Ok(Self::Claude),
            "codex" => Ok(Self::Codex),
            "antigravity" => Ok(Self::Antigravity),
            "opencode" => Ok(Self::OpenCode),
            other => Err(format!("unknown hook client id: {other}")),
        }
    }
}

/// Declared semantic role of a hook in the Numera Hook Maker architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub enum HookRole {
    Detector,
    Advisory,
    Gate,
    Executor,
    Coordinator,
}

impl HookRole {
    /// Canonical PascalCase role name.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Detector => "Detector",
            Self::Advisory => "Advisory",
            Self::Gate => "Gate",
            Self::Executor => "Executor",
            Self::Coordinator => "Coordinator",
        }
    }
}

impl fmt::Display for HookRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Standard stdin payload passed to Claude Code and Codex hook invocations.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct HookInput {
    pub session_id: Option<String>,
    pub transcript_path: Option<String>,
    pub agent_transcript_path: Option<String>,
    pub agent_id: Option<String>,
    pub cwd: Option<String>,
    pub permission_mode: Option<String>,
    pub hook_event_name: Option<String>,
    pub source: Option<String>,
    pub prompt: Option<String>,
    pub tool_name: Option<String>,
    pub tool_use_id: Option<String>,
    pub tool_input: Option<Value>,
    pub tool_response: Option<Value>,
    pub stop_hook_active: Option<bool>,
    pub last_assistant_message: Option<Value>,
    #[serde(skip)]
    pub has_last_assistant_message: bool,
    #[serde(flatten)]
    pub extra: Map<String, Value>,
}

impl HookInput {
    /// Parses a JSON payload string, stripping any leading UTF-8 BOM (`\u{FEFF}`).
    pub fn from_json_str(raw: &str) -> Option<Self> {
        let cleaned = raw.trim_start_matches('\u{FEFF}').trim();
        if cleaned.is_empty() {
            return None;
        }
        let value: Value = serde_json::from_str(cleaned).ok()?;
        Self::from_value(value)
    }

    /// Converts an already-parsed JSON object into `HookInput`, preserving field presence.
    pub fn from_value(value: Value) -> Option<Self> {
        if nhm_core::json_io::has_case_insensitive_duplicate_keys(&value) {
            return None;
        }
        let obj = value.as_object()?;
        let has_last = obj.contains_key("last_assistant_message");
        let mut parsed: Self = serde_json::from_value(value).ok()?;
        parsed.has_last_assistant_message = has_last;
        Some(parsed)
    }

    /// Converts this `HookInput` back into a `serde_json::Value` object.
    pub fn to_value(&self) -> Value {
        let mut val = serde_json::to_value(self).unwrap_or_else(|_| Value::Object(Map::new()));
        if !self.has_last_assistant_message
            && self.last_assistant_message.is_none()
            && let Some(obj) = val.as_object_mut()
        {
            obj.remove("last_assistant_message");
        }
        val
    }

    /// Reads and parses hook input JSON from stdin. Returns `None` when empty or invalid JSON.
    pub fn read_from_stdin() -> Option<Self> {
        let mut buf = String::new();
        if io::stdin().read_to_string(&mut buf).is_err() {
            return None;
        }
        Self::from_json_str(&buf)
    }

    /// Returns `cwd` or `""`.
    pub fn cwd_str(&self) -> &str {
        self.cwd.as_deref().unwrap_or("")
    }

    /// Returns `session_id` or `""`.
    pub fn session_id_str(&self) -> &str {
        self.session_id.as_deref().unwrap_or("")
    }

    /// Returns `hook_event_name` or `""`.
    pub fn event_name_str(&self) -> &str {
        self.hook_event_name.as_deref().unwrap_or("")
    }

    /// Returns `prompt` or `""`.
    pub fn prompt_str(&self) -> &str {
        self.prompt.as_deref().unwrap_or("")
    }

    /// Returns `transcript_path` or `""`.
    pub fn transcript_path_str(&self) -> &str {
        self.transcript_path.as_deref().unwrap_or("")
    }

    /// Returns `agent_transcript_path` or `""`.
    pub fn agent_transcript_path_str(&self) -> &str {
        self.agent_transcript_path.as_deref().unwrap_or("")
    }

    /// Returns `agent_id` or `""`.
    pub fn agent_id_str(&self) -> &str {
        self.agent_id.as_deref().unwrap_or("")
    }

    /// Looks up a string property by name across known and extra fields.
    pub fn field_str(&self, name: &str) -> Option<&str> {
        match name {
            "session_id" => self.session_id.as_deref(),
            "transcript_path" => self.transcript_path.as_deref(),
            "agent_transcript_path" => self.agent_transcript_path.as_deref(),
            "agent_id" => self.agent_id.as_deref(),
            "cwd" => self.cwd.as_deref(),
            "permission_mode" => self.permission_mode.as_deref(),
            "hook_event_name" => self.hook_event_name.as_deref(),
            "source" => self.source.as_deref(),
            "prompt" => self.prompt.as_deref(),
            "tool_name" => self.tool_name.as_deref(),
            "tool_use_id" => self.tool_use_id.as_deref(),
            "last_assistant_message" => self.last_assistant_message.as_ref()?.as_str(),
            _ => self.extra.get(name)?.as_str(),
        }
    }

    /// Returns true when the JSON payload explicitly included the named property.
    pub fn has_field(&self, name: &str) -> bool {
        match name {
            "last_assistant_message" => self.has_last_assistant_message,
            "session_id" => self.session_id.is_some(),
            "transcript_path" => self.transcript_path.is_some(),
            "agent_transcript_path" => self.agent_transcript_path.is_some(),
            "agent_id" => self.agent_id.is_some(),
            "cwd" => self.cwd.is_some(),
            "permission_mode" => self.permission_mode.is_some(),
            "hook_event_name" => self.hook_event_name.is_some(),
            "source" => self.source.is_some(),
            "prompt" => self.prompt.is_some(),
            "tool_name" => self.tool_name.is_some(),
            "tool_use_id" => self.tool_use_id.is_some(),
            "tool_input" => self.tool_input.is_some(),
            "tool_response" => self.tool_response.is_some(),
            "stop_hook_active" => self.stop_hook_active.is_some(),
            _ => self.extra.contains_key(name),
        }
    }
}

/// Semantic result kind emitted by a hook before client-specific formatting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HookResultKind {
    Context,
    Advisory,
    Block,
    Silent,
    Deny,
    Allow,
}

impl HookResultKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Context => "context",
            Self::Advisory => "advisory",
            Self::Block => "block",
            Self::Silent => "silent",
            Self::Deny => "deny",
            Self::Allow => "allow",
        }
    }
}

/// Semantic hook output payload passed to `format_hook_result` / `write_hook_result`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookOutput {
    pub event_name: String,
    pub kind: HookResultKind,
    pub message: String,
    pub reason: String,
    pub client: Option<ClientId>,
    pub explicit_client_unknown: bool,
    pub hook_name: String,
    pub condition: String,
}

impl HookOutput {
    /// Creates a new hook output for the specified event and result kind.
    pub fn new(event_name: impl Into<String>, kind: HookResultKind) -> Self {
        Self {
            event_name: event_name.into(),
            kind,
            message: String::new(),
            reason: String::new(),
            client: None,
            explicit_client_unknown: false,
            hook_name: String::new(),
            condition: "advisory".to_owned(),
        }
    }

    pub fn with_message(mut self, message: impl Into<String>) -> Self {
        self.message = message.into();
        self
    }

    pub fn with_reason(mut self, reason: impl Into<String>) -> Self {
        self.reason = reason.into();
        self
    }

    pub fn with_client(mut self, client: ClientId) -> Self {
        self.client = Some(client);
        self.explicit_client_unknown = false;
        self
    }

    pub fn with_hook_name(mut self, hook_name: impl Into<String>) -> Self {
        self.hook_name = hook_name.into();
        self
    }

    pub fn with_condition(mut self, condition: impl Into<String>) -> Self {
        self.condition = condition.into();
        self
    }
}

/// Outcome of formatting/emitting a hook result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteHookResultOutcome {
    pub emitted: bool,
    pub shape: String,
    pub exit_code: i32,
    pub degraded: bool,
    pub degraded_reason: String,
    pub stdout_json: Option<String>,
    pub stderr_line: Option<String>,
}

/// Resolves the active hook client ID using an explicit override, `NHM_CLIENT`,
/// `HOOKMAKER_CLIENT`, `CLAUDE_PROJECT_DIR`, or the default `Codex`.
///
/// An explicit or env-configured client string that is not a recognized client
/// returns `None` ("unknown") rather than guessing.
pub fn resolve_hook_client_id(explicit: Option<&str>) -> Option<ClientId> {
    if let Some(raw) = explicit
        && !raw.trim().is_empty()
    {
        return ClientId::from_str(raw).ok();
    }
    if let Some(id) = crate::client_override::current_hook_client_override() {
        return Some(id);
    }
    for env_key in ["NHM_CLIENT", "HOOKMAKER_CLIENT"] {
        if let Ok(val) = std::env::var(env_key)
            && !val.trim().is_empty()
        {
            return ClientId::from_str(&val).ok();
        }
    }
    if let Ok(claude_dir) = std::env::var("CLAUDE_PROJECT_DIR")
        && !claude_dir.trim().is_empty()
    {
        return Some(ClientId::Claude);
    }
    Some(ClientId::Codex)
}

/// Resolves the current hook client ID from environment variables (`NHM_CLIENT` /
/// `HOOKMAKER_CLIENT` / `CLAUDE_PROJECT_DIR`), defaulting to `Some(ClientId::Codex)`.
pub fn get_hook_client_id() -> Option<ClientId> {
    resolve_hook_client_id(None)
}

/// Returns the lowercase client label or `"unknown"` when `None`.
pub fn client_label(client: Option<ClientId>) -> &'static str {
    match client {
        Some(id) => id.as_str(),
        None => "unknown",
    }
}

/// Normalizes hook prose while preserving workflow verdict lines and `.env: ` warnings.
pub fn normalize_hook_prose(text: &str, kind: HookResultKind, hook_name: &str) -> String {
    let mut normalized = collapse_blank_runs_preserving_verdicts(text);
    if matches!(kind, HookResultKind::Context | HookResultKind::Advisory) {
        normalized = rewrite_advisory_terminology(&normalized);
    }
    if !hook_name.is_empty() {
        let prefix = format!("{hook_name}:");
        if !normalized.starts_with(&prefix) {
            let advisory_tag = if matches!(kind, HookResultKind::Context | HookResultKind::Advisory)
            {
                "Advisory. "
            } else {
                ""
            };
            normalized = format!("{hook_name}: {advisory_tag}{normalized}");
        }
    }
    normalized
}

fn collapse_blank_runs_preserving_verdicts(text: &str) -> String {
    let Ok(verdict_re) = Regex::new(
        r"((?:\r?\n){3}# \*\*(?:DEEP DEBUG|FINAL CLOSURE): (?:COMPLETE|BLOCKED)\*\*(?:\r?\n){3})",
    ) else {
        return text.to_owned();
    };
    let Ok(blank_run_re) = Regex::new(r"(\r?\n)(?:[ \t]*\r?\n)+") else {
        return text.to_owned();
    };
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for m in verdict_re.find_iter(text) {
        if m.start() > last {
            let seg = &text[last..m.start()];
            out.push_str(&blank_run_re.replace_all(seg, "\n"));
        }
        out.push_str(m.as_str());
        last = m.end();
    }
    if last < text.len() {
        out.push_str(&blank_run_re.replace_all(&text[last..], "\n"));
    }
    out
}

fn rewrite_advisory_terminology(text: &str) -> String {
    let Ok(blocked_re) = RegexBuilder::new(r"\bblocked\b")
        .case_insensitive(true)
        .build()
    else {
        return text.to_owned();
    };
    let Ok(blocking_re) = RegexBuilder::new(r"\bblocking\b")
        .case_insensitive(true)
        .build()
    else {
        return text.to_owned();
    };
    let Ok(unknown_re) = RegexBuilder::new(r"\bUNKNOWN blocks\b")
        .case_insensitive(true)
        .build()
    else {
        return text.to_owned();
    };

    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        if line.contains(".env: ") {
            out.push_str(line);
            continue;
        }
        let step1 = replace_unless_verdict_prefix(line, &blocked_re, "unverified");
        let step2 = replace_unless_verdict_prefix(&step1, &blocking_re, "advisory");
        let step3 = unknown_re.replace_all(&step2, "UNKNOWN; advisory");
        out.push_str(&step3);
    }
    out
}

fn replace_unless_verdict_prefix(line: &str, re: &Regex, replacement: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut last = 0;
    for m in re.find_iter(line) {
        let before = &line[..m.start()];
        let is_verdict = before.ends_with("DEEP DEBUG: ") || before.ends_with("FINAL CLOSURE: ");
        if !is_verdict {
            out.push_str(&line[last..m.start()]);
            out.push_str(replacement);
            last = m.end();
        }
    }
    out.push_str(&line[last..]);
    out
}

/// Formats a semantic `HookOutput` into the exact JSON payload and exit code for the client.
pub fn format_hook_result(
    output: &HookOutput,
    _hook_input: Option<&HookInput>,
) -> WriteHookResultOutcome {
    let mut outcome = WriteHookResultOutcome {
        emitted: false,
        shape: "none".to_owned(),
        exit_code: 0,
        degraded: false,
        degraded_reason: String::new(),
        stdout_json: None,
        stderr_line: None,
    };
    if output.kind == HookResultKind::Silent {
        return outcome;
    }

    let raw_text = if output.kind == HookResultKind::Block {
        if output.reason.trim().is_empty() {
            &output.message
        } else {
            &output.reason
        }
    } else if output.message.trim().is_empty() {
        &output.reason
    } else {
        &output.message
    };

    let text = if !output.hook_name.is_empty() && !raw_text.trim().is_empty() {
        normalize_hook_prose(raw_text, output.kind, &output.hook_name)
    } else {
        raw_text.to_owned()
    };

    let client = if output.explicit_client_unknown {
        None
    } else if let Some(c) = output.client {
        Some(c)
    } else {
        get_hook_client_id()
    };

    let Some(client_id) = client else {
        outcome.degraded = true;
        outcome.degraded_reason =
            "client is unknown; no output contract, emitted nothing.".to_owned();
        return outcome;
    };

    if text.trim().is_empty() {
        outcome.degraded = true;
        outcome.degraded_reason = format!("no {} text; emitted nothing.", output.kind.as_str());
        return outcome;
    }

    if matches!(output.kind, HookResultKind::Deny | HookResultKind::Allow) {
        let decision = if output.kind == HookResultKind::Deny {
            "deny"
        } else {
            "allow"
        };
        if client_id == ClientId::Claude {
            let payload = json!({
                "hookSpecificOutput": {
                    "hookEventName": output.event_name,
                    "permissionDecision": decision,
                    "permissionDecisionReason": text,
                },
                "systemMessage": text,
            });
            outcome.stdout_json = Some(payload.to_string());
            outcome.emitted = true;
            outcome.shape = format!("claudePermission{decision}");
        } else {
            let payload = json!({ "systemMessage": text });
            outcome.stdout_json = Some(payload.to_string());
            outcome.emitted = true;
            outcome.shape = format!("{}Permission{decision}", client_id.as_str());
            if output.kind == HookResultKind::Deny {
                outcome.stderr_line = Some(text);
                outcome.exit_code = 2;
            }
        }
        return outcome;
    }

    let mut effective_kind = output.kind;
    if output.kind == HookResultKind::Block && !client_id.can_block_event(&output.event_name) {
        effective_kind = HookResultKind::Advisory;
        outcome.degraded = true;
        outcome.degraded_reason = format!(
            "{} documents no block mechanism on {}; strongest supported advisory, NOT enforced gate",
            client_id.as_str(),
            output.event_name
        );
    }

    let (payload, shape) = if effective_kind == HookResultKind::Block {
        (
            json!({ "decision": "block", "reason": text }),
            "decisionBlock".to_owned(),
        )
    } else if matches!(output.event_name.as_str(), "Stop" | "SubagentStop") {
        (
            json!({ "systemMessage": text }),
            format!("{}SystemMessage", client_id.as_str()),
        )
    } else {
        (
            json!({
                "hookSpecificOutput": {
                    "hookEventName": output.event_name,
                    "additionalContext": text,
                }
            }),
            format!("{}Context", client_id.as_str()),
        )
    };

    outcome.stdout_json = Some(payload.to_string());
    outcome.emitted = true;
    outcome.shape = shape;
    outcome
}

const HARD_DENY_CONDITIONS: &[&str] = &[
    "skill-manifest-parity",
    "bare-cargo-clean",
    "rust-stable-channel",
    "desktop-headed",
    "local-ci-consent",
];

fn resolve_normalized_emitted_text(output: &HookOutput) -> String {
    let raw_text = if output.kind == HookResultKind::Block {
        if output.reason.trim().is_empty() {
            &output.message
        } else {
            &output.reason
        }
    } else if output.message.trim().is_empty() {
        &output.reason
    } else {
        &output.message
    };
    if !output.hook_name.is_empty() && !raw_text.trim().is_empty() {
        normalize_hook_prose(raw_text, output.kind, &output.hook_name)
    } else {
        raw_text.to_owned()
    }
}

pub(crate) fn claim_hook_finding_in(
    state_dir: &Path,
    output: &HookOutput,
    hook_input: &HookInput,
    emitted_text: &str,
) -> bool {
    let cwd = hook_input.cwd_str();
    if cwd.trim().is_empty() {
        return false;
    }
    let val = hook_input.to_value();
    let identity = get_delivery_identity(&val);
    if identity.trim().is_empty() {
        return false;
    }
    let norm_cwd = normalize_path(cwd).to_lowercase();
    let claim_path = state_dir.join(format!("HookFinding-{}.json", short_hash(&norm_cwd)));
    let fp = short_hash(emitted_text);
    let claim_id = format!("{identity}|{}|{}|{fp}", output.hook_name, output.event_name);
    match invoke_delivery_claim(&claim_path, &claim_id, &fp, -1, false) {
        Ok(claim) => claim.ok && claim.admitted,
        Err(_) => false,
    }
}

/// Formats and writes the hook result to stdout/stderr, returning the emission outcome and exit code (`0` or `2`).
pub fn write_hook_result(
    output: &HookOutput,
    hook_input: Option<&HookInput>,
) -> io::Result<WriteHookResultOutcome> {
    let outcome = format_hook_result(output, hook_input);
    if outcome.emitted
        && output.kind != HookResultKind::Allow
        && !output.hook_name.trim().is_empty()
        && let Some(inp) = hook_input
    {
        let skip_claim = output.kind == HookResultKind::Deny
            && HARD_DENY_CONDITIONS.contains(&output.condition.as_str());
        if !skip_claim {
            let emitted_text = resolve_normalized_emitted_text(output);
            let admitted = hookmaker_state_dir()
                .map(|dir| claim_hook_finding_in(&dir, output, inp, &emitted_text))
                .unwrap_or(false);
            if !admitted {
                return Ok(WriteHookResultOutcome {
                    emitted: false,
                    shape: "none".to_owned(),
                    exit_code: 0,
                    degraded: false,
                    degraded_reason: String::new(),
                    stdout_json: None,
                    stderr_line: None,
                });
            }
        }
    }
    if let Some(ref json_line) = outcome.stdout_json {
        let mut stdout = io::stdout().lock();
        writeln!(stdout, "{json_line}")?;
        stdout.flush()?;
    }
    if let Some(ref err_line) = outcome.stderr_line {
        let mut stderr = io::stderr().lock();
        writeln!(stderr, "{err_line}")?;
        stderr.flush()?;
    }
    Ok(outcome)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_hook_input_with_bom_and_tracks_last_assistant_message() {
        let raw =
            "\u{FEFF}{\"session_id\":\"s1\",\"cwd\":\"/repo\",\"last_assistant_message\":null}";
        let parsed = HookInput::from_json_str(raw);
        assert!(parsed.is_some());
        if let Some(input) = parsed {
            assert_eq!(input.session_id_str(), "s1");
            assert_eq!(input.cwd_str(), "/repo");
            assert!(input.has_field("last_assistant_message"));
            assert!(input.field_str("last_assistant_message").is_none());
        }
    }

    #[test]
    fn formats_claude_and_codex_outputs_and_exit_codes() {
        let claude_deny = HookOutput::new("PreToolUse", HookResultKind::Deny)
            .with_client(ClientId::Claude)
            .with_reason("nope");
        let res_claude = format_hook_result(&claude_deny, None);
        assert!(res_claude.emitted);
        assert_eq!(res_claude.exit_code, 0);
        assert_eq!(res_claude.shape, "claudePermissiondeny");

        let codex_deny = HookOutput::new("PreToolUse", HookResultKind::Deny)
            .with_client(ClientId::Codex)
            .with_reason("nope");
        let res_codex = format_hook_result(&codex_deny, None);
        assert!(res_codex.emitted);
        assert_eq!(res_codex.exit_code, 2);
        assert_eq!(res_codex.shape, "codexPermissiondeny");
        assert_eq!(res_codex.stderr_line.as_deref(), Some("nope"));

        let degraded = HookOutput::new("SessionStart", HookResultKind::Block)
            .with_client(ClientId::Claude)
            .with_reason("blocked by check");
        let res_deg = format_hook_result(&degraded, None);
        assert!(res_deg.degraded);
        assert_eq!(res_deg.shape, "claudeContext");
    }

    #[test]
    fn resolves_explicit_and_unknown_clients() {
        assert_eq!(
            resolve_hook_client_id(Some("claude")),
            Some(ClientId::Claude)
        );
        assert_eq!(
            resolve_hook_client_id(Some("OpenCode")),
            Some(ClientId::OpenCode)
        );
        assert_eq!(resolve_hook_client_id(Some("bogus")), None);
        assert_eq!(client_label(None), "unknown");
    }

    #[test]
    fn hook_finding_claim_dedupes_identical_fingerprint_and_allows_distinct() {
        let tmp = tempfile::TempDir::new().expect("temp dir");
        let inp = HookInput::from_json_str(
            r#"{"session_id":"s1","cwd":"C:\\nhm-fixed-cwd","hook_event_name":"UserPromptSubmit","prompt":"hi"}"#,
        )
        .expect("input");
        let out = HookOutput::new("UserPromptSubmit", HookResultKind::Context)
            .with_hook_name("Writing-Voice-Check")
            .with_message("VOICE: test note");
        assert!(claim_hook_finding_in(
            tmp.path(),
            &out,
            &inp,
            "Writing-Voice-Check: Advisory. VOICE: test note"
        ));
        assert!(!claim_hook_finding_in(
            tmp.path(),
            &out,
            &inp,
            "Writing-Voice-Check: Advisory. VOICE: test note"
        ));
        assert!(claim_hook_finding_in(
            tmp.path(),
            &out,
            &inp,
            "Writing-Voice-Check: Advisory. VOICE: updated note"
        ));
    }
}
