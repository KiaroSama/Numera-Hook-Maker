//! Sanitized management audit logging with automatic secret redaction.

use nhm_core::clock::Utc;
use nhm_core::process_tree::get_process_snapshot;
use regex::Regex;
use serde::Serialize;
use serde_json::{Value, json};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use uuid::Uuid;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ManagementAuditIdentity {
    pub run_id: String,
    pub process_id: u32,
    pub process_start_utc: String,
    pub parent_state: String,
    pub parent_id: u32,
    pub parent_name: String,
    pub origin_claim: String,
    pub runtime: String,
}

pub struct ManagementAuditSession {
    identity: ManagementAuditIdentity,
    path: Option<PathBuf>,
    warned: bool,
}

impl ManagementAuditIdentity {
    pub fn capture() -> Self {
        let pid = std::process::id();
        let now = Utc::now().utc_nanos();
        let claim = env::var("HOOKMAKER_CALLER_ORIGIN").unwrap_or_default();
        let origin_claim = match claim.as_str() {
            "human" | "claude" | "codex" | "automation" | "unknown" => claim,
            _ => "unknown".to_owned(),
        };

        static PARENT_CACHE: OnceLock<(String, u32, String)> = OnceLock::new();
        let (parent_state, parent_id, parent_name) = PARENT_CACHE
            .get_or_init(|| {
                let entries = get_process_snapshot(1).unwrap_or_default();
                let self_entry = entries.iter().find(|p| p.process_id == pid);
                let p_id = self_entry.map(|p| p.parent_process_id).unwrap_or(0);
                let parent_entry = if p_id > 0 && p_id != pid {
                    entries.iter().find(|p| p.process_id == p_id)
                } else {
                    None
                };
                match parent_entry {
                    Some(p) => ("observed".to_owned(), p_id, p.name.clone()),
                    None => ("unknown".to_owned(), p_id, "unknown".to_owned()),
                }
            })
            .clone();

        Self {
            run_id: Uuid::new_v4().simple().to_string(),
            process_id: pid,
            process_start_utc: now,
            parent_state,
            parent_id,
            parent_name,
            origin_claim,
            runtime: format!("rust-{}", env!("CARGO_PKG_VERSION")),
        }
    }
}

impl ManagementAuditSession {
    pub fn start(tool_root: &Path, name: &str, explicit_path: Option<&Path>) -> Self {
        let identity = ManagementAuditIdentity::capture();
        let path = if let Some(p) = explicit_path {
            Some(p.to_path_buf())
        } else {
            let dir = env::var("HOOKMAKER_LOG_DIR")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .unwrap_or_else(|| tool_root.join("logs"));
            allocate_log_file(&dir, name).ok()
        };

        let mut session = Self {
            identity,
            path,
            warned: false,
        };
        let identity_val = serde_json::to_value(&session.identity).unwrap_or(Value::Null);
        session.write_event(
            "execution",
            json!({ "tool": name, "identity": identity_val }),
        );
        session
    }

    pub fn log_path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    pub fn write_component(&mut self, component: &str, status: &str, reason: &str) {
        self.write_event(
            "component",
            json!({ "component": component, "status": status, "reason": reason }),
        );
    }

    pub fn write_event(&mut self, event: &str, data: Value) {
        let Some(ref path) = self.path else {
            self.warn_once();
            return;
        };
        let sanitized = sanitize_audit_value(data, 0);
        let entry = json!({
            "event": event,
            "runId": self.identity.run_id,
            "data": sanitized,
        });
        let stamp = Utc::now().format("%Y-%m-%d %H:%M:%S").to_string();
        let line = format!("[{stamp} UTC] [INFO] [AUDIT] {entry}\n");
        if nhm_core::paths::check_state_file(path).is_err() {
            self.warn_once();
            return;
        }
        let res = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .and_then(|mut f| f.write_all(line.as_bytes()));
        if res.is_err() {
            self.warn_once();
        }
    }

    fn warn_once(&mut self) {
        if !self.warned {
            self.warned = true;
            eprintln!(
                "WARNING: Management audit logging is unavailable; the action outcome is unchanged."
            );
        }
    }
}

fn allocate_log_file(dir: &Path, name: &str) -> std::io::Result<PathBuf> {
    if name.is_empty() || name.contains(['/', '\\', ':']) {
        return Err(std::io::Error::other("Invalid log name"));
    }
    let stamp = Utc::now().format("%Y-%m-%d_%H-%M-%S").to_string();
    let base = format!("{name}_{stamp}_UTC");
    nhm_core::paths::check_state_file(&dir.join(format!("{base}.log")))?;
    fs::create_dir_all(dir)?;
    for i in 0..1000u32 {
        let candidate = if i == 0 {
            dir.join(format!("{base}.log"))
        } else {
            dir.join(format!("{base}_{i}.log"))
        };
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(_) => return Ok(candidate),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other(
        "Could not allocate a distinct management log.",
    ))
}

/// Validates and sanitizes an install record id for safe logging.
pub fn sanitize_record_id(id: &str) -> &str {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r"^(?:[a-f0-9]{10}|disc-[a-f0-9]{10,64})$").ok());
    if re.as_ref().is_some_and(|r| r.is_match(id)) {
        id
    } else {
        "unknown"
    }
}

pub fn sanitize_audit_text(raw: &str) -> String {
    static CTRL_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static KV_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static TOK_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static URL_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let mut text = if let Some(re) = CTRL_RE.get_or_init(|| Regex::new(r"[\x00-\x1f\x7f]").ok()) {
        re.replace_all(raw, " ").into_owned()
    } else {
        raw.to_owned()
    };
    if let Some(re) = KV_RE.get_or_init(|| {
        Regex::new(r"(?i)(?:token|password|secret|api[_-]?key|authorization)\s*[:=]\s*\S+").ok()
    }) {
        text = re.replace_all(&text, "[REDACTED]").into_owned();
    }
    if let Some(re) = TOK_RE
        .get_or_init(|| Regex::new(r"(?i)\b(?:sk-[a-z0-9_-]{16,}|gh[pousr]_[a-z0-9]{20,})\b").ok())
    {
        text = re.replace_all(&text, "[REDACTED]").into_owned();
    }
    if let Some(re) = URL_RE.get_or_init(|| Regex::new(r"(?i)\b[a-z][a-z0-9+.-]*://[^/\s]*@").ok())
    {
        text = re.replace_all(&text, "[REDACTED]://").into_owned();
    }
    if text.len() > 2048 {
        let mut end = 2048;
        while !text.is_char_boundary(end) && end > 0 {
            end -= 1;
        }
        format!("{}[TRUNCATED]", &text[..end])
    } else {
        text
    }
}

pub fn sanitize_audit_value(value: Value, depth: usize) -> Value {
    if depth > 10 {
        return Value::String("[TRUNCATED]".to_owned());
    }
    match value {
        Value::String(s) => Value::String(sanitize_audit_text(&s)),
        Value::Array(items) => Value::Array(
            items
                .into_iter()
                .map(|v| sanitize_audit_value(v, depth + 1))
                .collect(),
        ),
        Value::Object(map) => {
            let out = map
                .into_iter()
                .map(|(k, v)| (k, sanitize_audit_value(v, depth + 1)))
                .collect();
            Value::Object(out)
        }
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_tokens_and_url_userinfo() {
        let cleaned = sanitize_audit_text("token=abc123 https://user:pass@example.com/hook");
        assert!(!cleaned.contains("abc123"));
        assert!(!cleaned.contains("user:pass"));
    }
}

#[cfg(test)]
#[path = "../tests/coverage_cases/management_audit.rs"]
mod management_audit_coverage;
