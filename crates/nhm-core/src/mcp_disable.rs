//! Per-project MCP server disable resolution (`hooks/_mcpdisable.ps1`).
//!
//! Collects locally disabled MCP server names (case-insensitive) across:
//!   1. `~/.claude.json` -> `projects` (all normalized path matches, no early break)
//!   2. Settings files (user -> project -> project-local, later wins):
//!      `deniedMcpServers[].serverName` and `permissions.deny` matching `^mcp__([^_][^:]*)__\*$`
//!   3. Merged `enabledPlugins` (`false`) for plugin-owned MCP connectors.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::repo_trust::normalize_lexical_path;

const MAX_JSON_BYTES: u64 = 2 * 1024 * 1024;

static DENY_RULE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)^mcp__([^_][^:]*)__\*$").ok());

const PLUGIN_MCP_CONNECTOR_MAP: &[(&str, &[&str])] = &[
    ("rust-anything@rust-anything", &["rust-anything"]),
    ("fast-anything@fast-anything", &["fast-anything"]),
    ("cloudflare@cloudflare", &["cloudflare"]),
    (
        "chrome-devtools-mcp@chrome-devtools-plugins",
        &["chrome-devtools"],
    ),
    ("claude-bughunter@elementalsouls", &["hackerone"]),
    ("context-mode@context-mode", &["context-mode"]),
    ("slint@slint", &["slint-docs", "slint-preview"]),
];

/// Parses JSON text into a `serde_json::Value`, returning `None` on blank or invalid input.
pub fn convert_from_mcp_disable_json(raw: &str) -> Option<Value> {
    let trimmed = raw.trim_start_matches('\u{FEFF}');
    if trimmed.trim().is_empty() {
        return None;
    }
    serde_json::from_str::<Value>(trimmed).ok()
}

/// Reads and parses a UTF-8 JSON file up to 2 MiB, returning `None` on error or invalid JSON.
pub fn read_mcp_disable_json_file(path: &str) -> Option<Value> {
    if path.trim().is_empty() {
        return None;
    }
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_JSON_BYTES {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_JSON_BYTES + 1).read_to_end(&mut buf).ok()?;
    if buf.len() as u64 > MAX_JSON_BYTES {
        return None;
    }
    let text = std::str::from_utf8(&buf).ok()?;
    convert_from_mcp_disable_json(text)
}

/// Resolves all locally disabled MCP server names for `project_root`.
pub fn get_project_disabled_mcp_servers(
    project_root: &str,
    user_claude_json_path: &str,
    settings_paths: &[String],
) -> Vec<String> {
    let mut seen_lower = HashSet::<String>::new();
    let mut result = Vec::<String>::new();

    let mut add_name = |raw_name: &str| {
        let trimmed = raw_name.trim();
        if trimmed.is_empty() {
            return;
        }
        let lower = trimmed.to_lowercase();
        if seen_lower.insert(lower) {
            result.push(trimmed.to_string());
        }
    };

    let normalized_root = if project_root.trim().is_empty() {
        String::new()
    } else {
        normalize_lexical_path(project_root).unwrap_or_else(|_| project_root.trim().to_string())
    };

    // Layer 1: ~/.claude.json projects (inspect EVERY normalized match, no early break).
    let claude_json = resolve_user_claude_json(user_claude_json_path);
    if !normalized_root.is_empty()
        && let Some(claude_path) = claude_json
        && let Some(Value::Object(doc)) = read_mcp_disable_json_file(&claude_path)
        && let Some(Value::Object(projects)) = doc.get("projects")
    {
        for (key, proj_val) in projects {
            if !is_path_rooted_str(key) {
                continue;
            }
            let Ok(norm_key) = normalize_lexical_path(key) else {
                continue;
            };
            if !norm_key.eq_ignore_ascii_case(&normalized_root) {
                continue;
            }
            let Some(proj) = proj_val.as_object() else {
                continue;
            };
            if let Some(Value::Array(disabled_list)) = proj.get("disabledMcpServers") {
                for entry in disabled_list {
                    if let Some(name) = value_as_scalar_string(entry) {
                        add_name(&name);
                    }
                }
            }
            if let Some(Value::Object(servers)) = proj.get("mcpServers") {
                for (server_key, srv_val) in servers {
                    if let Some(srv) = srv_val.as_object()
                        && srv.get("enabled").and_then(Value::as_bool) == Some(false)
                    {
                        add_name(server_key);
                    }
                }
            }
        }
    }

    // Layer 2 & 3: settings files (user -> project -> project-local, later wins for enabledPlugins).
    let files = resolve_settings_files(project_root, settings_paths);
    let mut plugin_state: HashMap<String, bool> = HashMap::new();

    for settings_file in files {
        let Some(Value::Object(sdoc)) = read_mcp_disable_json_file(&settings_file) else {
            continue;
        };

        if let Some(Value::Array(denied_list)) = sdoc.get("deniedMcpServers") {
            for denied in denied_list {
                match denied {
                    Value::Object(obj) => {
                        if let Some(sn) = obj.get("serverName").and_then(Value::as_str) {
                            add_name(sn);
                        }
                    }
                    Value::String(s) => add_name(s),
                    _ => {}
                }
            }
        }

        if let Some(Value::Object(perms)) = sdoc.get("permissions")
            && let Some(Value::Array(deny_rules)) = perms.get("deny")
            && let Some(re) = DENY_RULE_RE.as_ref()
        {
            for rule in deny_rules {
                if let Some(rule_text) = rule.as_str()
                    && let Some(caps) = re.captures(rule_text)
                {
                    add_name(&caps[1]);
                }
            }
        }

        if let Some(Value::Object(enabled_plugins)) = sdoc.get("enabledPlugins") {
            for (pk, val) in enabled_plugins {
                if let Some(b) = val.as_bool() {
                    plugin_state.insert(pk.to_lowercase(), b);
                }
            }
        }
    }

    for (pk, connectors) in PLUGIN_MCP_CONNECTOR_MAP {
        if plugin_state.get(&pk.to_lowercase()) == Some(&false) {
            for conn in *connectors {
                add_name(conn);
            }
        }
    }

    result
}

/// Checks case-insensitively whether `name` appears in `disabled_set`.
pub fn test_mcp_server_disabled(disabled_set: &[String], name: &str) -> bool {
    let target = name.trim();
    if target.is_empty() {
        return false;
    }
    disabled_set
        .iter()
        .any(|item| item.trim().eq_ignore_ascii_case(target))
}

/// JSON-value adapter matching `hooks/_mcpdisable.ps1` `Test-McpServerDisabled`.
pub fn test_mcp_server_disabled_json(disabled_set: Option<&Value>, name: &str) -> bool {
    let target = name.trim();
    if target.is_empty() {
        return false;
    }
    let Some(val) = disabled_set else {
        return false;
    };
    let Some(items) = val.as_array() else {
        return false;
    };
    items.iter().any(|item| {
        item.as_str()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case(target))
    })
}

fn resolve_user_claude_json(explicit: &str) -> Option<String> {
    if !explicit.trim().is_empty() {
        return Some(explicit.to_string());
    }
    if let Ok(env_path) = std::env::var("CLAUDE_USER_JSON_PATH")
        && !env_path.trim().is_empty()
    {
        return Some(env_path);
    }
    user_home_dir().map(|home| home.join(".claude.json").to_string_lossy().into_owned())
}

fn resolve_settings_files(project_root: &str, settings_paths: &[String]) -> Vec<String> {
    if !settings_paths.is_empty() {
        return settings_paths.to_vec();
    }
    if let Ok(env_files) = std::env::var("CLAUDE_SETTINGS_FILES")
        && !env_files.trim().is_empty()
    {
        return env_files
            .split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
    }
    let mut files = Vec::new();
    if let Some(home) = user_home_dir() {
        files.push(
            home.join(".claude")
                .join("settings.json")
                .to_string_lossy()
                .into_owned(),
        );
    }
    if !project_root.trim().is_empty() {
        let root = Path::new(project_root);
        files.push(
            root.join(".claude")
                .join("settings.json")
                .to_string_lossy()
                .into_owned(),
        );
        files.push(
            root.join(".claude")
                .join("settings.local.json")
                .to_string_lossy()
                .into_owned(),
        );
    }
    files
}

fn user_home_dir() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        if let Ok(profile) = std::env::var("USERPROFILE")
            && !profile.trim().is_empty()
        {
            return Some(PathBuf::from(profile));
        }
    }
    if let Ok(home) = std::env::var("HOME")
        && !home.trim().is_empty()
    {
        return Some(PathBuf::from(home));
    }
    None
}

fn is_path_rooted_str(path: &str) -> bool {
    let p = Path::new(path);
    p.is_absolute() || p.has_root()
}

fn value_as_scalar_string(val: &Value) -> Option<String> {
    match val {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}
