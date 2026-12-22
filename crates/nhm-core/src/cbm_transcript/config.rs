use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

use crate::json_io::strip_utf8_bom;
use crate::paths::normalize_path;

use super::toml::{CBM_ALLOWED_ENV_KEYS, convert_from_cbm_toml_server};

const MAX_CONFIG_BYTES: u64 = 1_048_576;
const MAX_CBM_ARGS: usize = 128;

static DENY_MCP_RULE_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)^mcp__([^_][^:]*)__\*$").ok());

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CbmServiceConfig {
    pub command: String,
    pub arguments: Vec<String>,
    pub environment: HashMap<String, String>,
    pub disabled: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConfigScope {
    Local,
    Server,
    Any,
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var("USERPROFILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("HOME").ok().filter(|s| !s.trim().is_empty()))
        .map(PathBuf::from)
}

fn detect_client_id() -> &'static str {
    if let Ok(explicit) = std::env::var("HOOKMAKER_CLIENT")
        && !explicit.trim().is_empty()
    {
        return match explicit.trim().to_ascii_lowercase().as_str() {
            "claude" => "claude",
            "codex" => "codex",
            _ => "unknown",
        };
    }
    if std::env::var("CLAUDE_PROJECT_DIR")
        .ok()
        .is_some_and(|s| !s.trim().is_empty())
    {
        return "claude";
    }
    "codex"
}

fn read_small_json(path: &Path) -> Option<Value> {
    let meta = std::fs::metadata(path).ok()?;
    if meta.is_dir() || meta.len() == 0 || meta.len() > 2 * MAX_CONFIG_BYTES {
        return None;
    }
    let raw = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(strip_utf8_bom(&raw)).ok()
}

fn same_normalized_root(a: &str, b: &str) -> bool {
    let na = normalize_path(a);
    let nb = normalize_path(b);
    if cfg!(windows) {
        na.eq_ignore_ascii_case(&nb)
    } else {
        na == nb
    }
}

fn is_cbm_disabled_in_project(project_root: &str, claude_override: Option<&str>) -> bool {
    let home = user_home_dir();
    let claude_json = claude_override
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var("CLAUDE_USER_JSON_PATH")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| home.as_ref().map(|h| h.join(".claude.json")));

    if let Some(cj_path) = claude_json
        && let Some(Value::Object(doc)) = read_small_json(&cj_path)
        && let Some(Value::Object(projects)) = doc.get("projects")
    {
        for (key, proj_val) in projects {
            if !Path::new(key).is_absolute() || !same_normalized_root(key, project_root) {
                continue;
            }
            let Value::Object(proj) = proj_val else {
                continue;
            };
            if let Some(Value::Array(disabled_arr)) = proj.get("disabledMcpServers")
                && disabled_arr.iter().any(|v| {
                    v.as_str()
                        .is_some_and(|s| s.trim().eq_ignore_ascii_case("Codebase-Memory-mcp"))
                })
            {
                return true;
            }
            if let Some(Value::Object(servers)) = proj.get("mcpServers")
                && servers.iter().any(|(k, v)| {
                    k.trim().eq_ignore_ascii_case("Codebase-Memory-mcp")
                        && v.get("enabled").and_then(Value::as_bool) == Some(false)
                })
            {
                return true;
            }
        }
    }

    let mut settings_files = Vec::new();
    if let Ok(env_files) = std::env::var("CLAUDE_SETTINGS_FILES")
        && !env_files.trim().is_empty()
    {
        for part in std::env::split_paths(&env_files)
            .filter(|p| !p.as_os_str().is_empty() && !p.to_string_lossy().trim().is_empty())
        {
            settings_files.push(part);
        }
    } else {
        if let Some(h) = &home {
            settings_files.push(h.join(".claude").join("settings.json"));
        }
        if !project_root.trim().is_empty() {
            settings_files.push(
                Path::new(project_root)
                    .join(".claude")
                    .join("settings.json"),
            );
            settings_files.push(
                Path::new(project_root)
                    .join(".claude")
                    .join("settings.local.json"),
            );
        }
    }

    for sf in settings_files {
        let Some(Value::Object(sdoc)) = read_small_json(&sf) else {
            continue;
        };
        if let Some(Value::Array(denied)) = sdoc.get("deniedMcpServers") {
            for entry in denied {
                let name = entry
                    .get("serverName")
                    .and_then(Value::as_str)
                    .or_else(|| entry.as_str());
                if name.is_some_and(|s| s.trim().eq_ignore_ascii_case("Codebase-Memory-mcp")) {
                    return true;
                }
            }
        }
        if let Some(Value::Array(deny_rules)) = sdoc.get("permissions").and_then(|p| p.get("deny"))
        {
            for rule in deny_rules {
                if let Some(rule_str) = rule.as_str()
                    && let Some(re) = DENY_MCP_RULE_RE.as_ref()
                    && let Some(caps) = re.captures(rule_str)
                    && caps[1].trim().eq_ignore_ascii_case("Codebase-Memory-mcp")
                {
                    return true;
                }
            }
        }
    }

    false
}

fn extract_cbm_entry_from_json(
    doc: &Value,
    scope: ConfigScope,
    project_root: &str,
) -> Result<Option<Value>, ()> {
    let Value::Object(map) = doc else {
        return Ok(None);
    };
    let mut entry: Option<Value> = None;

    if scope != ConfigScope::Server
        && let Some(Value::Object(projects)) = map.get("projects")
    {
        for (key, proj_val) in projects {
            if !Path::new(key).is_absolute() || !same_normalized_root(key, project_root) {
                continue;
            }
            if let Value::Object(proj) = proj_val
                && let Some(Value::Object(servers)) = proj.get("mcpServers")
            {
                for (sk, cand) in servers {
                    if sk.eq_ignore_ascii_case("codebase-memory-mcp") {
                        if let Value::Object(cand_map) = cand
                            && let Some(Value::Bool(false)) = cand_map.get("enabled")
                        {
                            return Err(());
                        }
                        entry = Some(cand.clone());
                    }
                }
            }
        }
    }

    if entry.is_none()
        && scope != ConfigScope::Local
        && let Some(Value::Object(servers)) = map.get("mcpServers")
        && let Some(found) = servers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("codebase-memory-mcp"))
            .map(|(_, v)| v)
    {
        entry = Some(found.clone());
    }

    Ok(entry)
}

pub(crate) fn get_cbm_server_config(
    config_paths: Option<&[String]>,
    project_root: &str,
) -> Option<CbmServiceConfig> {
    let effective_root = if project_root.trim().is_empty() {
        std::env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    } else {
        project_root.to_string()
    };

    let claude_override = config_paths.and_then(|paths| {
        paths
            .iter()
            .find(|p| p.to_ascii_lowercase().ends_with(".json"))
            .map(String::as_str)
    });
    if is_cbm_disabled_in_project(&effective_root, claude_override) {
        return Some(CbmServiceConfig {
            disabled: true,
            ..Default::default()
        });
    }

    let sources: Vec<(PathBuf, ConfigScope)> = match config_paths {
        Some(paths) if !paths.is_empty() => paths
            .iter()
            .map(|p| (PathBuf::from(p), ConfigScope::Any))
            .collect(),
        _ => {
            let home = user_home_dir();
            let codex_root = std::env::var("CODEX_HOME")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .map(PathBuf::from)
                .or_else(|| home.as_ref().map(|h| h.join(".codex")));
            let claude_profile = home.as_ref().map(|h| h.join(".claude.json"));

            let mut claude_sources = Vec::new();
            if let Some(cp) = &claude_profile {
                claude_sources.push((cp.clone(), ConfigScope::Local));
            }
            claude_sources.push((
                Path::new(&effective_root).join(".mcp.json"),
                ConfigScope::Server,
            ));
            if let Some(cp) = claude_profile {
                claude_sources.push((cp, ConfigScope::Server));
            }

            let mut codex_sources = vec![(
                Path::new(&effective_root)
                    .join(".codex")
                    .join("config.toml"),
                ConfigScope::Server,
            )];
            if let Some(cr) = codex_root {
                codex_sources.push((cr.join("config.toml"), ConfigScope::Server));
            }

            if detect_client_id() == "codex" {
                codex_sources.into_iter().chain(claude_sources).collect()
            } else {
                claude_sources.into_iter().chain(codex_sources).collect()
            }
        }
    };

    for (candidate, scope) in sources {
        if candidate.as_os_str().is_empty() {
            continue;
        }
        let Ok(meta) = std::fs::metadata(&candidate) else {
            continue;
        };
        if meta.is_dir() || meta.len() > MAX_CONFIG_BYTES {
            continue;
        }
        let Ok(raw) = std::fs::read_to_string(&candidate) else {
            continue;
        };
        let raw_clean = strip_utf8_bom(&raw);

        let is_toml = candidate
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("toml"));

        let entry_opt = if is_toml {
            match convert_from_cbm_toml_server(raw_clean.to_string()) {
                Ok(Value::Null) | Err(_) => None,
                Ok(v) => Some(v),
            }
        } else {
            let Ok(doc) = serde_json::from_str::<Value>(raw_clean) else {
                continue;
            };
            match extract_cbm_entry_from_json(&doc, scope, &effective_root) {
                Ok(v) => v,
                Err(()) => {
                    return Some(CbmServiceConfig {
                        disabled: true,
                        ..Default::default()
                    });
                }
            }
        };

        let Some(Value::Object(entry)) = entry_opt else {
            continue;
        };

        if let Some(enabled_val) = entry.get("enabled") {
            let Some(enabled) = enabled_val.as_bool() else {
                continue;
            };
            if !enabled {
                return Some(CbmServiceConfig {
                    disabled: true,
                    ..Default::default()
                });
            }
        }

        let command = entry
            .get("command")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();

        let mut arguments = Vec::new();
        if let Some(args_val) = entry.get("args") {
            let Some(arr) = args_val.as_array() else {
                continue;
            };
            if arr.len() > MAX_CBM_ARGS {
                continue;
            }
            let mut valid = true;
            for item in arr {
                if let Some(s) = item.as_str() {
                    arguments.push(s.to_string());
                } else {
                    valid = false;
                    break;
                }
            }
            if !valid {
                continue;
            }
        }

        let mut env = HashMap::new();
        if let Some(Value::Object(env_map)) = entry.get("env") {
            for key in CBM_ALLOWED_ENV_KEYS {
                if let Some(Value::String(v)) = env_map.get(*key) {
                    env.insert((*key).to_string(), v.clone());
                }
            }
        }

        return Some(CbmServiceConfig {
            command,
            arguments,
            environment: env,
            disabled: false,
        });
    }

    None
}

/// Resolves the effective CBM service configuration (`Get-CbmServiceConfig`, `hooks/_hooklib.ps1:1095`).
pub fn get_cbm_service_config(
    config: Option<&Value>,
    client_config_paths: Option<&[String]>,
    project_root: &str,
) -> CbmServiceConfig {
    let server = get_cbm_server_config(client_config_paths, project_root);
    if server.as_ref().is_some_and(|s| s.disabled) {
        let mut environment = HashMap::new();
        environment.insert("CBM_CACHE_DIR".to_string(), String::new());
        return CbmServiceConfig {
            environment,
            disabled: true,
            ..Default::default()
        };
    }

    let mut environment = HashMap::new();
    for key in CBM_ALLOWED_ENV_KEYS {
        let mut value = config
            .and_then(|c| c.get(*key))
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if value.trim().is_empty() && key.starts_with("CBM_") {
            value = std::env::var(key).unwrap_or_default();
        }
        if value.trim().is_empty()
            && let Some(srv) = &server
            && let Some(srv_val) = srv.environment.get(*key)
        {
            value = srv_val.clone();
        }
        if value.trim().is_empty() {
            value = std::env::var(key).unwrap_or_default();
        }
        if !value.trim().is_empty() {
            environment.insert((*key).to_string(), value.trim().to_string());
        }
    }

    if !environment.contains_key("CBM_CACHE_DIR")
        && let Some(home) = user_home_dir()
    {
        environment.insert(
            "CBM_CACHE_DIR".to_string(),
            home.join(".cache")
                .join("codebase-memory-mcp")
                .to_string_lossy()
                .into_owned(),
        );
    }

    CbmServiceConfig {
        command: server
            .as_ref()
            .map(|s| s.command.clone())
            .unwrap_or_default(),
        arguments: server.map(|s| s.arguments).unwrap_or_default(),
        environment,
        disabled: false,
    }
}

/// Port of `Get-CbmCacheDir` (`hooks/_hooklib.ps1:1120`).
pub fn get_cbm_cache_dir(
    config: Option<Value>,
    client_config_paths: Option<Vec<String>>,
    project_root: String,
) -> Result<Value, String> {
    if client_config_paths.as_ref().is_some_and(|p| !p.is_empty())
        && let Some(ref cfg) = config
        && !cfg.is_null()
        && !cfg.is_object()
    {
        return Err("Method invocation failed because config does not contain a method named 'ContainsKey'.".to_owned());
    }
    let service = get_cbm_service_config(
        config.as_ref(),
        client_config_paths.as_deref(),
        &project_root,
    );
    Ok(Value::String(
        service
            .environment
            .get("CBM_CACHE_DIR")
            .cloned()
            .unwrap_or_default(),
    ))
}

/// Port of `Get-CbmCacheDirFromClientConfig` (`hooks/_hooklib.ps1:1124`).
pub fn get_cbm_cache_dir_from_client_config(
    config_paths: Option<Vec<String>>,
) -> Result<Value, String> {
    let dir = get_cbm_server_config(config_paths.as_deref(), "")
        .and_then(|s| {
            s.environment
                .get("CBM_CACHE_DIR")
                .map(|v| v.trim().to_string())
        })
        .unwrap_or_default();
    Ok(Value::String(dir))
}

/// Port of `Get-CbmServerCommandFromClientConfig` (`hooks/_hooklib.ps1:1130`).
pub fn get_cbm_server_command_from_client_config(
    config_paths: Option<Vec<String>>,
) -> Result<Value, String> {
    let cmd = get_cbm_server_config(config_paths.as_deref(), "")
        .map(|s| s.command)
        .unwrap_or_default();
    Ok(Value::String(cmd))
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/cbm_config.rs"]
mod coverage_cbm_config;
