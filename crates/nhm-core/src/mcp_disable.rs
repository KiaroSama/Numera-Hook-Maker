//! Per-project MCP server disable resolution across all 5 harnesses: Claude
//! `~/.claude.json` + settings, Antigravity/OpenCode `project-policies.json`,
//! Codex `config.toml`, and Hermes `config.yaml`.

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
    convert_from_mcp_disable_json(&read_bounded_utf8_file(path)?)
}

/// Explicit file overrides for all 5 harness disable-policy layers.
#[derive(Debug, Default, Clone)]
pub struct HarnessDisablePaths<'a> {
    pub user_claude_json: &'a str,
    pub settings_paths: &'a [String],
    pub gemini_policies_json: &'a str,
    pub codex_config_toml: &'a str,
    pub hermes_config_yaml: &'a str,
}

/// Resolves all locally disabled MCP server names for `project_root`.
pub fn get_project_disabled_mcp_servers(
    project_root: &str,
    user_claude_json_path: &str,
    settings_paths: &[String],
) -> Vec<String> {
    get_project_disabled_mcp_servers_with_paths(
        project_root,
        &HarnessDisablePaths {
            user_claude_json: user_claude_json_path,
            settings_paths,
            gemini_policies_json: "",
            codex_config_toml: "",
            hermes_config_yaml: "",
        },
    )
}

/// Resolves locally disabled MCP server names across all 5 harnesses with explicit path overrides.
pub fn get_project_disabled_mcp_servers_with_paths(
    project_root: &str,
    paths: &HarnessDisablePaths<'_>,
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

    let root_keys = canonical_project_keys(project_root);

    // Layer 1: Claude ~/.claude.json projects (forward-slash AND legacy backslash keys, no early break).
    let claude_json = resolve_home_policy_path(
        paths.user_claude_json,
        "CLAUDE_USER_JSON_PATH",
        &[".claude.json"],
    );
    if !root_keys.is_empty()
        && let Some(claude_path) = claude_json
        && let Some(Value::Object(doc)) = read_mcp_disable_json_file(&claude_path)
        && let Some(Value::Object(projects)) = doc.get("projects")
    {
        for (key, proj_val) in projects {
            if !is_path_rooted_str(key) || !project_key_matches(key, &root_keys) {
                continue;
            }
            let Some(proj) = proj_val.as_object() else {
                continue;
            };
            if let Some(Value::Array(list)) = proj.get("disabledMcpServers") {
                list.iter()
                    .filter_map(value_as_scalar_string)
                    .for_each(|n| add_name(&n));
            }
            if let Some(Value::Object(servers)) = proj.get("mcpServers") {
                for (srv_key, srv_val) in servers {
                    if srv_val.get("enabled").and_then(Value::as_bool) == Some(false) {
                        add_name(srv_key);
                    }
                }
            }
        }
    }

    // Layer 2: Claude settings files (user -> project -> project-local, later wins for enabledPlugins).
    let mut plugin_state: HashMap<String, bool> = HashMap::new();
    for settings_file in resolve_settings_files(project_root, paths.settings_paths) {
        let Some(Value::Object(sdoc)) = read_mcp_disable_json_file(&settings_file) else {
            continue;
        };
        if let Some(Value::Array(denied_list)) = sdoc.get("deniedMcpServers") {
            for denied in denied_list {
                match denied {
                    Value::Object(o) => {
                        if let Some(sn) = o.get("serverName").and_then(Value::as_str) {
                            add_name(sn);
                        }
                    }
                    Value::String(s) => add_name(s),
                    _ => {}
                }
            }
        }
        if let Some(Value::Array(rules)) = sdoc.get("permissions").and_then(|p| p.get("deny"))
            && let Some(re) = DENY_RULE_RE.as_ref()
        {
            for rule in rules {
                if let Some(caps) = rule.as_str().and_then(|t| re.captures(t)) {
                    add_name(&caps[1]);
                }
            }
        }
        if let Some(Value::Object(eps)) = sdoc.get("enabledPlugins") {
            for (pk, val) in eps {
                if let Some(b) = val.as_bool() {
                    plugin_state.insert(pk.to_lowercase(), b);
                }
            }
        }
    }
    for (pk, enabled) in &plugin_state {
        if !enabled && let Some(conns) = plugin_connectors_for_key(pk) {
            conns.iter().for_each(|c| add_name(c));
        }
    }

    // Layer 3: Shared Antigravity & OpenCode ~/.gemini/config/project-policies.json.
    if !root_keys.is_empty()
        && let Some(p) = resolve_home_policy_path(
            paths.gemini_policies_json,
            "GEMINI_PROJECT_POLICIES_PATH",
            &[".gemini", "config", "project-policies.json"],
        )
        && let Some(Value::Object(doc)) = read_mcp_disable_json_file(&p)
    {
        collect_gemini_project_policies(&doc, &root_keys, &mut add_name);
    }

    // Layer 4: Codex ~/.codex/config.toml ([projects.<path>]).
    if !root_keys.is_empty()
        && let Some(p) = resolve_home_policy_path(
            paths.codex_config_toml,
            "CODEX_CONFIG_TOML_PATH",
            &[".codex", "config.toml"],
        )
        && let Some(text) = read_bounded_utf8_file(&p)
    {
        parse_codex_project_disabled_mcp(&text, &root_keys)
            .iter()
            .for_each(|n| add_name(n));
    }

    // Layer 5: Hermes config.yaml (plugins.disabled).
    if let Some(p) = resolve_hermes_config_yaml(paths.hermes_config_yaml)
        && let Some(text) = read_bounded_utf8_file(&p)
    {
        for plugin in parse_yaml_plugins_disabled(&text) {
            if let Some(conns) = plugin_connectors_for_key(&plugin) {
                conns.iter().for_each(|c| add_name(c));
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

fn resolve_home_policy_path(explicit: &str, env_var: &str, rel: &[&str]) -> Option<String> {
    if !explicit.trim().is_empty() {
        return Some(explicit.to_string());
    }
    if let Ok(env_path) = std::env::var(env_var)
        && !env_path.trim().is_empty()
    {
        return Some(env_path);
    }
    let mut path = user_home_dir()?;
    for seg in rel {
        path.push(seg);
    }
    Some(path.to_string_lossy().into_owned())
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

fn is_windows_drive_path(path: &str) -> bool {
    let b = path.as_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'/' || b[2] == b'\\')
}

fn normalize_windows_drive_lexical(path: &str) -> String {
    let drive = &path[..2];
    let mut stack: Vec<&str> = Vec::new();
    for part in path[2..].split(['/', '\\']) {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            stack.pop();
        } else {
            stack.push(part);
        }
    }
    if stack.is_empty() {
        format!("{drive}/")
    } else {
        format!("{drive}/{}", stack.join("/"))
    }
}

fn canonical_project_key(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix("//?/"))
        .unwrap_or(trimmed);
    let base = if is_windows_drive_path(stripped) {
        normalize_windows_drive_lexical(stripped)
    } else {
        normalize_lexical_path(stripped)
            .unwrap_or_else(|_| stripped.to_string())
            .replace('\\', "/")
    };
    let mut out = String::with_capacity(base.len());
    for ch in base.chars() {
        if ch == '/' && out.ends_with('/') {
            continue;
        }
        out.push(ch);
    }
    let keep = if is_windows_drive_path(&out) { 3 } else { 1 };
    while out.len() > keep && out.ends_with('/') {
        out.pop();
    }
    if cfg!(windows) || is_windows_drive_path(&out) {
        out.to_ascii_lowercase()
    } else {
        out
    }
}

fn canonical_project_keys(path: &str) -> Vec<String> {
    let raw = canonical_project_key(path);
    if raw.is_empty() {
        return Vec::new();
    }
    let mut keys = vec![raw.clone()];
    let trimmed = path.trim();
    let stripped = trimmed
        .strip_prefix(r"\\?\")
        .or_else(|| trimmed.strip_prefix("//?/"))
        .unwrap_or(trimmed);
    if cfg!(windows) || !is_windows_drive_path(stripped) {
        let resolved = canonical_project_key(&crate::paths::resolve_real_directory_path(stripped));
        if !resolved.is_empty() && resolved != raw {
            keys.push(resolved);
        }
    }
    keys
}

fn project_key_matches(candidate: &str, root_keys: &[String]) -> bool {
    if root_keys.is_empty() {
        return false;
    }
    canonical_project_keys(candidate)
        .iter()
        .any(|ck| root_keys.iter().any(|rk| rk == ck))
}

fn policy_prefix_match_len(policy_keys: &[String], root_keys: &[String]) -> Option<usize> {
    let mut best: Option<usize> = None;
    for rk in root_keys {
        for mk in policy_keys {
            if rk == mk
                || rk
                    .strip_prefix(mk.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
            {
                best = Some(best.map_or(mk.len(), |b| b.max(mk.len())));
            }
        }
    }
    best
}

fn plugin_connectors_for_key(pk: &str) -> Option<&'static [&'static str]> {
    let lower = pk.trim().to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    let has_at = lower.contains('@');
    PLUGIN_MCP_CONNECTOR_MAP.iter().find_map(|(full, conns)| {
        let fl = full.to_ascii_lowercase();
        let hit = lower == fl || (!has_at && fl.split('@').next() == Some(lower.as_str()));
        hit.then_some(*conns)
    })
}

fn collect_gemini_project_policies(
    doc: &serde_json::Map<String, Value>,
    root_keys: &[String],
    add_name: &mut impl FnMut(&str),
) {
    let mut apply_best = |candidates: Vec<(usize, &serde_json::Map<String, Value>)>| {
        let Some(best) = candidates.iter().map(|(l, _)| *l).max() else {
            return;
        };
        for (_, entry) in candidates.into_iter().filter(|(l, _)| *l == best) {
            if let Some(Value::Array(list)) = entry.get("disabledMcpServers") {
                list.iter()
                    .filter_map(value_as_scalar_string)
                    .for_each(|s| add_name(&s));
            }
            if let Some(Value::Array(plugins)) = entry.get("disabledPlugins") {
                plugins
                    .iter()
                    .filter_map(Value::as_str)
                    .filter_map(plugin_connectors_for_key)
                    .flatten()
                    .for_each(|c| add_name(c));
            }
        }
    };
    let mut matched = Vec::new();
    match doc.get("projects") {
        Some(Value::Array(entries)) => {
            for obj in entries.iter().filter_map(Value::as_object) {
                let pkeys: Vec<String> = ["matchKey", "path"]
                    .iter()
                    .filter_map(|f| obj.get(*f).and_then(Value::as_str))
                    .flat_map(canonical_project_keys)
                    .collect();
                if let Some(len) = policy_prefix_match_len(&pkeys, root_keys) {
                    matched.push((len, obj));
                }
            }
        }
        Some(Value::Object(map)) => {
            for (k, obj) in map
                .iter()
                .filter_map(|(k, v)| v.as_object().map(|o| (k, o)))
            {
                if let Some(len) = policy_prefix_match_len(&canonical_project_keys(k), root_keys) {
                    matched.push((len, obj));
                }
            }
        }
        _ => return,
    }
    apply_best(matched);
}

fn read_bounded_utf8_file(path: &str) -> Option<String> {
    if path.trim().is_empty() {
        return None;
    }
    let meta = fs::metadata(path).ok()?;
    if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_JSON_BYTES {
        return None;
    }
    let mut buf = Vec::new();
    File::open(path)
        .ok()?
        .take(MAX_JSON_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_JSON_BYTES {
        return None;
    }
    String::from_utf8(buf)
        .ok()
        .map(|s| s.trim_start_matches('\u{FEFF}').to_owned())
}

fn resolve_hermes_config_yaml(explicit: &str) -> Option<String> {
    if !explicit.trim().is_empty() {
        return Some(explicit.to_string());
    }
    if let Ok(p) = std::env::var("HERMES_CONFIG_YAML_PATH")
        && !p.trim().is_empty()
    {
        return Some(p);
    }
    if let Ok(hh) = std::env::var("HERMES_HOME")
        && !hh.trim().is_empty()
    {
        return Some(
            PathBuf::from(hh)
                .join("config.yaml")
                .to_string_lossy()
                .into_owned(),
        );
    }
    let home = user_home_dir()?;
    let home_yaml = home.join(".hermes").join("config.yaml");
    if home_yaml.is_file() {
        return Some(home_yaml.to_string_lossy().into_owned());
    }
    #[cfg(windows)]
    {
        let tmp = canonical_project_key(&std::env::temp_dir().to_string_lossy());
        let hm = canonical_project_key(&home.to_string_lossy());
        let installed = PathBuf::from(r"G:\Program Files\Hermes\config.yaml");
        if !tmp.is_empty() && !hm.starts_with(&tmp) && installed.is_file() {
            return Some(installed.to_string_lossy().into_owned());
        }
    }
    None
}

fn strip_hash_comment(line: &str) -> &str {
    let (mut sq, mut dq, mut esc) = (false, false, false);
    for (idx, ch) in line.char_indices() {
        if esc {
            esc = false;
        } else if dq && ch == '\\' {
            esc = true;
        } else if ch == '"' && !sq {
            dq = !dq;
        } else if ch == '\'' && !dq {
            sq = !sq;
        } else if ch == '#' && !sq && !dq {
            return &line[..idx];
        }
    }
    line
}

fn unquote_scalar(raw: &str) -> String {
    let t = raw.trim();
    if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
        return t[1..t.len() - 1].replace("''", "'");
    }
    if t.len() >= 2 && t.starts_with('"') && t.ends_with('"') {
        let (mut out, mut esc) = (String::new(), false);
        for ch in t[1..t.len() - 1].chars() {
            if esc {
                match ch {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    o => {
                        out.push('\\');
                        out.push(o);
                    }
                }
                esc = false;
            } else if ch == '\\' {
                esc = true;
            } else {
                out.push(ch);
            }
        }
        return out;
    }
    t.to_string()
}

fn parse_toml_table_segments(header: &str) -> Vec<String> {
    let (mut segs, mut cur, mut sq, mut dq, mut esc) =
        (Vec::new(), String::new(), false, false, false);
    for ch in header.chars() {
        if esc {
            cur.push('\\');
            cur.push(ch);
            esc = false;
            continue;
        }
        if dq && ch == '\\' {
            esc = true;
            continue;
        }
        if ch == '\'' && !dq {
            sq = !sq;
            cur.push(ch);
        } else if ch == '"' && !sq {
            dq = !dq;
            cur.push(ch);
        } else if ch == '.' && !sq && !dq {
            if !cur.trim().is_empty() {
                segs.push(unquote_scalar(&cur));
            }
            cur.clear();
        } else {
            cur.push(ch);
        }
    }
    if !cur.trim().is_empty() {
        segs.push(unquote_scalar(&cur));
    }
    segs
}

fn push_csv_scalars(chunk: &str, out: &mut Vec<String>) {
    let (mut cur, mut sq, mut dq, mut esc) = (String::new(), false, false, false);
    for ch in chunk.chars() {
        if esc {
            cur.push(ch);
            esc = false;
            continue;
        }
        if dq && ch == '\\' {
            cur.push(ch);
            esc = true;
            continue;
        }
        match ch {
            '\'' if !dq => {
                sq = !sq;
                cur.push(ch);
            }
            '"' if !sq => {
                dq = !dq;
                cur.push(ch);
            }
            ',' if !sq && !dq => {
                let v = unquote_scalar(&cur);
                if !v.is_empty() {
                    out.push(v);
                }
                cur.clear();
            }
            _ => cur.push(ch),
        }
    }
    let v = unquote_scalar(&cur);
    if !v.is_empty() {
        out.push(v);
    }
}

fn parse_codex_project_disabled_mcp(text: &str, root_keys: &[String]) -> Vec<String> {
    let (mut disabled, mut active_proj, mut in_array) = (Vec::new(), false, false);
    let mut active_server: Option<String> = None;
    for raw_line in text.lines() {
        let trimmed = strip_hash_comment(raw_line).trim();
        if trimmed.is_empty() {
            continue;
        }
        if in_array {
            if let Some(end) = trimmed.find(']') {
                push_csv_scalars(&trimmed[..end], &mut disabled);
                in_array = false;
            } else {
                push_csv_scalars(trimmed, &mut disabled);
            }
            continue;
        }
        if let Some(inner) = trimmed.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            active_proj = false;
            active_server = None;
            let segs = parse_toml_table_segments(inner.trim());
            if segs.len() >= 2
                && segs[0].eq_ignore_ascii_case("projects")
                && project_key_matches(&segs[1], root_keys)
            {
                active_proj = segs.len() == 2
                    || (segs.len() == 4 && segs[2].eq_ignore_ascii_case("mcp_servers"));
                if segs.len() == 4 && active_proj {
                    active_server = Some(segs[3].clone());
                }
            }
            continue;
        }
        if !active_proj {
            continue;
        }
        let Some((k, v)) = trimmed.split_once('=') else {
            continue;
        };
        let (kn, val) = (k.trim().to_ascii_lowercase(), v.trim());
        if let Some(ref srv) = active_server {
            if kn == "enabled" && val.eq_ignore_ascii_case("false") {
                disabled.push(srv.clone());
            }
        } else if matches!(kn.as_str(), "disabledmcpservers" | "disabled_mcp_servers") {
            if let Some(rest) = val.strip_prefix('[') {
                if let Some(end) = rest.find(']') {
                    push_csv_scalars(&rest[..end], &mut disabled);
                } else {
                    push_csv_scalars(rest, &mut disabled);
                    in_array = true;
                }
            }
        } else if kn.starts_with("mcp_servers.")
            && kn.ends_with(".enabled")
            && val.eq_ignore_ascii_case("false")
        {
            let segs = parse_toml_table_segments(k.trim());
            if segs.len() == 3 {
                disabled.push(segs[1].clone());
            }
        }
    }
    disabled
}

fn parse_yaml_plugins_disabled(text: &str) -> Vec<String> {
    let (mut out, mut in_plugins, mut in_disabled, mut dis_indent) =
        (Vec::new(), false, false, 0usize);
    for raw_line in text.lines() {
        let stripped = strip_hash_comment(raw_line);
        let trimmed = stripped.trim();
        if trimmed.is_empty() {
            continue;
        }
        let indent = stripped.len() - stripped.trim_start_matches(' ').len();
        if indent == 0 {
            in_plugins = trimmed == "plugins:";
            in_disabled = false;
            continue;
        }
        if !in_plugins {
            continue;
        }
        if in_disabled && indent <= dis_indent && !trimmed.starts_with('-') {
            in_disabled = false;
        }
        if let Some(rest) = trimmed.strip_prefix("disabled:").map(str::trim) {
            if let Some(inner) = rest.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
                push_csv_scalars(inner, &mut out);
                in_disabled = false;
            } else {
                in_disabled = rest.is_empty();
                dis_indent = indent;
            }
        } else if in_disabled && let Some(item) = trimmed.strip_prefix('-') {
            let v = unquote_scalar(item);
            if !v.is_empty() {
                out.push(v);
            }
        }
    }
    out
}

fn is_path_rooted_str(path: &str) -> bool {
    if is_windows_drive_path(path.trim()) {
        return true;
    }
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

#[cfg(test)]
#[path = "../tests/coverage_cases/mcp_disable.rs"]
mod tests;
