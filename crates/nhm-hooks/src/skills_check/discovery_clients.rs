//! Plugin surface resolution, Claude/Codex discovery, and skill overrides
//! (`_pluginidentity.ps1` + `_skilldiscovery.ps1`).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use nhm_core::paths::{is_path_inside, normalize_path};
use nhm_protocol::scope::is_reparse_or_symlink;
use regex::Regex;
use serde_json::Value;

use super::desktop_skills::get_desktop_skill_snapshot;
use super::discovery_core::{
    SkillDiscoveryConfig, dir_mtime_ticks, file_mtime_ticks, read_discovery_json,
    test_discovery_contained_path,
};

pub(super) struct ClaudePluginSurface {
    pub namespace: String,
    pub declared: Vec<String>,
    pub exclusive: bool,
    pub known: bool,
    pub default_enabled: bool,
}

pub(super) struct SkillOverrideState {
    pub skill_overrides: HashMap<String, String>,
    pub disable_bundled_skills: bool,
    pub local_plugin_override_keys: Vec<String>,
}

pub(super) fn get_discovery_relevant_names(prompt: &str) -> Vec<String> {
    if prompt.trim().is_empty() {
        return Vec::new();
    }
    let text: String = prompt.chars().take(32_768).collect();
    let mut out = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    if let Ok(re_exact) = Regex::new(r"(?:[A-Za-z0-9._-]+:)?([A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)+)") {
        for cap in re_exact.captures_iter(&text) {
            let v = cap[1].to_owned();
            if seen.insert(v.to_ascii_lowercase()) {
                out.push(v);
                if out.len() >= 16 {
                    return out;
                }
            }
        }
    }
    // Emulate (?<![A-Za-z0-9_-])[A-Za-z0-9][A-Za-z0-9_-]{3,119}(?![A-Za-z0-9_-]) without lookaround
    if let Ok(re_words) = Regex::new(r"[A-Za-z0-9_-]{4,120}") {
        for m in re_words.find_iter(&text) {
            let s = m.as_str();
            if s.as_bytes()[0].is_ascii_alphanumeric()
                && s.len() <= 120
                && seen.insert(s.to_ascii_lowercase())
            {
                out.push(s.to_owned());
                if out.len() >= 16 {
                    return out;
                }
            }
        }
    }
    out
}

pub(super) fn get_discovery_setting(
    config: &HashMap<String, String>,
    key: &str,
    default: &str,
) -> String {
    config
        .get(key)
        .map(String::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(default)
        .to_owned()
}

pub(super) fn new_skill_discovery_config(
    config: &HashMap<String, String>,
    client: &str,
    home_dir: &str,
    cwd: &str,
    prompt: &str,
) -> SkillDiscoveryConfig {
    let claude_dir = Path::new(home_dir).join(".claude");
    let env_codex = std::env::var("CODEX_HOME").unwrap_or_default();
    let mut codex_home = get_discovery_setting(config, "CODEX_HOME_DIR", &env_codex);
    if codex_home.trim().is_empty() {
        codex_home = Path::new(home_dir)
            .join(".codex")
            .to_string_lossy()
            .into_owned();
    }
    let shared_default = fs::read_link(&codex_home)
        .ok()
        .or_else(|| fs::canonicalize(&codex_home).ok())
        .and_then(|p| {
            p.parent()
                .map(|par| par.join("SharedAgentSkills").join("skills"))
        })
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();

    let default_settings = format!(
        "{};{};{}",
        claude_dir.join("settings.json").to_string_lossy(),
        Path::new(cwd)
            .join(".claude")
            .join("settings.json")
            .to_string_lossy(),
        Path::new(cwd)
            .join(".claude")
            .join("settings.local.json")
            .to_string_lossy()
    );
    let settings_raw = get_discovery_setting(config, "CLAUDE_SETTINGS_FILES", &default_settings);
    let settings_files: Vec<String> = settings_raw
        .split(';')
        .filter(|s| !s.trim().is_empty())
        .map(str::to_owned)
        .collect();

    let desktop_override = get_discovery_setting(config, "CLAUDE_DESKTOP_SKILLS_ROOT", "");
    let mut desktop_roots = Vec::new();
    if !desktop_override.is_empty() {
        desktop_roots.push(desktop_override.clone());
    } else {
        if let Ok(local_app) = std::env::var("LOCALAPPDATA")
            && !local_app.trim().is_empty()
        {
            desktop_roots.push(
                Path::new(&local_app)
                    .join("Claude-3p")
                    .join("local-agent-mode-sessions")
                    .join("skills-plugin")
                    .to_string_lossy()
                    .into_owned(),
            );
        }
        if let Ok(app_data) = std::env::var("APPDATA")
            && !app_data.trim().is_empty()
        {
            desktop_roots.push(
                Path::new(&app_data)
                    .join("Claude")
                    .join("local-agent-mode-sessions")
                    .join("skills-plugin")
                    .to_string_lossy()
                    .into_owned(),
            );
        }
    }

    let plugins_default = claude_dir
        .join("plugins")
        .join("installed_plugins.json")
        .to_string_lossy()
        .into_owned();
    SkillDiscoveryConfig {
        client: client.to_owned(),
        plugins_file: get_discovery_setting(config, "CLAUDE_PLUGINS_FILE", &plugins_default),
        settings_files,
        desktop_root: desktop_override,
        desktop_roots,
        relevant_names: get_discovery_relevant_names(prompt),
        codex_config: Path::new(&codex_home)
            .join("config.toml")
            .to_string_lossy()
            .into_owned(),
        codex_home,
        codex_shared_dir: get_discovery_setting(config, "CODEX_SHARED_SKILLS_DIR", &shared_default),
    }
}

pub(super) fn get_skill_source_stamp(cfg: &SkillDiscoveryConfig) -> String {
    let mut files: Vec<&str> = Vec::new();
    if cfg.client == "codex" {
        files.push(&cfg.codex_config);
    } else {
        files.push(&cfg.plugins_file);
        for s in &cfg.settings_files {
            files.push(s.as_str());
        }
    }
    let mut parts = Vec::new();
    for f in files {
        match file_mtime_ticks(Path::new(f)) {
            Some((len, ticks)) => parts.push(format!("{f}={len}@{ticks}")),
            None => parts.push(format!("{f}=absent")),
        }
    }
    if cfg.client != "codex" {
        let mut dummy = Vec::new();
        if let Some(records) = read_discovery_json(
            Path::new(&cfg.plugins_file),
            &mut dummy,
            "plugin stamp registry",
        ) && let Some(plugins_obj) = records.get("plugins").and_then(Value::as_object)
        {
            let mut count = 0usize;
            'outer: for val in plugins_obj.values() {
                let items: Vec<&Value> = match val {
                    Value::Array(arr) => arr.iter().collect(),
                    other => vec![other],
                };
                for rec in items {
                    if count >= 1200 {
                        parts.push("plugin-stamp=partial".to_owned());
                        break 'outer;
                    }
                    let root = rec.get("installPath").and_then(Value::as_str).unwrap_or("");
                    if root.is_empty() {
                        continue;
                    }
                    for rel in [
                        ".claude-plugin/plugin.json",
                        ".claude-plugin/marketplace.json",
                    ] {
                        let p = Path::new(root).join(rel);
                        let ps = p.to_string_lossy();
                        match file_mtime_ticks(&p) {
                            Some((len, ticks)) => parts.push(format!("{ps}={len}@{ticks}")),
                            None => parts.push(format!("{ps}=absent")),
                        }
                    }
                    count += 1;
                }
            }
        }
        let (sessions, snap_partial) = get_desktop_skill_snapshot(cfg);
        for sess in sessions {
            for f in std::iter::once(&sess.manifest_path).chain(sess.definitions.iter()) {
                let fs_str = f.to_string_lossy();
                match file_mtime_ticks(f) {
                    Some((len, ticks)) => parts.push(format!("{fs_str}={len}@{ticks}")),
                    None => parts.push(format!("{fs_str}=absent")),
                }
            }
        }
        for r in snap_partial {
            parts.push(format!("partial={r}"));
        }
    }
    if !cfg.codex_shared_dir.trim().is_empty() {
        let p = Path::new(&cfg.codex_shared_dir);
        if p.is_dir()
            && let Some(ticks) = dir_mtime_ticks(p)
        {
            parts.push(format!("{}@{ticks}", cfg.codex_shared_dir));
        }
    }
    parts.join("|")
}

fn is_disabled_policy_path(s: &str) -> bool {
    let lower = s.replace('/', "\\").to_ascii_lowercase();
    lower == ".disabled-by-policy"
        || lower.ends_with("\\.disabled-by-policy")
        || lower.starts_with(".disabled-by-policy\\")
        || lower.contains("\\.disabled-by-policy\\")
}

fn add_unique_folder(list: &mut Vec<PathBuf>, path: PathBuf) {
    if is_disabled_policy_path(&path.to_string_lossy()) {
        return;
    }
    if !list.contains(&path) {
        list.push(path);
    }
}

pub(super) fn get_plugin_skill_folders(
    root: &Path,
    declared: &[String],
    partial: &mut Vec<String>,
    label: &str,
    exclusive: bool,
    relevant_names: &[String],
) -> Vec<PathBuf> {
    if is_disabled_policy_path(&root.to_string_lossy()) {
        return Vec::new();
    }
    let mut found = Vec::new();
    if !exclusive && root.join("SKILL.md").is_file() {
        add_unique_folder(&mut found, root.to_path_buf());
    }
    let mut dirs = Vec::new();
    if !exclusive {
        dirs.push(root.join("skills"));
    }
    let root_str = normalize_path(&root.to_string_lossy());
    for entry in declared {
        if entry.trim().is_empty() || is_disabled_policy_path(entry) {
            continue;
        }
        let full = root.join(entry);
        let full_abs = std::path::absolute(&full).unwrap_or(full);
        let full_norm = normalize_path(&full_abs.to_string_lossy());
        if !is_path_inside(&full_norm, &root_str) {
            partial.push(format!("{label} declares a path outside the plugin"));
            continue;
        }
        dirs.push(full_abs);
    }
    for dir in dirs {
        let dir_str = dir.to_string_lossy().into_owned();
        if is_disabled_policy_path(&dir_str) {
            continue;
        }
        if !dir.is_dir() {
            let rel = dir_str
                .get(dir_str.len().min(root.to_string_lossy().len())..)
                .unwrap_or("")
                .trim_start_matches(['\\', '/']);
            if !rel.is_empty() && root.join(".disabled-by-policy").join(rel).is_dir() {
                continue;
            }
            partial.push(format!("{label} dir missing"));
            continue;
        }
        if !test_discovery_contained_path(&dir, root) {
            partial.push(format!("{label} reparse dir skipped"));
            continue;
        }
        if dir.join("SKILL.md").is_file() {
            add_unique_folder(&mut found, dir);
            continue;
        }
        for name in relevant_names {
            if name == ".disabled-by-policy" {
                continue;
            }
            let cand = dir.join(name);
            if cand.join("SKILL.md").is_file() && test_discovery_contained_path(&cand, root) {
                add_unique_folder(&mut found, cand);
            }
        }
        if let Ok(rd) = fs::read_dir(&dir) {
            let mut children: Vec<PathBuf> = rd
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .take(1201)
                .collect();
            if children.len() > 1200 {
                partial.push(format!("{label} dir cap"));
                children.truncate(1200);
            }
            for child in children {
                if child
                    .file_name()
                    .is_some_and(|n| n == ".disabled-by-policy")
                {
                    continue;
                }
                if is_reparse_or_symlink(&child) {
                    continue;
                }
                if child.join("SKILL.md").is_file() {
                    add_unique_folder(&mut found, child);
                }
            }
        }
    }
    found
}

pub(super) fn get_manifest_skills_field(
    root: &Path,
    candidates: &[&str],
    partial: &mut Vec<String>,
    label: &str,
) -> Vec<String> {
    for rel in candidates {
        let p = root.join(rel);
        if !p.is_file() {
            continue;
        }
        let Some(doc) = read_discovery_json(&p, partial, &format!("{label} manifest")) else {
            return Vec::new();
        };
        let Some(sk) = doc.get("skills") else {
            return Vec::new();
        };
        return match sk {
            Value::Array(arr) => arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect(),
            Value::String(s) => vec![s.clone()],
            _ => Vec::new(),
        };
    }
    Vec::new()
}
