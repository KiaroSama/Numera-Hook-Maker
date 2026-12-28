//! Claude plugin surface, overrides, and installed-plugin discovery for `Skills-Check`.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use nhm_core::paths::same_directory_path;
use regex::Regex;
use serde_json::Value;

use super::DiscoveredSkill;
use super::desktop_skills::get_desktop_discovery;
use super::discovery_clients::{ClaudePluginSurface, SkillOverrideState, get_plugin_skill_folders};
use super::discovery_core::{
    DISCOVERY_MAX_SKILLS, SkillDiscoveryConfig, SkillIndex, add_discovered_skill,
    convert_to_discovery_ticks, get_discovery_skill_hash_within, new_discovered_skill,
    read_discovery_json,
};

pub(super) fn get_claude_plugin_surface(
    root: &Path,
    key: &str,
    partial: &mut Vec<String>,
) -> ClaudePluginSurface {
    let alias = key.split('@').next().unwrap_or(key);
    let mut answer = ClaudePluginSurface {
        namespace: alias.to_owned(),
        declared: Vec::new(),
        exclusive: false,
        known: true,
        default_enabled: true,
    };
    let ns_re = Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]*$").ok();
    let plugin_json = root.join(".claude-plugin").join("plugin.json");
    if plugin_json.is_file() {
        let doc = read_discovery_json(&plugin_json, partial, &format!("{key} manifest"));
        let name = doc
            .as_ref()
            .and_then(|d| d.get("name"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if name.is_empty() || !ns_re.as_ref().is_some_and(|r| r.is_match(name)) {
            answer.known = false;
            answer.namespace.clear();
            partial.push(format!("{key} namespace unknown"));
        } else {
            answer.namespace = name.to_owned();
        }
        if let Some(ref d) = doc {
            if let Some(sk) = d.get("skills") {
                match sk {
                    Value::Array(arr) => {
                        for item in arr {
                            match item.as_str() {
                                Some(s) if !s.trim().is_empty() => {
                                    answer.declared.push(s.to_owned())
                                }
                                _ if !item.is_null() => {
                                    answer.known = false;
                                    partial.push(format!("{key} declaration bad"));
                                }
                                _ => {}
                            }
                        }
                    }
                    Value::String(s) if !s.trim().is_empty() => answer.declared.push(s.clone()),
                    v if !v.is_null() => {
                        answer.known = false;
                        partial.push(format!("{key} declaration bad"));
                    }
                    _ => {}
                }
            }
            if let Some(de) = d.get("defaultEnabled") {
                if let Some(b) = de.as_bool() {
                    answer.default_enabled = b;
                } else {
                    answer.known = false;
                    partial.push(format!("{key} defaultEnabled bad"));
                }
            }
        }
    }

    let market_path = root.join(".claude-plugin").join("marketplace.json");
    if market_path.is_file() {
        let market = read_discovery_json(&market_path, partial, &format!("{key} marketplace"));
        let parts: Vec<&str> = key.split('@').collect();
        let mut entries: Vec<&Value> = Vec::new();
        if let Some(ref mk) = market
            && parts.len() == 2
            && mk.get("name").and_then(Value::as_str) == Some(parts[1])
            && let Some(plugs) = mk.get("plugins").and_then(Value::as_array)
        {
            for pl in plugs {
                if pl.get("name").and_then(Value::as_str) == Some(alias) {
                    entries.push(pl);
                }
            }
        }
        if entries.len() > 1 || market.is_none() {
            answer.known = false;
            partial.push(format!("{key} marketplace ambiguous"));
        } else if let Some(entry) = entries.first() {
            if let Some(sk) = entry.get("skills") {
                let src = entry.get("source").and_then(Value::as_str).unwrap_or("");
                answer.exclusive = matches!(src, "." | "./");
                let mut m_decl = Vec::new();
                match sk {
                    Value::Array(arr) => {
                        for item in arr {
                            match item.as_str() {
                                Some(s) if !s.trim().is_empty() => m_decl.push(s.to_owned()),
                                _ if !item.is_null() => {
                                    answer.known = false;
                                    partial.push(format!("{key} declaration bad"));
                                }
                                _ => {}
                            }
                        }
                    }
                    Value::String(s) if !s.trim().is_empty() => m_decl.push(s.clone()),
                    v if !v.is_null() => {
                        answer.known = false;
                        partial.push(format!("{key} declaration bad"));
                    }
                    _ => {}
                }
                if answer.exclusive {
                    answer.declared = m_decl;
                } else {
                    answer.declared.extend(m_decl);
                }
                if entry.get("strict").and_then(Value::as_bool) == Some(false)
                    && plugin_json.is_file()
                {
                    answer.known = false;
                    partial.push(format!("{key} conflicting manifests"));
                }
            }
            if let Some(de) = entry.get("defaultEnabled") {
                if let Some(b) = de.as_bool() {
                    answer.default_enabled = b;
                } else {
                    answer.known = false;
                    partial.push(format!("{key} marketplace defaultEnabled bad"));
                }
            }
        }
    }

    if answer.declared.len() > 128 {
        answer.known = false;
        answer.declared.truncate(128);
        partial.push(format!("{key} declaration cap"));
    }
    answer
}

fn add_claude_plugin_skill(
    result: &mut SkillIndex,
    mut skill: DiscoveredSkill,
    key: &str,
    known: bool,
    plugin_root: &Path,
    inv_map: &mut HashMap<String, Vec<usize>>,
) {
    skill.installation_key = key.to_owned();
    if !known {
        skill.invocation.clear();
        skill.status = "unknown".to_owned();
    }
    let hash = get_discovery_skill_hash_within(Path::new(&skill.path), Some(plugin_root));
    skill.definition_hash = hash.clone();
    if hash.is_empty() {
        skill.status = "unknown".to_owned();
        skill.invocation.clear();
        result.partial.push(format!("{key} skill unreadable"));
    }
    if skill.invocation.is_empty() || hash.is_empty() {
        add_discovered_skill(result, skill);
        return;
    }
    let key_provider = key.split('@').next_back().unwrap_or("");
    if let Some(idxs) = inv_map.get(&skill.invocation) {
        for &idx in idxs {
            let Some(existing) = result.plugin.get_mut(idx) else {
                continue;
            };
            if existing.source != "claude-plugin" || existing.invocation != skill.invocation {
                continue;
            }
            let ex_provider = existing
                .installation_key
                .split(';')
                .next()
                .unwrap_or("")
                .split('@')
                .next_back()
                .unwrap_or("");
            if ex_provider == key_provider
                && existing.definition_hash == hash
                && existing.status == skill.status
                && existing.explicit == skill.explicit
                && existing.version == skill.version
            {
                let mut keys: Vec<&str> = existing.installation_key.split(';').collect();
                if !keys.contains(&key) {
                    keys.push(key);
                    existing.installation_key = keys.join(";");
                }
                return;
            }
            existing.status = "unknown".to_owned();
            skill.status = "unknown".to_owned();
            result.partial.push(format!(
                "Conflicting plugin definition/status/version: {}",
                skill.invocation
            ));
        }
    }
    let new_idx = result.plugin.len();
    inv_map
        .entry(skill.invocation.clone())
        .or_default()
        .push(new_idx);
    add_discovered_skill(result, skill);
}

pub(super) fn get_claude_skill_override_settings(
    cfg: &SkillDiscoveryConfig,
    partial: &mut Vec<String>,
) -> SkillOverrideState {
    let mut state = SkillOverrideState {
        skill_overrides: HashMap::new(),
        disable_bundled_skills: false,
        local_plugin_override_keys: Vec::new(),
    };
    if cfg.client == "codex" {
        return state;
    }
    for sf in &cfg.settings_files {
        if sf.trim().is_empty() {
            continue;
        }
        let p = Path::new(sf);
        let Some(doc) = read_discovery_json(p, partial, "settings file") else {
            continue;
        };
        let is_local = p
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("settings.local.json"));
        if let Some(b) = doc.get("disableBundledSkills").and_then(Value::as_bool) {
            state.disable_bundled_skills = b;
        }
        if let Some(obj) = doc.get("skillOverrides").and_then(Value::as_object) {
            for (k, v) in obj {
                if k.trim().is_empty() {
                    continue;
                }
                if k.contains(':') {
                    if is_local && !state.local_plugin_override_keys.contains(k) {
                        state.local_plugin_override_keys.push(k.clone());
                    }
                    continue;
                }
                let val_str = v.as_str().unwrap_or("");
                if !val_str.trim().is_empty() {
                    state.skill_overrides.insert(
                        k.trim().to_ascii_lowercase(),
                        val_str.trim().to_ascii_lowercase(),
                    );
                }
            }
        }
    }
    state
}

pub(super) fn get_claude_discovery(cfg: &SkillDiscoveryConfig, cwd: &str, result: &mut SkillIndex) {
    get_desktop_discovery(cfg, result);
    let Some(records) = read_discovery_json(
        Path::new(&cfg.plugins_file),
        &mut result.partial,
        "installed_plugins.json",
    ) else {
        if !cfg.plugins_file.trim().is_empty() && !Path::new(&cfg.plugins_file).exists() {
            result.install_known = false;
        }
        return;
    };
    let Some(plugins_obj) = records.get("plugins").and_then(Value::as_object) else {
        return;
    };
    result.install_known = true;
    let mut enabled_map: HashMap<String, bool> = HashMap::new();
    for sf in &cfg.settings_files {
        if let Some(doc) = read_discovery_json(Path::new(sf), &mut result.partial, "settings file")
            && let Some(ep) = doc.get("enabledPlugins").and_then(Value::as_object)
        {
            for (k, v) in ep {
                enabled_map.insert(k.clone(), v.as_bool().unwrap_or(false));
            }
        }
    }
    struct PendingPlugin {
        key: String,
        surface: ClaudePluginSurface,
        enabled: bool,
        version: String,
        root_path: PathBuf,
        folders: Vec<PathBuf>,
    }
    let mut pending = Vec::new();
    let clock = Instant::now();
    for (prop_name, prop_val) in plugins_obj {
        if pending.len() >= 256 || clock.elapsed().as_secs_f64() > 2.0 {
            result.install_known = false;
            result.partial.push("plugin record/time cap".to_owned());
            break;
        }
        result.install_keys.push(prop_name.clone());
        let recs: Vec<&Value> = match prop_val {
            Value::Array(arr) => arr.iter().collect(),
            other => vec![other],
        };
        let mut best: Option<&Value> = None;
        let mut best_ticks = -1i64;
        for rec in recs {
            let scope = rec.get("scope").and_then(Value::as_str).unwrap_or("");
            let proj = rec.get("projectPath").and_then(Value::as_str).unwrap_or("");
            if scope != "user" && (proj.trim().is_empty() || !same_directory_path(proj, cwd)) {
                continue;
            }
            let ticks = convert_to_discovery_ticks(rec.get("lastUpdated"));
            if ticks > best_ticks {
                best = Some(rec);
                best_ticks = ticks;
            }
        }
        let Some(best_rec) = best else {
            continue;
        };
        let root_str = best_rec
            .get("installPath")
            .and_then(Value::as_str)
            .unwrap_or("");
        let root_path = Path::new(root_str);
        if root_str.trim().is_empty() || !root_path.is_dir() {
            result
                .partial
                .push(format!("{prop_name} install path missing"));
            continue;
        }
        let surface = get_claude_plugin_surface(root_path, prop_name, &mut result.partial);
        let is_enabled = enabled_map
            .get(prop_name)
            .copied()
            .unwrap_or(surface.default_enabled);
        let folders = get_plugin_skill_folders(
            root_path,
            &surface.declared,
            &mut result.partial,
            prop_name,
            surface.exclusive,
            &cfg.relevant_names,
        );
        pending.push(PendingPlugin {
            key: prop_name.clone(),
            surface,
            enabled: is_enabled,
            version: best_rec
                .get("version")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned(),
            root_path: root_path.to_path_buf(),
            folders,
        });
    }

    let mut inv_map: HashMap<String, Vec<usize>> = HashMap::new();
    for selected_pass in [true, false] {
        for item in &pending {
            for folder in &item.folders {
                let leaf = folder
                    .file_name()
                    .map(|s| s.to_string_lossy().into_owned())
                    .unwrap_or_default();
                let selected = cfg
                    .relevant_names
                    .iter()
                    .any(|n| n.eq_ignore_ascii_case(&leaf));
                if selected != selected_pass {
                    continue;
                }
                if result.plugin.len() >= DISCOVERY_MAX_SKILLS
                    || clock.elapsed().as_secs_f64() > 4.0
                {
                    result
                        .partial
                        .push(format!("{} scope cap reached", item.key));
                    break;
                }
                let skill = new_discovered_skill(
                    &item.surface.namespace,
                    folder,
                    "claude-plugin",
                    &item.version,
                    item.enabled,
                    "claude",
                    false,
                );
                add_claude_plugin_skill(
                    result,
                    skill,
                    &item.key,
                    item.surface.known,
                    &item.root_path,
                    &mut inv_map,
                );
            }
        }
    }
}
