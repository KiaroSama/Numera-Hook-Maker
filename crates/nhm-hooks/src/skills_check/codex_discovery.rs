//! Codex config/plugin/skills discovery and top-level dispatch for `Skills-Check`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use nhm_core::paths::canonical_directory_candidates;
use regex::Regex;

use super::claude_discovery::get_claude_discovery;
use super::discovery_clients::{get_manifest_skills_field, get_plugin_skill_folders};
use super::discovery_core::{
    DISCOVERY_MAX_JSON_BYTES, SkillDiscoveryConfig, SkillIndex, add_discovered_skill,
    dir_mtime_ticks, get_discovery_skill_hash, new_discovered_skill,
};

struct CodexCfg {
    known: bool,
    plugins: BTreeMap<String, bool>,
    disabled_skills: HashSet<String>,
}

fn read_codex_config(path: &Path, partial: &mut Vec<String>) -> CodexCfg {
    let mut ans = CodexCfg {
        known: false,
        plugins: BTreeMap::new(),
        disabled_skills: HashSet::new(),
    };
    if !path.is_file() {
        return ans;
    }
    let Ok(meta) = fs::metadata(path) else {
        partial.push("config.toml unreadable".to_owned());
        return ans;
    };
    if meta.len() > DISCOVERY_MAX_JSON_BYTES {
        partial.push("config.toml too large to read".to_owned());
        return ans;
    }
    let Ok(raw) = fs::read_to_string(path) else {
        partial.push("config.toml unreadable".to_owned());
        return ans;
    };
    ans.known = true;
    let re_plugin = Regex::new(r#"^\[plugins\.["']([^"']+)["']\]$"#).ok();
    let re_enabled = Regex::new(r"^enabled\s*=\s*(true|false)\b").ok();
    let re_path = Regex::new(r#"^path\s*=\s*["'](.+)["']"#).ok();
    let mut section = "";
    let mut key = String::new();
    let mut skill_path = String::new();

    for line in raw.lines().map(str::trim) {
        if let Some(caps) = re_plugin.as_ref().and_then(|r| r.captures(line)) {
            section = "plugin";
            key = caps[1].to_owned();
            ans.plugins.insert(key.clone(), true);
            continue;
        }
        if line == "[[skills.config]]" {
            section = "skill";
            skill_path.clear();
            continue;
        }
        if line.starts_with('[') {
            section = "";
            continue;
        }
        if section == "plugin"
            && let Some(caps) = re_enabled.as_ref().and_then(|r| r.captures(line))
        {
            ans.plugins.insert(key.clone(), &caps[1] == "true");
        } else if section == "skill"
            && let Some(caps) = re_path.as_ref().and_then(|r| r.captures(line))
        {
            skill_path = caps[1].replace("\\\\", "\\");
        } else if section == "skill"
            && line.starts_with("enabled")
            && re_enabled
                .as_ref()
                .and_then(|r| r.captures(line))
                .is_some_and(|c| &c[1] == "false")
            && !skill_path.is_empty()
            && let Some(parent) = Path::new(&skill_path).parent()
        {
            for cand in canonical_directory_candidates(&parent.to_string_lossy()) {
                ans.disabled_skills.insert(cand.to_ascii_lowercase());
            }
        }
    }
    ans
}

fn get_codex_discovery(cfg: &SkillDiscoveryConfig, result: &mut SkillIndex) {
    let codex_cfg = read_codex_config(Path::new(&cfg.codex_config), &mut result.partial);
    result.install_known = codex_cfg.known;
    for (key, enabled) in &codex_cfg.plugins {
        result.install_keys.push(key.clone());
        let parts: Vec<&str> = key.split('@').collect();
        if parts.len() != 2 {
            continue;
        }
        let plugin_dir = Path::new(&cfg.codex_home)
            .join("plugins")
            .join("cache")
            .join(parts[1])
            .join(parts[0]);
        let Ok(rd) = fs::read_dir(&plugin_dir) else {
            continue;
        };
        let mut versions: Vec<(PathBuf, i64)> = rd
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .map(|p| (p.clone(), dir_mtime_ticks(&p).unwrap_or(0)))
            .collect();
        if versions.is_empty() {
            continue;
        }
        versions.sort_by_key(|(_, t)| std::cmp::Reverse(*t));
        if versions.len() > 1 {
            result.partial.push(format!(
                "{key} has {} cached versions; newest used",
                versions.len()
            ));
        }
        let root = &versions[0].0;
        let version_name = root
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_default();
        let declared = get_manifest_skills_field(
            root,
            &[
                "plugin.json",
                ".codex-plugin/plugin.json",
                ".claude-plugin/plugin.json",
            ],
            &mut result.partial,
            key,
        );
        for folder in get_plugin_skill_folders(
            root,
            &declared,
            &mut result.partial,
            key,
            false,
            &cfg.relevant_names,
        ) {
            let mut skill = new_discovered_skill(
                parts[0],
                &folder,
                "codex-plugin",
                &version_name,
                *enabled,
                "codex",
                false,
            );
            skill.installation_key = key.clone();
            skill.definition_hash = get_discovery_skill_hash(&folder);
            add_discovered_skill(result, skill);
        }
    }

    for (dir_str, source, max_depth) in [
        (
            Path::new(&cfg.codex_home)
                .join("skills")
                .to_string_lossy()
                .into_owned(),
            "codex-skills",
            3usize,
        ),
        (cfg.codex_shared_dir.clone(), "codex-shared", 2usize),
    ] {
        let dir = Path::new(&dir_str);
        if dir_str.trim().is_empty() || !dir.is_dir() {
            continue;
        }
        for entry in walkdir::WalkDir::new(dir)
            .max_depth(max_depth)
            .follow_links(false)
            .into_iter()
            .filter_map(Result::ok)
        {
            if entry.file_type().is_file() && entry.file_name() == "SKILL.md" {
                let Some(folder) = entry.path().parent() else {
                    continue;
                };
                let on = !canonical_directory_candidates(&folder.to_string_lossy())
                    .iter()
                    .any(|cand| {
                        codex_cfg
                            .disabled_skills
                            .contains(&cand.to_ascii_lowercase())
                    });
                add_discovered_skill(
                    result,
                    new_discovered_skill("", folder, source, "", on, "codex", false),
                );
            }
        }
    }
}

pub(super) fn invoke_skill_discovery(cfg: &SkillDiscoveryConfig, cwd: &str) -> SkillIndex {
    let mut result = SkillIndex::default();
    if cfg.client == "codex" {
        get_codex_discovery(cfg, &mut result);
    } else {
        get_claude_discovery(cfg, cwd, &mut result);
    }
    result
}
