//! Port of `hooks/Skills-Check/Skills-Check.ps1` and its helper modules.

pub mod claude_discovery;
pub mod codex_discovery;
pub mod desktop_skills;
pub mod discovery_clients;
pub mod discovery_core;
pub mod events;
pub mod index_drift;
pub mod matching_and_stop;
pub mod stop_gate;

pub use discovery_core::{DiscoveredSkill, LibrarySkill, SkillDiscoveryConfig, SkillIndex};

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use nhm_core::hash::short_hash;
use nhm_core::paths::normalize_path;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, get_hook_client_id};
use nhm_protocol::delivery::{get_delivery_identity, invoke_delivery_claim};
use nhm_protocol::scope::{is_reparse_or_symlink, test_explicit_research_prompt};
use regex::Regex;

use crate::common::{
    GateReceiptGuard, get_suppression_identity, hookmaker_state_dir, read_hook_env_for,
    silent_output, test_stop_stand_down,
};

use claude_discovery::get_claude_skill_override_settings;
use discovery_clients::{get_skill_source_stamp, new_skill_discovery_config};
use events::{
    ClosingCtx, PromptSubmitCtx, SessionStartCtx, handle_closing, handle_prompt_submit,
    handle_session_start,
};
use index_drift::{IndexBuildInputs, build_skill_index, read_skill_index};

pub(super) const HOOK_NAME: &str = "Skills-Check";
pub(super) const SKILLS_REQUIREMENT: &str = "Final \"Skills used: <keys>\" or \"Skills used: none - <EACH unused match/reason>\"; read/presence/library/trivial!=use; configured!=exposed.";
pub(super) const SPECKIT_ROUTING: &str =
    "BEFORE scaffold/feature/bug/delta: global-spec-kit-rules.md FULL.";
pub(super) const SKILL_ROUTING_LINES: &[&str] = &[
    "- Jobs/defaults: global-skill-routing.md FULL; user/Desktop/Kiaro: global-skills-catalogue.md (not plugin labels).",
    "- BEFORE selection/security: global-skill-routing.md/global-skills-catalogue.md FULL.",
];
pub(super) const IMPORT_GUIDANCE: &str = "BEFORE copy: skill policy FULL; 1-5 authorized folders, preserve modified; record .ai/SKILLS.md.";

pub(super) struct LocalSkillEntry {
    pub name: String,
    pub sources: Vec<String>,
    pub hashes: Vec<String>,
    pub status: String,
    pub explicit: String,
}

pub(super) fn should_report_closing(
    input: &HookInput,
    gate_path: &Path,
    event_name: &str,
    state_token: &str,
) -> bool {
    let mut claims = gate_path.as_os_str().to_os_string();
    claims.push(".claims.json");
    let fp = format!(
        "{}|{event_name}|{state_token}",
        get_suppression_identity(input)
    );
    let val = input.to_value();
    invoke_delivery_claim(
        Path::new(&claims),
        &get_delivery_identity(&val),
        &fp,
        -1,
        false,
    )
    .is_ok_and(|c| c.admitted)
}

/// Executes `Skills-Check` for the supplied hook input and resolved client.
pub fn execute(input: &HookInput, explicit_client: Option<ClientId>) -> HookOutput {
    let receipt = GateReceiptGuard::start(input, HOOK_NAME);
    let cwd = input.cwd_str();
    let raw_event = input.hook_event_name.as_deref().unwrap_or("").trim();
    let event_name = if raw_event.is_empty() {
        "SessionStart"
    } else {
        raw_event
    };
    if cwd.trim().is_empty() || !Path::new(cwd).is_dir() {
        return receipt.finish(silent_output(event_name, explicit_client));
    }
    if !matches!(
        event_name,
        "SessionStart" | "UserPromptSubmit" | "Stop" | "SubagentStop"
    ) {
        return receipt.finish(silent_output(event_name, explicit_client));
    }
    let closing = matches!(event_name, "Stop" | "SubagentStop");
    if closing && test_stop_stand_down(input, HOOK_NAME) {
        return receipt.finish(silent_output(event_name, explicit_client));
    }

    let resolved_client = explicit_client.or_else(get_hook_client_id);
    let client_str = match resolved_client {
        Some(ClientId::Codex) => "codex",
        Some(ClientId::Antigravity) => "antigravity",
        Some(ClientId::OpenCode) => "opencode",
        _ => "claude",
    };
    let policy_file = if client_str == "codex" {
        "skill-policy-codex-optimized.md"
    } else {
        "skill-policy.md"
    };

    let config = read_hook_env_for(HOOK_NAME);
    let session_id = input.session_id.as_deref().unwrap_or("");
    let Some(state_dir) = hookmaker_state_dir() else {
        return receipt.finish(silent_output(event_name, resolved_client));
    };
    let project_key = short_hash(&cwd.to_ascii_lowercase());

    let library_dir = config
        .get("SKILLS_DIR")
        .filter(|s| !s.is_empty())
        .cloned()
        .or_else(|| {
            std::env::var("AI_SKILLS_DIR")
                .ok()
                .filter(|s| !s.is_empty())
        })
        .unwrap_or_default();
    let has_library = !library_dir.trim().is_empty() && Path::new(&library_dir).is_dir();

    let project_skills_dir = if client_str == "codex" {
        Path::new(cwd).join(".agents").join("skills")
    } else {
        Path::new(cwd).join(".claude").join("skills")
    };
    let project_skills_str = project_skills_dir.to_string_lossy().into_owned();

    let home_dir = std::env::var("USERPROFILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| std::env::var("HOME").ok().filter(|s| !s.trim().is_empty()))
        .or_else(|| dirs::home_dir().map(|p| p.to_string_lossy().into_owned()))
        .unwrap_or_default();

    let mut global_skills_dirs: Vec<String> = Vec::new();
    if let Some(ov) = config.get("GLOBAL_SKILLS_DIR").filter(|s| !s.is_empty()) {
        global_skills_dirs.push(ov.clone());
    } else {
        if !home_dir.trim().is_empty() {
            let sub = if client_str == "codex" {
                Path::new(&home_dir).join(".agents").join("skills")
            } else {
                Path::new(&home_dir).join(".claude").join("skills")
            };
            global_skills_dirs.push(sub.to_string_lossy().into_owned());
        }
        if client_str == "codex" {
            global_skills_dirs.push("/etc/codex/skills".to_owned());
        }
    }

    let plugin_root = config
        .get("PLUGIN_SKILLS_ROOT")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_default();
    let has_plugin_root = !plugin_root.trim().is_empty() && Path::new(&plugin_root).is_dir();
    let has_record = Path::new(cwd).join(".ai").join("SKILLS.md").is_file();

    let mut skill_folders: Vec<(&str, PathBuf, String)> = Vec::new();
    let max_skills = 200usize;
    let mut enum_sources: Vec<(&str, &str)> = vec![("project", &project_skills_str)];
    for g in &global_skills_dirs {
        enum_sources.push(("global", g));
    }
    'enum_loop: for (label, dir_str) in enum_sources {
        let dir = Path::new(dir_str);
        if dir_str.trim().is_empty() || !dir.is_dir() {
            continue;
        }
        if let Ok(rd) = fs::read_dir(dir) {
            for entry in rd.filter_map(Result::ok) {
                let p = entry.path();
                if p.is_dir() && !is_reparse_or_symlink(&p) {
                    let leaf = entry.file_name().to_string_lossy().into_owned();
                    skill_folders.push((label, p, leaf));
                    if skill_folders.len() >= max_skills {
                        break 'enum_loop;
                    }
                }
            }
        }
    }

    let index_path = state_dir.join(format!("SkillsCheck-index-{project_key}.txt"));
    let index_ttl_minutes = config
        .get("LIBRARY_INDEX_TTL_MINUTES")
        .and_then(|s| s.trim().parse::<i64>().ok())
        .filter(|&v| (0..=525_600).contains(&v))
        .unwrap_or(1440);
    let prompt_str = input.prompt.as_deref().unwrap_or("");
    let discovery = new_skill_discovery_config(&config, client_str, &home_dir, cwd, prompt_str);
    let stamp_json = serde_json::to_string(&discovery.to_stamp_json()).unwrap_or_default();
    let src_stamp = get_skill_source_stamp(&discovery);
    let index_config_hash = short_hash(
        &format!("{library_dir}|{plugin_root}|{client_str}|{stamp_json}|{src_stamp}")
            .to_ascii_lowercase(),
    );
    let build_inp = IndexBuildInputs {
        index_path: &index_path,
        index_config_hash: &index_config_hash,
        index_ttl_minutes,
        plugin_root: &plugin_root,
        has_plugin_root,
        library_dir: &library_dir,
        has_library,
        state_dir: &state_dir,
        discovery: &discovery,
        cwd,
    };
    let mut index = read_skill_index(&build_inp).unwrap_or_else(|| build_skill_index(&build_inp));

    if !has_library
        && !has_record
        && skill_folders.is_empty()
        && index.plugin.is_empty()
        && index.partial.is_empty()
        && !(event_name == "UserPromptSubmit" && test_explicit_research_prompt(prompt_str))
    {
        return receipt.finish(silent_output(event_name, resolved_client));
    }

    let mut by_name: BTreeMap<String, LocalSkillEntry> = BTreeMap::new();
    let mut seen_paths: HashSet<String> = HashSet::new();
    let name_re = Regex::new(r"(?im)^\s*name\s*:\s*(.+?)\s*$").ok();
    for (label, path, leaf) in &skill_folders {
        let canon = normalize_path(&path.to_string_lossy()).to_ascii_lowercase();
        if !seen_paths.insert(canon) {
            continue;
        }
        let mut name = leaf.clone();
        let mut hash = "no-skillmd".to_owned();
        let skill_md = path.join("SKILL.md");
        if skill_md.is_file()
            && let Ok(raw) = fs::read_to_string(&skill_md)
        {
            let slice: String = raw.chars().take(65_536).collect();
            hash = short_hash(&slice);
            if let Some(caps) = name_re.as_ref().and_then(|re| re.captures(&slice)) {
                let cand = caps[1].trim().trim_matches('"').trim_matches('\'');
                if !cand.is_empty() {
                    name = cand.to_owned();
                }
            }
        }
        let key = name.to_ascii_lowercase();
        let entry = by_name.entry(key).or_insert_with(|| LocalSkillEntry {
            name: name.clone(),
            sources: Vec::new(),
            hashes: Vec::new(),
            status: "enabled".to_owned(),
            explicit: "0".to_owned(),
        });
        if !entry.sources.iter().any(|s| s == label) {
            entry.sources.push((*label).to_owned());
        }
        if !entry.hashes.contains(&hash) {
            entry.hashes.push(hash);
        }
    }

    let override_state = get_claude_skill_override_settings(&discovery, &mut index.partial);
    let plugin_override_advisory = if override_state.local_plugin_override_keys.is_empty() {
        String::new()
    } else {
        format!(
            "skillOverrides advisory: Claude Code 2.1.x ignores plugin:skill keys ({}); use enabledPlugins or Claude Desktop Settings -> Capabilities / Skills instead.",
            override_state.local_plugin_override_keys.join(", ")
        )
    };

    let mut skill_lines = Vec::new();
    let mut conflict_lines = Vec::new();
    for (key, entry) in &mut by_name {
        let is_user_or_builtin = entry
            .sources
            .iter()
            .any(|s| s == "global" || s == "builtin");
        if is_user_or_builtin {
            if override_state.disable_bundled_skills && entry.sources.iter().any(|s| s == "builtin")
            {
                entry.status = "disabled".to_owned();
            }
            let ov = override_state
                .skill_overrides
                .get(&entry.name.to_ascii_lowercase())
                .or_else(|| override_state.skill_overrides.get(key))
                .map(String::as_str)
                .unwrap_or("");
            if ov == "off" {
                entry.status = "disabled".to_owned();
            } else if ov == "user-invocable-only" {
                entry.explicit = "1".to_owned();
            }
        }
        let mut srcs = entry.sources.clone();
        srcs.sort();
        if entry.status != "disabled" {
            skill_lines.push(format!("- {} [{}]", entry.name, srcs.join("+")));
        }
        if entry.hashes.len() > 1 {
            conflict_lines.push(format!(
                "CONFLICT: \"{}\" differs: {}. Before use: diff/reconcile -> .ai/SKILLS.md; no silent overwrite.",
                entry.name,
                srcs.join(" and ")
            ));
        }
    }
    if override_state.disable_bundled_skills {
        for p in &mut index.plugin {
            if matches!(p.source.as_str(), "claude-builtin" | "builtin") {
                p.status = "disabled".to_owned();
            }
        }
    }

    let mut plugin_names: HashSet<String> = HashSet::new();
    let mut plugins_by_plugin: BTreeMap<String, usize> = BTreeMap::new();
    for p in &index.plugin {
        plugin_names.insert(format!("{}:{}", p.plugin, p.leaf).to_ascii_lowercase());
        plugin_names.insert(p.leaf.to_ascii_lowercase());
        for alias in [&p.name, &p.invocation] {
            if !alias.trim().is_empty() {
                plugin_names.insert(alias.to_ascii_lowercase());
            }
        }
        let grp = if p.plugin.trim().is_empty() {
            &p.source
        } else {
            &p.plugin
        };
        *plugins_by_plugin.entry(grp.clone()).or_insert(0) += 1;
    }
    let mut installed_names: HashSet<String> = by_name.keys().cloned().collect();
    installed_names.extend(plugin_names.iter().cloned());

    if closing {
        return receipt.finish(handle_closing(&ClosingCtx {
            input,
            event_name,
            client: resolved_client,
            client_str,
            config: &config,
            state_dir: &state_dir,
            project_key: &project_key,
            session_id,
        }));
    }

    if event_name == "UserPromptSubmit" {
        return receipt.finish(handle_prompt_submit(&PromptSubmitCtx {
            input,
            client: resolved_client,
            client_str,
            policy_file,
            state_dir: &state_dir,
            project_key: &project_key,
            session_id,
            prompt: prompt_str,
            by_name: &by_name,
            index: &index,
            plugin_names: &plugin_names,
            installed_names: &installed_names,
            plugin_override_advisory: &plugin_override_advisory,
            has_library,
            library_dir: &library_dir,
            has_record,
            project_skills_str: &project_skills_str,
        }));
    }

    let out = handle_session_start(&SessionStartCtx {
        input,
        client: resolved_client,
        client_str,
        policy_file,
        state_dir: &state_dir,
        project_key: &project_key,
        skill_lines: &skill_lines,
        conflict_lines: &conflict_lines,
        project_skills_str: &project_skills_str,
        index: &index,
        plugins_by_plugin: &plugins_by_plugin,
        plugin_root: &plugin_root,
        has_plugin_root,
        plugin_override_advisory: &plugin_override_advisory,
        has_record,
        has_library,
        library_dir: &library_dir,
        by_name: &by_name,
        skill_folders: &skill_folders,
        discovery: &discovery,
        config: &config,
    });
    receipt.finish(out)
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/skills_inventory.rs"]
mod coverage_inventory;
