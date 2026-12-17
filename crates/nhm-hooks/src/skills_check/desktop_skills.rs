//! Desktop skill root inspection and discovery (`hooks/Skills-Check/_desktopskills.ps1`).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use nhm_core::hash::short_hash;
use nhm_protocol::scope::is_reparse_or_symlink;
use serde_json::Value;

use super::discovery_core::{
    SkillDiscoveryConfig, SkillIndex, add_discovered_skill, dir_mtime_ticks, file_mtime_ticks,
    get_discovery_reference_state, get_discovery_skill_hash, new_discovered_skill,
    read_discovery_json, test_discovery_contained_path,
};

pub(super) struct DesktopSessionSnapshot {
    pub owner: String,
    pub skills_dir: PathBuf,
    pub manifest_path: PathBuf,
    pub ticks: i64,
    pub definitions: Vec<PathBuf>,
}

pub(super) fn get_desktop_skill_roots(cfg: &SkillDiscoveryConfig) -> Vec<String> {
    let raw: &[String] = if !cfg.desktop_roots.is_empty() {
        &cfg.desktop_roots
    } else {
        std::slice::from_ref(&cfg.desktop_root)
    };
    let mut out = Vec::new();
    for r in raw {
        if !r.trim().is_empty() && !out.contains(r) {
            out.push(r.clone());
        }
    }
    out
}

pub(super) fn get_desktop_skill_snapshot(
    cfg: &SkillDiscoveryConfig,
) -> (Vec<DesktopSessionSnapshot>, Vec<String>) {
    let mut sessions = Vec::new();
    let mut partial = Vec::new();
    let clock = Instant::now();
    for root_str in get_desktop_skill_roots(cfg) {
        let root = Path::new(&root_str);
        if !root.is_dir() {
            continue;
        }
        if is_reparse_or_symlink(root) {
            partial.push("Desktop root link".to_owned());
            continue;
        }
        let Ok(owners_rd) = fs::read_dir(root) else {
            partial.push("Desktop root unreadable".to_owned());
            continue;
        };
        let mut owners: Vec<PathBuf> = owners_rd
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .take(65)
            .collect();
        if owners.len() > 64 {
            partial.push("Desktop owner cap".to_owned());
            owners.truncate(64);
        }
        for owner in owners {
            if clock.elapsed().as_secs_f64() > 2.0 {
                partial.push("Desktop time cap".to_owned());
                break;
            }
            if is_reparse_or_symlink(&owner) {
                partial.push("Desktop owner link".to_owned());
                continue;
            }
            let owner_name = owner
                .file_name()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            let Ok(sess_rd) = fs::read_dir(&owner) else {
                partial.push("Desktop root unreadable".to_owned());
                continue;
            };
            let mut sess_dirs: Vec<(PathBuf, i64)> = sess_rd
                .filter_map(Result::ok)
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .take(65)
                .map(|p| {
                    let t = dir_mtime_ticks(&p).unwrap_or(0);
                    (p, t)
                })
                .collect();
            if sess_dirs.len() > 64 {
                partial.push("Desktop session cap".to_owned());
                sess_dirs.truncate(64);
            }
            sess_dirs.sort_by_key(|(_, t)| std::cmp::Reverse(*t));
            for (session, sess_ticks) in sess_dirs {
                if sessions.len() >= 64 || clock.elapsed().as_secs_f64() > 2.0 {
                    partial.push("Desktop snapshot cap".to_owned());
                    break;
                }
                if is_reparse_or_symlink(&session) {
                    partial.push("Desktop session link".to_owned());
                    continue;
                }
                let manifest_path = session.join("manifest.json");
                let skills_dir = session.join("skills");
                if !skills_dir.is_dir() {
                    continue;
                }
                if !test_discovery_contained_path(&skills_dir, root) {
                    partial.push("Desktop skills link".to_owned());
                    continue;
                }
                let ticks = if manifest_path.is_file() {
                    file_mtime_ticks(&manifest_path)
                        .map(|(_, t)| t)
                        .unwrap_or(sess_ticks)
                } else {
                    sess_ticks
                };
                let mut definitions = Vec::new();
                if let Ok(sk_rd) = fs::read_dir(&skills_dir) {
                    for e in sk_rd.filter_map(Result::ok).take(121) {
                        let p = e.path();
                        if p.is_dir() && !is_reparse_or_symlink(&p) {
                            definitions.push(p.join("SKILL.md"));
                        }
                    }
                }
                if definitions.len() > 120 {
                    partial.push("Desktop skill cap".to_owned());
                    definitions.truncate(120);
                }
                sessions.push(DesktopSessionSnapshot {
                    owner: owner_name.clone(),
                    skills_dir,
                    manifest_path,
                    ticks,
                    definitions,
                });
            }
            if sessions.len() >= 64 || clock.elapsed().as_secs_f64() > 2.0 {
                break;
            }
        }
    }
    (sessions, partial)
}

pub(super) fn get_desktop_discovery(cfg: &SkillDiscoveryConfig, result: &mut SkillIndex) {
    let (mut sessions, snap_partial) = get_desktop_skill_snapshot(cfg);
    result.partial.extend(snap_partial);
    sessions.sort_by_key(|s| std::cmp::Reverse(s.ticks));

    struct SeenDesktop {
        hash: String,
        status: String,
        source_identity: String,
        ticks: i64,
        skill_idx: usize,
    }
    let mut seen: HashMap<String, SeenDesktop> = HashMap::new();
    let mut uncertain_owners: HashSet<String> = HashSet::new();
    let clock = Instant::now();
    let mut read_count = 0usize;

    for session in sessions {
        let Some(manifest) = read_discovery_json(
            &session.manifest_path,
            &mut result.partial,
            "Desktop manifest",
        ) else {
            result.partial.push("Desktop manifest bad".to_owned());
            uncertain_owners.insert(session.owner);
            continue;
        };
        let Some(manifest_skills) = manifest.get("skills").and_then(Value::as_array) else {
            result.partial.push("Desktop manifest bad".to_owned());
            uncertain_owners.insert(session.owner);
            continue;
        };
        let Ok(rd) = fs::read_dir(&session.skills_dir) else {
            continue;
        };
        let mut folders: Vec<PathBuf> = rd
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_dir())
            .take(121)
            .collect();
        if folders.len() > 120 {
            result.partial.push("Desktop skill cap".to_owned());
            folders.truncate(120);
        }
        for folder in folders {
            if read_count >= 1200 || clock.elapsed().as_secs_f64() > 2.0 {
                result.partial.push("Desktop file/time cap".to_owned());
                break;
            }
            read_count += 1;
            if is_reparse_or_symlink(&folder) {
                result.partial.push("Desktop skill link".to_owned());
                continue;
            }
            if !folder.join("SKILL.md").is_file() {
                continue;
            }
            let mut skill = new_discovered_skill(
                "anthropic-skills",
                &folder,
                "claude-desktop",
                "",
                true,
                "claude",
                false,
            );
            let flags: Vec<&Value> = manifest_skills
                .iter()
                .filter(|item| {
                    item.get("name")
                        .and_then(Value::as_str)
                        .is_some_and(|n| n == skill.name)
                })
                .collect();
            let Some(enabled_flag) = (if flags.len() == 1 {
                flags[0].get("enabled").and_then(Value::as_bool)
            } else {
                None
            }) else {
                result.partial.push("Desktop source ambiguous".to_owned());
                uncertain_owners.insert(session.owner.clone());
                continue;
            };
            if !enabled_flag {
                skill.status = "disabled".to_owned();
            }
            let hash = get_discovery_skill_hash(&folder);
            let ref_state = get_discovery_reference_state(&folder);
            if ref_state != "complete" {
                result
                    .partial
                    .push(format!("Desktop ref incomplete: {}", skill.name));
                if skill.status == "enabled" {
                    skill.status = "unknown".to_owned();
                }
            }
            let src = flags[0].get("source").and_then(Value::as_str).unwrap_or("");
            let sid = flags[0]
                .get("skillId")
                .and_then(Value::as_str)
                .unwrap_or("");
            if !src.is_empty() || !sid.is_empty() {
                skill.source_identity = short_hash(&format!("{src}|{sid}"));
            }
            skill.reference_state = ref_state.to_owned();
            if hash.is_empty() {
                result.partial.push("Desktop skill unreadable".to_owned());
                continue;
            }
            let key = format!("{}|{}", session.owner, skill.name);
            if let Some(prior) = seen.get(&key) {
                if prior.hash != hash
                    || prior.status != skill.status
                    || prior.source_identity != skill.source_identity
                {
                    result
                        .partial
                        .push(format!("Desktop stale def: {}", skill.name));
                    if (prior.ticks == session.ticks
                        || prior.source_identity != skill.source_identity)
                        && let Some(s) = result.plugin.get_mut(prior.skill_idx)
                    {
                        s.status = "unknown".to_owned();
                    }
                }
                continue;
            }
            for prior in &mut result.plugin {
                if prior.source == "claude-desktop" && prior.invocation == skill.invocation {
                    prior.status = "unknown".to_owned();
                    skill.status = "unknown".to_owned();
                    result
                        .partial
                        .push(format!("Desktop owner collision: {}", skill.name));
                }
            }
            skill.installation_key = format!("desktop:{}", session.owner);
            skill.definition_hash = hash.clone();
            let idx = result.plugin.len();
            seen.insert(
                key,
                SeenDesktop {
                    hash,
                    status: skill.status.clone(),
                    source_identity: skill.source_identity.clone(),
                    ticks: session.ticks,
                    skill_idx: idx,
                },
            );
            add_discovered_skill(result, skill);
        }
    }

    for skill in &mut result.plugin {
        if skill.source == "claude-desktop" {
            let owner = skill
                .installation_key
                .strip_prefix("desktop:")
                .unwrap_or(&skill.installation_key);
            if uncertain_owners.contains(owner) {
                skill.status = "unknown".to_owned();
            }
        }
    }
}
