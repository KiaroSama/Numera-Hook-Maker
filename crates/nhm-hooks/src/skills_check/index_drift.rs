//! Skill index cache, catalogue drift checking, prompt matching, and Stop decision
//! (`_skillindex.ps1`, `_catalogueidentity.ps1`, `_skilldrift.ps1`, `_promptmatch.ps1`, `_skillstop.ps1`).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use nhm_core::clock::Utc;
use nhm_core::hash::short_hash;
use nhm_core::paths::normalize_path;
use nhm_protocol::scope::is_reparse_or_symlink;
use regex::Regex;
use serde_json::Value;
use walkdir::WalkDir;

use super::codex_discovery::invoke_skill_discovery;
use super::discovery_core::{
    SKILL_INDEX_VERSION, convert_to_skill_index_field, get_discovery_skill_hash_within,
    get_skill_identity, infer_plugin_root_for_skill,
};
use super::{DiscoveredSkill, LibrarySkill, SkillDiscoveryConfig, SkillIndex};

const DRIFT_MAX_RULE_BYTES: u64 = 2_097_152;
const DRIFT_MAX_CATALOGUE_FILES: usize = 32;
const DRIFT_REPORT_LIMIT: usize = 10;

pub const SKILLS_REQUIRED_LINE: &str =
    "Skills used: <names> OR Skills used: none - <EACH unused name/reason>";

pub(super) struct IndexBuildInputs<'a> {
    pub index_path: &'a Path,
    pub index_config_hash: &'a str,
    pub index_ttl_minutes: i64,
    pub plugin_root: &'a str,
    pub has_plugin_root: bool,
    pub library_dir: &'a str,
    pub has_library: bool,
    pub state_dir: &'a Path,
    pub discovery: &'a SkillDiscoveryConfig,
    pub cwd: &'a str,
}

pub(super) fn read_skill_index(inp: &IndexBuildInputs<'_>) -> Option<SkillIndex> {
    if !inp.index_path.is_file() {
        return None;
    }
    let raw = fs::read_to_string(inp.index_path).ok()?;
    let mut lines = raw.lines();
    let header_line = lines.next()?;
    let head: Vec<&str> = header_line.split('|').collect();
    if head.len() < 4 || head[0] != "HookMakerSkillsIndex" || head[1] != SKILL_INDEX_VERSION {
        return None;
    }
    if head[2] != inp.index_config_hash {
        return None;
    }
    let ticks: i64 = head[3].parse().ok()?;
    if inp.index_ttl_minutes > 0 {
        let unix_ticks = ticks.checked_sub(621_355_968_000_000_000)?;
        let built = Utc::from_nanos(i128::from(unix_ticks) * 100)?;
        let age_min = (Utc::now() - built).as_secs() as f64 / 60.0;
        if age_min < 0.0 || age_min > inp.index_ttl_minutes as f64 {
            return None;
        }
    }

    let mut out = SkillIndex::default();
    for line in lines {
        let parts: Vec<&str> = line.split('|').collect();
        match parts.first().copied() {
            Some("p") if parts.len() >= 11 => out.plugin.push(DiscoveredSkill {
                plugin: parts[1].to_owned(),
                leaf: parts[2].to_owned(),
                name: parts[3].to_owned(),
                description: parts[4].to_owned(),
                path: parts[5].to_owned(),
                source: parts[6].to_owned(),
                version: parts[7].to_owned(),
                status: parts[8].to_owned(),
                explicit: parts[9].to_owned(),
                invocation: parts[10].to_owned(),
                installation_key: parts.get(11).copied().unwrap_or("").to_owned(),
                definition_hash: parts.get(12).copied().unwrap_or("").to_owned(),
                reference_state: parts.get(13).copied().unwrap_or("").to_owned(),
                source_identity: parts.get(14).copied().unwrap_or("").to_owned(),
            }),
            Some("l") if parts.len() >= 5 => out.library.push(LibrarySkill {
                leaf: parts[1].to_owned(),
                name: parts[2].to_owned(),
                description: parts[3].to_owned(),
                path: parts[4].to_owned(),
            }),
            Some("x") if parts.len() >= 2 => out.partial.push(parts[1].to_owned()),
            Some("k") if parts.len() >= 2 => out.install_keys.push(parts[1].to_owned()),
            Some("m") => out.install_known = true,
            _ => {}
        }
    }

    let clock = Instant::now();
    let valid = {
        use rayon::prelude::*;
        out.plugin.par_iter().all(|sk| {
            if clock.elapsed().as_secs_f64() > 3.0 {
                return false;
            }
            sk.definition_hash.is_empty()
                || get_discovery_skill_hash_within(
                    Path::new(&sk.path),
                    infer_plugin_root_for_skill(Path::new(&sk.path)),
                ) == sk.definition_hash
        })
    };
    if !valid {
        return None;
    }
    Some(out)
}

pub(super) fn build_skill_index(inp: &IndexBuildInputs<'_>) -> SkillIndex {
    let max_plugin = 600usize;
    let max_library = 4000usize;

    let (mut cache_walk, discovered, mut library): (
        Vec<DiscoveredSkill>,
        SkillIndex,
        Vec<LibrarySkill>,
    ) = std::thread::scope(|scope| {
        let h_cache = scope.spawn(|| {
            let mut items: Vec<DiscoveredSkill> = Vec::new();
            if inp.has_plugin_root {
                let proot = Path::new(inp.plugin_root);
                'outer: for entry in WalkDir::new(proot)
                    .min_depth(4)
                    .max_depth(4)
                    .follow_links(false)
                    .into_iter()
                    .filter_map(Result::ok)
                {
                    if !entry.file_type().is_dir() || entry.file_name() != "skills" {
                        continue;
                    }
                    let sdir = entry.path();
                    if sdir
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .contains(".disabled-by-policy")
                    {
                        continue;
                    }
                    let plugin_name = sdir
                        .parent()
                        .and_then(Path::parent)
                        .and_then(Path::file_name)
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    if plugin_name.is_empty() {
                        continue;
                    }
                    if let Ok(rd) = fs::read_dir(sdir) {
                        for child in rd.filter_map(Result::ok) {
                            let dp = child.path();
                            if !dp.is_dir() || is_reparse_or_symlink(&dp) {
                                continue;
                            }
                            let leaf = child.file_name().to_string_lossy().into_owned();
                            if leaf == ".disabled-by-policy" {
                                continue;
                            }
                            let id = get_skill_identity(&dp.join("SKILL.md"), 4096);
                            items.push(DiscoveredSkill {
                                plugin: plugin_name.clone(),
                                leaf,
                                name: id.name,
                                description: id.description,
                                path: dp.to_string_lossy().into_owned(),
                                source: "cache-walk".to_owned(),
                                version: String::new(),
                                status: "unknown".to_owned(),
                                explicit: if id.explicit { "1" } else { "0" }.to_owned(),
                                ..Default::default()
                            });
                            if items.len() >= max_plugin {
                                break 'outer;
                            }
                        }
                    }
                }
            }
            items
        });
        let h_disc = scope.spawn(|| invoke_skill_discovery(inp.discovery, inp.cwd));
        let h_lib = scope.spawn(|| {
            let mut skill_files = Vec::new();
            if inp.has_library {
                for entry in WalkDir::new(inp.library_dir)
                    .max_depth(3)
                    .follow_links(false)
                    .into_iter()
                    .filter_map(Result::ok)
                {
                    if entry.file_type().is_file() && entry.file_name() == "SKILL.md" {
                        skill_files.push(entry.into_path());
                        if skill_files.len() >= max_library {
                            break;
                        }
                    }
                }
            }
            use rayon::prelude::*;
            skill_files
                .par_iter()
                .filter_map(|p| {
                    let dir = p.parent()?;
                    let leaf = dir
                        .file_name()
                        .map(|s| s.to_string_lossy().into_owned())
                        .unwrap_or_default();
                    let id = get_skill_identity(p, 4096);
                    Some(LibrarySkill {
                        leaf,
                        name: id.name,
                        description: id.description,
                        path: dir.to_string_lossy().into_owned(),
                    })
                })
                .collect::<Vec<_>>()
        });
        (
            h_cache.join().unwrap_or_default(),
            h_disc.join().unwrap_or_default(),
            h_lib.join().unwrap_or_default(),
        )
    });
    cache_walk.sort_by(|a, b| a.path.cmp(&b.path));
    library.sort_by(|a, b| a.path.cmp(&b.path));

    let auth_paths: HashSet<String> = discovered
        .plugin
        .iter()
        .map(|s| s.path.to_ascii_lowercase())
        .collect();
    let mut plugin: Vec<DiscoveredSkill> = cache_walk
        .into_iter()
        .filter(|s| !auth_paths.contains(&s.path.to_ascii_lowercase()))
        .collect();
    let mut seen: HashSet<String> = HashSet::new();
    for s in discovered.plugin {
        let ik = format!(
            "{}|{}|{}|{}",
            s.source,
            s.installation_key,
            s.invocation,
            s.path.to_ascii_lowercase()
        );
        if seen.insert(ik) {
            plugin.push(s);
        }
    }

    let now_ticks = Utc::now().timestamp() * 10_000_000
        + i64::from(Utc::now().timestamp_subsec_nanos()) / 100
        + 621_355_968_000_000_000;
    let mut lines = vec![format!(
        "HookMakerSkillsIndex|{SKILL_INDEX_VERSION}|{}|{now_ticks}",
        inp.index_config_hash
    )];
    for p in &plugin {
        lines.push(format!(
            "p|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            p.plugin,
            p.leaf,
            p.name,
            p.description,
            p.path,
            p.source,
            convert_to_skill_index_field(&p.version, 60),
            p.status,
            p.explicit,
            convert_to_skill_index_field(&p.invocation, 200),
            convert_to_skill_index_field(&p.installation_key, 240),
            p.definition_hash,
            p.reference_state,
            p.source_identity,
        ));
    }
    for l in &library {
        lines.push(format!(
            "l|{}|{}|{}|{}",
            l.leaf, l.name, l.description, l.path
        ));
    }
    for r in &discovered.partial {
        lines.push(format!("x|{}", convert_to_skill_index_field(r, 240)));
    }
    for k in &discovered.install_keys {
        lines.push(format!("k|{}", convert_to_skill_index_field(k, 240)));
    }
    if discovered.install_known {
        lines.push("m|1".to_owned());
    }
    if fs::create_dir_all(inp.state_dir).is_ok() {
        let mut tmp = inp.index_path.as_os_str().to_os_string();
        tmp.push(".tmp");
        let tmp_path = PathBuf::from(tmp);
        if fs::write(&tmp_path, lines.join("\n")).is_ok() {
            let _ = fs::rename(&tmp_path, inp.index_path);
        }
    }

    SkillIndex {
        plugin,
        library,
        partial: discovered.partial,
        install_keys: discovered.install_keys,
        install_known: discovered.install_known,
    }
}

pub(super) fn test_skill_candidate(skill: &DiscoveredSkill) -> bool {
    skill.status == "enabled" && skill.explicit != "1" && !skill.invocation.trim().is_empty()
}

pub(super) fn get_skill_rules_directory(
    config: &HashMap<String, String>,
    client: &str,
    codex_home: &str,
    home_dir: &str,
) -> PathBuf {
    if let Some(v) = config.get("SKILL_RULES_DIR")
        && !v.trim().is_empty()
    {
        return PathBuf::from(v.trim());
    }
    if client == "codex" {
        Path::new(codex_home).join("rules")
    } else {
        Path::new(home_dir).join(".claude").join("rules")
    }
}

fn read_skill_catalogue_contracts(rules_dir: &Path) -> (Vec<Value>, Vec<String>) {
    let mut records = Vec::new();
    let mut partial: Vec<String> = Vec::new();
    let clock = Instant::now();
    let mut bytes = 0u64;
    let mut rows = 0usize;
    let cat_dir = rules_dir.join("catalogue");
    let Ok(rd) = fs::read_dir(&cat_dir) else {
        return (records, partial);
    };
    let mut files: Vec<PathBuf> = rd
        .filter_map(Result::ok)
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            e.path().is_file()
                && n.to_ascii_lowercase().starts_with("skills-")
                && n.to_ascii_lowercase().ends_with(".jsonl")
        })
        .map(|e| e.path())
        .collect();
    files.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
    if files.len() > 256 {
        partial.push("catalogue file cap".to_owned());
        files.truncate(256);
    }
    for file in files {
        let Ok(meta) = fs::symlink_metadata(&file) else {
            partial.push("catalogue file unreadable".to_owned());
            continue;
        };
        if meta.len() > DRIFT_MAX_RULE_BYTES
            || bytes + meta.len() > 16_777_216
            || clock.elapsed().as_secs_f64() > 2.0
        {
            partial.push("catalogue byte/time cap".to_owned());
            break;
        }
        bytes += meta.len();
        if is_reparse_or_symlink(&file) {
            partial.push("catalogue reparse skipped".to_owned());
            continue;
        }
        let Ok(raw) = fs::read(&file).and_then(|b| {
            String::from_utf8(b)
                .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
        }) else {
            partial.push("catalogue file unreadable".to_owned());
            continue;
        };
        for line in raw.lines() {
            if line.trim().is_empty() {
                continue;
            }
            if rows >= 20_000 || clock.elapsed().as_secs_f64() > 2.0 {
                partial.push("catalogue row/time cap".to_owned());
                break;
            }
            rows += 1;
            let Ok(rec) = serde_json::from_str::<Value>(line) else {
                partial.push("catalogue record unreadable".to_owned());
                continue;
            };
            let kind = rec.get("category").and_then(Value::as_str).unwrap_or("");
            if !kind.is_empty() && kind != "skill" {
                continue;
            }
            if rec
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("")
                .is_empty()
                || rec.get("sources").is_none()
            {
                partial.push("catalogue id missing".to_owned());
                continue;
            }
            records.push(rec);
        }
        if rows >= 20_000 {
            break;
        }
    }
    partial.sort();
    partial.dedup();
    (records, partial)
}

fn test_skill_catalogue_contract(skill: &DiscoveredSkill, record: &Value, client: &str) -> bool {
    if record.get("name").and_then(Value::as_str).unwrap_or("") != skill.name {
        return false;
    }
    let skill_path = Path::new(&skill.path).join("SKILL.md");
    let skill_path_norm = normalize_path(&skill_path.to_string_lossy());
    let plugin = matches!(
        skill.source.as_str(),
        "claude-plugin" | "codex-plugin" | "cache-walk"
    );
    let standalone_key = format!("{client}-user-standalone");
    let install_keys: Vec<&str> = if skill.source == "user-global" {
        vec![standalone_key.as_str()]
    } else {
        skill.installation_key.split(';').collect()
    };
    let Some(sources) = record.get("sources").and_then(Value::as_array) else {
        return false;
    };
    let byte_match_re = Regex::new(r"^byte-match checked \d{4}-\d{2}-\d{2}$").ok();
    let hex_re = Regex::new(r"^[a-fA-F0-9]{64}$").ok();
    let provider = record.get("provider").and_then(Value::as_str).unwrap_or("");

    for source in sources {
        if source.get("client").and_then(Value::as_str).unwrap_or("") != client {
            continue;
        }
        let sp = source.get("path").and_then(Value::as_str).unwrap_or("");
        if sp.is_empty() || normalize_path(sp) != skill_path_norm {
            continue;
        }
        let package = source.get("package").and_then(Value::as_str).unwrap_or("");
        if plugin
            && (!install_keys.contains(&package) || (!provider.is_empty() && provider != package))
        {
            continue;
        }
        let invocation = source
            .get("invocation")
            .and_then(Value::as_str)
            .unwrap_or("");
        if !invocation.is_empty() && invocation != skill.invocation {
            continue;
        }
        if !plugin
            && !invocation.is_empty()
            && invocation.contains(':')
            && skill.source != "claude-desktop"
        {
            continue;
        }
        if skill.source == "user-global"
            && !provider.is_empty()
            && (!install_keys.contains(&provider) || provider != package)
        {
            continue;
        }
        let version = source.get("version").and_then(Value::as_str).unwrap_or("");
        if !version.is_empty()
            && !byte_match_re.as_ref().is_some_and(|r| r.is_match(version))
            && version != skill.version
        {
            continue;
        }
        let expected = source
            .get("sha256")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| record.get("sha256").and_then(Value::as_str))
            .unwrap_or("");
        if !expected.is_empty() {
            if !hex_re.as_ref().is_some_and(|r| r.is_match(expected)) {
                continue;
            }
            let skill_path = Path::new(&skill.path);
            let actual = get_discovery_skill_hash_within(
                skill_path,
                infer_plugin_root_for_skill(skill_path),
            );
            if actual.is_empty() || actual != expected.to_ascii_lowercase() {
                continue;
            }
        }
        return true;
    }
    false
}

pub(super) struct DriftResult {
    pub missing: Vec<String>,
    pub removed: Vec<String>,
    pub partial: Vec<String>,
    pub fingerprint: String,
}

pub(super) fn get_skill_catalogue_drift(
    rules_dir: &Path,
    discovered_names: &[String],
    index: &SkillIndex,
    definitions: &[DiscoveredSkill],
    client: &str,
) -> Option<DriftResult> {
    let clock = Instant::now();
    let mut read_count = 0usize;
    let mut catalogued: HashSet<String> = HashSet::new();
    let bt_re = Regex::new(r"`([^`\r\n]{1,120})`").ok();
    for file in [
        "global-skill-routing.md",
        "global-skills-catalogue.md",
        "global-research-workflows.md",
        "global-connected-skill-contracts.md",
    ] {
        let p = rules_dir.join(file);
        if !p.is_file() {
            continue;
        }
        if fs::metadata(&p)
            .ok()
            .is_none_or(|m| m.len() > DRIFT_MAX_RULE_BYTES)
        {
            continue;
        }
        if let Ok(text) = fs::read_to_string(&p) {
            read_count += 1;
            if let Some(ref re) = bt_re {
                for cap in re.captures_iter(&text) {
                    catalogued.insert(cap[1].trim().to_ascii_lowercase());
                }
            }
        }
    }
    let (records, mut partial) = read_skill_catalogue_contracts(rules_dir);
    if read_count == 0 && records.is_empty() {
        return None;
    }
    let mut by_name: HashMap<String, Vec<&Value>> = HashMap::new();
    for r in &records {
        let name = r
            .get("name")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        by_name.entry(name).or_default().push(r);
    }
    let mut plugin_names: HashSet<String> = HashSet::new();
    let mut missing_set: HashSet<String> = HashSet::new();
    for skill in index.plugin.iter().chain(definitions.iter()) {
        if clock.elapsed().as_secs_f64() > 4.0 {
            partial.push("catalogue matching time ceiling reached".to_owned());
            break;
        }
        if skill.status != "enabled" {
            continue;
        }
        plugin_names.insert(skill.name.clone());
        let covered = by_name.get(&skill.name).is_some_and(|cands| {
            cands
                .iter()
                .any(|rec| test_skill_catalogue_contract(skill, rec, client))
        });
        if !covered {
            let label = if skill.invocation.is_empty() {
                skill.name.clone()
            } else {
                skill.invocation.clone()
            };
            missing_set.insert(label);
        }
    }
    for name in discovered_names {
        let t = name.trim();
        if t.is_empty() || plugin_names.contains(t) {
            continue;
        }
        if read_count == 0 || !catalogued.contains(&t.to_ascii_lowercase()) {
            missing_set.insert(t.to_owned());
        }
    }
    let mut missing: Vec<String> = missing_set.into_iter().collect();
    missing.sort();

    let mut removed: Vec<String> = Vec::new();
    if index.install_known {
        let installed: HashSet<String> = index
            .install_keys
            .iter()
            .map(|k| k.to_ascii_lowercase())
            .collect();
        let cat_dir = rules_dir.join("catalogue");
        let mut pfiles: Vec<PathBuf> = fs::read_dir(&cat_dir)
            .ok()
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter(|e| {
                let n = e.file_name().to_string_lossy().into_owned();
                e.path().is_file()
                    && n.to_ascii_lowercase().starts_with("plugins-")
                    && n.to_ascii_lowercase().ends_with(".jsonl")
            })
            .map(|e| e.path())
            .take(DRIFT_MAX_CATALOGUE_FILES)
            .collect();
        pfiles.sort();
        let mut rem_set: HashSet<String> = HashSet::new();
        for pf in pfiles {
            if fs::metadata(&pf)
                .ok()
                .is_none_or(|m| m.len() > DRIFT_MAX_RULE_BYTES)
            {
                continue;
            }
            if let Ok(raw) = fs::read_to_string(&pf) {
                for line in raw.lines().filter(|l| !l.trim().is_empty()) {
                    if let Ok(rec) = serde_json::from_str::<Value>(line)
                        && rec.get("client").and_then(Value::as_str).unwrap_or("") == client
                        && let Some(k) = rec.get("key").and_then(Value::as_str)
                        && !k.is_empty()
                        && !installed.contains(&k.to_ascii_lowercase())
                    {
                        rem_set.insert(k.to_owned());
                    }
                }
            }
        }
        removed = rem_set.into_iter().collect();
        removed.sort();
    }
    let fp = short_hash(&format!(
        "{}#{}#{}",
        missing.join(","),
        removed.join(","),
        partial.join(",")
    ));
    Some(DriftResult {
        missing,
        removed,
        partial,
        fingerprint: fp,
    })
}

pub(super) fn get_skill_drift_lines(drift: Option<&DriftResult>, rules_dir: &Path) -> Vec<String> {
    let Some(d) = drift else {
        return vec![format!(
            "Catalogue drift NOT CHECKED: routing rules absent under {}; not all-clear.",
            rules_dir.display()
        )];
    };
    let mut lines = Vec::new();
    if !d.partial.is_empty() {
        lines.push(format!(
            "Catalogue identity coverage PARTIAL (not an all-clear): {}",
            d.partial.join("; ")
        ));
    }
    if !d.missing.is_empty() {
        let shown: Vec<&str> = d
            .missing
            .iter()
            .take(DRIFT_REPORT_LIMIT)
            .map(String::as_str)
            .collect();
        let more = if d.missing.len() > shown.len() {
            format!(" (+{})", d.missing.len() - shown.len())
        } else {
            String::new()
        };
        lines.push(format!(
            "UNCATALOGUED SKILLS (advisory): {}{} - contract missing; update rules.",
            shown.join(", "),
            more
        ));
    }
    if !d.removed.is_empty() {
        let shown: Vec<&str> = d
            .removed
            .iter()
            .take(DRIFT_REPORT_LIMIT)
            .map(String::as_str)
            .collect();
        lines.push(format!(
            "REMOVED PLUGINS (advisory): {} - update rules.",
            shown.join(", ")
        ));
    }
    lines
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/skills_catalog.rs"]
mod skills_catalog;
