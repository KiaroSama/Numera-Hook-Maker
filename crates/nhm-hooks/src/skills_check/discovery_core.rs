//! Discovery types and helpers for `Skills-Check` (`_desktopskills.ps1`,
//! `_pluginidentity.ps1`, `_skilldiscovery.ps1`).

use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;

use nhm_core::clock::Utc;
use nhm_core::hash::sha256_hex;
use nhm_core::paths::{is_path_inside, normalize_path};
use nhm_core::verified_file::read_regular_single_link;
use nhm_protocol::scope::is_reparse_or_symlink;
use regex::Regex;
use serde_json::Value;

pub(super) const DISCOVERY_MAX_SKILLS: usize = 1200;
pub(super) const DISCOVERY_MAX_JSON_BYTES: u64 = 4_194_304;
pub(super) const MAX_SKILL_HASH_BYTES: u64 = 262_144;
pub(super) const SKILL_INDEX_VERSION: &str = "7";

#[derive(Debug, Clone, Default)]
pub struct DiscoveredSkill {
    pub plugin: String,
    pub leaf: String,
    pub name: String,
    pub description: String,
    pub path: String,
    pub source: String,
    pub version: String,
    pub status: String,
    pub explicit: String,
    pub invocation: String,
    pub installation_key: String,
    pub definition_hash: String,
    pub reference_state: String,
    pub source_identity: String,
}

#[derive(Debug, Clone, Default)]
pub struct LibrarySkill {
    pub leaf: String,
    pub name: String,
    pub description: String,
    pub path: String,
}

#[derive(Debug, Clone, Default)]
pub struct SkillIndex {
    pub plugin: Vec<DiscoveredSkill>,
    pub library: Vec<LibrarySkill>,
    pub partial: Vec<String>,
    pub install_keys: Vec<String>,
    pub install_known: bool,
}

#[derive(Debug, Clone, Default)]
pub struct SkillDiscoveryConfig {
    pub client: String,
    pub plugins_file: String,
    pub settings_files: Vec<String>,
    pub desktop_root: String,
    pub desktop_roots: Vec<String>,
    pub relevant_names: Vec<String>,
    pub codex_home: String,
    pub codex_config: String,
    pub codex_shared_dir: String,
}

impl SkillDiscoveryConfig {
    pub fn to_stamp_json(&self) -> Value {
        serde_json::json!({
            "Client": self.client,
            "PluginsFile": self.plugins_file,
            "SettingsFiles": self.settings_files,
            "DesktopRoot": self.desktop_root,
            "DesktopRoots": self.desktop_roots,
            "RelevantNames": self.relevant_names,
            "CodexHome": self.codex_home,
            "CodexConfig": self.codex_config,
            "CodexSharedDir": self.codex_shared_dir,
        })
    }
}

#[derive(Debug, Clone, Default)]
pub(super) struct SkillIdentity {
    pub name: String,
    pub description: String,
    pub explicit: bool,
}

pub(super) fn convert_to_skill_index_field(value: &str, max_len: usize) -> String {
    if value.trim().is_empty() {
        return String::new();
    }
    let flat_ws: String = value
        .chars()
        .map(|c| {
            if matches!(c, '\r' | '\n' | '\t' | '|') {
                ' '
            } else {
                c
            }
        })
        .collect();
    let mut out = String::new();
    let mut prev_ws = false;
    for ch in flat_ws.trim().chars() {
        if ch.is_whitespace() {
            if !prev_ws {
                out.push(' ');
            }
            prev_ws = true;
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    if out.chars().count() > max_len {
        out.chars().take(max_len).collect()
    } else {
        out
    }
}

pub(super) fn get_skill_identity(skill_file: &Path, max_bytes: usize) -> SkillIdentity {
    let mut identity = SkillIdentity::default();
    let Ok(buf) = read_regular_single_link(skill_file, MAX_SKILL_HASH_BYTES) else {
        return identity;
    };
    let Ok(text) = std::str::from_utf8(&buf) else {
        return identity;
    };
    let text = &text[..text.floor_char_boundary(text.len().min(max_bytes))];
    let mut body = text;
    if let Some(re_open) = Regex::new(r"^\s*---").ok()
        && re_open.is_match(text)
        && let Some(after_open) = text.find("---")
        && let Some(rel_end) = text[(after_open + 3)..].find("\n---")
    {
        body = &text[..after_open + 3 + rel_end];
    }
    if let Ok(re_name) = Regex::new(r"(?im)^[ \t]*name[ \t]*:[ \t]*(.+)$")
        && let Some(caps) = re_name.captures(body)
    {
        let raw = caps[1]
            .trim()
            .trim_matches(|c: char| c == '"' || c == '\'' || c == ' ');
        identity.name = convert_to_skill_index_field(raw, 120);
    }
    if let Ok(re_desc) = Regex::new(r"(?im)^[ \t]*description[ \t]*:[ \t]*(.+)$")
        && let Some(caps) = re_desc.captures(body)
    {
        let raw = caps[1]
            .trim()
            .trim_matches(|c: char| c == '"' || c == '\'' || c == ' ');
        identity.description = convert_to_skill_index_field(raw, 240);
    }
    if let Ok(re_exp) = Regex::new(r"(?im)^[ \t]*disable-model-invocation[ \t]*:[ \t]*true\b") {
        identity.explicit = re_exp.is_match(body);
    }
    identity
}

pub(super) fn push_unique_partial(partial: &mut Vec<String>, msg: impl Into<String>) {
    let m = msg.into();
    if !partial.contains(&m) {
        partial.push(m);
    }
}

pub(super) fn file_mtime_ticks(path: &Path) -> Option<(u64, i64)> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta.modified().ok()?;
    let secs_since_unix = mtime.duration_since(UNIX_EPOCH).ok()?;
    let ticks = (secs_since_unix.as_secs() as i64) * 10_000_000
        + (secs_since_unix.subsec_nanos() as i64) / 100
        + 621_355_968_000_000_000;
    Some((meta.len(), ticks))
}

pub(super) fn dir_mtime_ticks(path: &Path) -> Option<i64> {
    let meta = fs::metadata(path).ok()?;
    let mtime = meta.modified().ok()?;
    let secs = mtime.duration_since(UNIX_EPOCH).ok()?;
    Some(
        (secs.as_secs() as i64) * 10_000_000
            + (secs.subsec_nanos() as i64) / 100
            + 621_355_968_000_000_000,
    )
}

pub(super) fn convert_to_discovery_ticks(value: Option<&Value>) -> i64 {
    let Some(s) = value.and_then(Value::as_str) else {
        return 0;
    };
    let Ok(dt) = Utc::parse_from_rfc3339(s.trim()) else {
        return 0;
    };
    let u = dt;
    u.timestamp() * 10_000_000
        + i64::from(u.timestamp_subsec_nanos()) / 100
        + 621_355_968_000_000_000
}

pub(super) fn read_discovery_json(
    path: &Path,
    partial: &mut Vec<String>,
    label: &str,
) -> Option<Value> {
    if path.as_os_str().is_empty() {
        return None;
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return None,
        Err(_) => {
            partial.push(format!("{label} unreadable"));
            return None;
        }
    };
    if meta.len() > DISCOVERY_MAX_JSON_BYTES {
        partial.push(format!("{label} oversized"));
        return None;
    }
    if is_reparse_or_symlink(path) {
        partial.push(format!("{label} reparse skipped"));
        return None;
    }
    let Ok(bytes) = read_regular_single_link(path, DISCOVERY_MAX_JSON_BYTES) else {
        partial.push(format!("{label} unreadable"));
        return None;
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        partial.push(format!("{label} unreadable"));
        return None;
    };
    let clean = text.strip_prefix('\u{feff}').unwrap_or(text);
    match serde_json::from_str::<Value>(clean) {
        Ok(v) => Some(v),
        Err(_) => {
            partial.push(format!("{label} unreadable"));
            None
        }
    }
}

pub(super) fn get_discovery_skill_hash(folder: &Path) -> String {
    get_discovery_skill_hash_within(folder, None)
}

pub(super) fn infer_plugin_root_for_skill(folder: &Path) -> Option<&Path> {
    let parent = folder.parent()?;
    if parent
        .file_name()
        .is_some_and(|n| n.eq_ignore_ascii_case("skills"))
    {
        parent.parent()
    } else {
        None
    }
}

pub(super) fn get_discovery_skill_hash_within(
    folder: &Path,
    boundary_root: Option<&Path>,
) -> String {
    let path = folder.join("SKILL.md");
    let Ok(meta) = fs::symlink_metadata(&path) else {
        return String::new();
    };
    let read_path = if is_reparse_or_symlink(&path) {
        let Some(root) = boundary_root else {
            return String::new();
        };
        if is_reparse_or_symlink(root) {
            return String::new();
        }
        let Ok(bnd_canon) = fs::canonicalize(root) else {
            return String::new();
        };
        let Ok(target_canon) = fs::canonicalize(&path) else {
            return String::new();
        };
        let bnd_raw = bnd_canon.to_string_lossy();
        let target_raw = target_canon.to_string_lossy();
        let bnd_str = bnd_raw.strip_prefix(r"\\?\").unwrap_or(&bnd_raw);
        let target_str = target_raw.strip_prefix(r"\\?\").unwrap_or(&target_raw);
        if !is_path_inside(target_str, bnd_str) || is_reparse_or_symlink(&target_canon) {
            return String::new();
        }
        let Ok(target_meta) = fs::symlink_metadata(&target_canon) else {
            return String::new();
        };
        if !target_meta.is_file() || target_meta.len() > MAX_SKILL_HASH_BYTES {
            return String::new();
        }
        target_canon
    } else {
        if meta.len() > MAX_SKILL_HASH_BYTES {
            return String::new();
        }
        path
    };
    let Ok(bytes) = read_regular_single_link(&read_path, MAX_SKILL_HASH_BYTES) else {
        return String::new();
    };
    if std::str::from_utf8(&bytes).is_err() {
        return String::new();
    }
    sha256_hex(&bytes)
}

pub(super) fn test_discovery_contained_path(path: &Path, root: &Path) -> bool {
    let Ok(mut cur) = std::path::absolute(path) else {
        return false;
    };
    let Ok(boundary) = std::path::absolute(root) else {
        return false;
    };
    let cur_str = normalize_path(&cur.to_string_lossy());
    let bnd_str = normalize_path(&boundary.to_string_lossy());
    if !is_path_inside(&cur_str, &bnd_str) {
        return false;
    }
    while !normalize_path(&cur.to_string_lossy()).eq_ignore_ascii_case(&bnd_str) {
        if is_reparse_or_symlink(&cur) {
            return false;
        }
        let Some(parent) = cur.parent() else {
            return false;
        };
        if parent == cur {
            return false;
        }
        cur = parent.to_path_buf();
    }
    !is_reparse_or_symlink(&boundary)
}

pub(super) fn get_discovery_hash_and_reference_state(folder: &Path) -> (String, &'static str) {
    let Ok(bytes) = read_regular_single_link(&folder.join("SKILL.md"), MAX_SKILL_HASH_BYTES) else {
        return (String::new(), "unknown");
    };
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return (String::new(), "unknown");
    };
    (sha256_hex(&bytes), reference_state(folder, text))
}

#[cfg(test)]
pub(super) fn get_discovery_reference_state(folder: &Path) -> &'static str {
    get_discovery_hash_and_reference_state(folder).1
}

fn reference_state(folder: &Path, text: &str) -> &'static str {
    if text.len() as u64 > MAX_SKILL_HASH_BYTES {
        return "unknown";
    };
    let Ok(re_links) = Regex::new(r"\[[^\]\r\n]*\]\(([^)\r\n]+)\)") else {
        return "unknown";
    };
    let Ok(re_scheme) = Regex::new(r"^(?:[a-zA-Z][a-zA-Z0-9+.-]*:|#)") else {
        return "unknown";
    };
    let caps: Vec<_> = re_links.captures_iter(text).collect();
    if caps.len() > 64 {
        return "partial";
    }
    for cap in caps {
        let mut target = cap[1].trim();
        if re_scheme.is_match(target) {
            continue;
        }
        if let Some((before, _)) = target.split_once('#') {
            target = before;
        }
        if target.is_empty() {
            continue;
        }
        let full = folder.join(target);
        if !test_discovery_contained_path(&full, folder) {
            return "incomplete";
        }
    }
    "complete"
}

pub(super) fn new_discovered_skill(
    plugin: &str,
    folder: &Path,
    source: &str,
    version: &str,
    enabled: bool,
    client: &str,
    explicit_hint: bool,
) -> DiscoveredSkill {
    let identity = get_skill_identity(&folder.join("SKILL.md"), 4096);
    let leaf = folder
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let name = if identity.name.trim().is_empty() {
        leaf.clone()
    } else {
        identity.name
    };
    let mut explicit = explicit_hint || (client != "codex" && identity.explicit);
    let yaml = folder.join("agents").join("openai.yaml");
    if client == "codex"
        && !explicit
        && test_discovery_contained_path(&yaml, folder)
        && let Ok(bytes) = read_regular_single_link(&yaml, DISCOVERY_MAX_JSON_BYTES)
        && let Ok(text) = std::str::from_utf8(&bytes)
        && Regex::new(r"(?im)^[ \t]*allow_implicit_invocation[ \t]*:[ \t]*false\b")
            .is_ok_and(|r| r.is_match(text))
    {
        explicit = true;
    }
    let invocation = if client == "codex" || plugin.trim().is_empty() {
        name.clone()
    } else {
        let dashed = Regex::new(r"\s+")
            .map(|r| r.replace_all(&name, "-").into_owned())
            .unwrap_or_else(|_| name.clone());
        format!("{plugin}:{dashed}")
    };
    DiscoveredSkill {
        plugin: plugin.to_owned(),
        leaf,
        name,
        description: identity.description,
        path: folder.to_string_lossy().into_owned(),
        source: source.to_owned(),
        version: version.to_owned(),
        status: if enabled { "enabled" } else { "disabled" }.to_owned(),
        explicit: if explicit { "1" } else { "0" }.to_owned(),
        invocation,
        installation_key: String::new(),
        definition_hash: String::new(),
        reference_state: String::new(),
        source_identity: String::new(),
    }
}

pub(super) fn add_discovered_skill(result: &mut SkillIndex, skill: DiscoveredSkill) {
    if result.plugin.len() >= DISCOVERY_MAX_SKILLS {
        push_unique_partial(&mut result.partial, "skill ceiling reached");
        return;
    }
    result.plugin.push(skill);
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/skills_discovery.rs"]
mod coverage_skills_discovery;

#[cfg(test)]
mod symlink_hash_tests {
    use super::*;

    #[cfg(unix)]
    fn symlink_file(target: &Path, link: &Path) -> std::io::Result<()> {
        std::os::unix::fs::symlink(target, link)
    }

    #[cfg(windows)]
    fn symlink_file(target: &Path, link: &Path) -> std::io::Result<()> {
        std::os::windows::fs::symlink_file(target, link)
    }

    #[test]
    fn skill_hash_allows_internal_symlink_and_rejects_escape() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let plugin_root = tmp.path().join("plugin-root");
        let skill_dir = plugin_root.join("skills").join("demo");
        let outside_dir = tmp.path().join("outside");
        fs::create_dir_all(&skill_dir).expect("mkdir skill");
        fs::create_dir_all(&outside_dir).expect("mkdir outside");

        let real_skill = plugin_root.join("SKILL.md");
        let content = b"---\nname: demo\ndescription: test\n---\nhello\n";
        fs::write(&real_skill, content).expect("write root SKILL.md");
        let outside_skill = outside_dir.join("SKILL.md");
        fs::write(&outside_skill, b"outside secret").expect("write outside SKILL.md");

        let internal_link = skill_dir.join("SKILL.md");
        let rel_target = if cfg!(windows) {
            Path::new(r"..\..\SKILL.md")
        } else {
            Path::new("../../SKILL.md")
        };
        if symlink_file(rel_target, &internal_link).is_err() {
            // Unprivileged Windows host without Developer Mode cannot create symlinks.
            return;
        }
        let bnd_canon = fs::canonicalize(&plugin_root).expect("canon root");
        let target_canon = fs::canonicalize(&internal_link).expect("canon internal link");
        let bnd_raw = bnd_canon.to_string_lossy();
        let target_raw = target_canon.to_string_lossy();
        let bnd_str = bnd_raw.strip_prefix(r"\\?\").unwrap_or(&bnd_raw);
        let target_str = target_raw.strip_prefix(r"\\?\").unwrap_or(&target_raw);
        assert!(
            is_path_inside(target_str, bnd_str),
            "target={target_str} not inside root={bnd_str}"
        );
        assert_eq!(
            read_regular_single_link(&target_canon, MAX_SKILL_HASH_BYTES).expect("read target"),
            content
        );
        assert_eq!(
            get_discovery_skill_hash_within(&skill_dir, Some(&plugin_root)),
            sha256_hex(content)
        );
        assert!(get_discovery_skill_hash(&skill_dir).is_empty());
        assert_eq!(
            infer_plugin_root_for_skill(&skill_dir),
            Some(plugin_root.as_path())
        );

        let escape_dir = plugin_root.join("skills").join("escape");
        fs::create_dir_all(&escape_dir).expect("mkdir escape");
        let escape_link = escape_dir.join("SKILL.md");
        symlink_file(&outside_skill, &escape_link).expect("symlink escape");
        assert!(get_discovery_skill_hash_within(&escape_dir, Some(&plugin_root)).is_empty());
    }
}
