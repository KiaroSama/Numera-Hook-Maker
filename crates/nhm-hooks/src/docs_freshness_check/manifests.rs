//! Skill manifest parity & config helpers (`hooks/Docs-Freshness-Check/_skillmanifests.ps1`).

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::Value;

static RE_TAG_FLAG_NO_CREATE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^(--(?:list|verify|delete|help|contains|no-contains|merged|no-merged|points-at|sort|format|column|no-column)(?:=|$)|-[ldvh])").ok()
});
static RE_TAG_COMBINED_VALUE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^-[asfin]*[mFu]$").ok());

/// Evaluates `Get-BoolConfig` against a `.env` map.
pub fn get_bool_config(config: &HashMap<String, String>, key: &str, default: bool) -> bool {
    config.get(key).map_or(default, |v| v == "true")
}

/// Evaluates `Get-IntConfig` against a `.env` map.
pub fn get_int_config(config: &HashMap<String, String>, key: &str, default: i64) -> i64 {
    config
        .get(key)
        .and_then(|v| v.trim().parse::<i64>().ok())
        .unwrap_or(default)
}

/// Port of `Get-SkillManifestDetails` (`hooks/Docs-Freshness-Check/_skillmanifests.ps1:2`).
pub fn get_skill_manifest_details(root: &Path) -> Option<Vec<String>> {
    if !root.join("SKILL.md").is_file() {
        let skills_dir = root.join("skills");
        if !skills_dir.is_dir() {
            return None;
        }
        let found = fs::read_dir(&skills_dir)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| e.path().is_dir() && e.path().join("SKILL.md").is_file());
        if !found {
            return None;
        }
    }

    let required = [
        ".claude-plugin/plugin.json",
        ".claude-plugin/marketplace.json",
        ".cursor-plugin/plugin.json",
        ".codex-plugin/plugin.json",
        ".antigravity-plugin/plugin.json",
        ".agents/plugins/marketplace.json",
    ];
    let mut problems = Vec::new();
    let mut versions = Vec::new();

    for relative in required
        .iter()
        .copied()
        .chain(std::iter::once("package.json"))
    {
        let path = root.join(relative);
        if !path.is_file() {
            if relative != "package.json" {
                problems.push(format!("{relative} missing"));
            }
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            problems.push(format!("{relative} invalid JSON"));
            continue;
        };
        let trimmed = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
        if !trimmed.trim_start().starts_with('{') {
            problems.push(format!("{relative} invalid JSON"));
            continue;
        }
        let Ok(manifest) = serde_json::from_str::<Value>(trimmed) else {
            problems.push(format!("{relative} invalid JSON"));
            continue;
        };

        let mut fields = vec![("version".to_owned(), manifest.get("version"))];
        if relative.ends_with("/marketplace.json")
            && let Some(plugins) = manifest.get("plugins").and_then(Value::as_array)
        {
            for (i, plugin) in plugins.iter().enumerate() {
                if let Some(v) = plugin.get("version") {
                    fields.push((format!("plugins[{i}].version"), Some(v)));
                }
            }
        }
        let mut has_version = false;
        for (field, val_opt) in fields {
            match val_opt {
                Some(Value::String(v)) if !v.trim().is_empty() => {
                    versions.push((format!("{relative}:{field}"), v.clone()));
                    has_version = true;
                }
                Some(v) if !v.is_null() => {
                    problems.push(format!("{relative}:{field} invalid version"));
                }
                _ => {}
            }
        }
        if !has_version {
            problems.push(format!("{relative} missing version"));
        }
        if relative.ends_with("/marketplace.json")
            && let Some(mv) = manifest.get("metadata").and_then(|m| m.get("version"))
        {
            match mv {
                Value::String(v) if !v.trim().is_empty() => {
                    versions.push((format!("{relative}:metadata.version"), v.clone()));
                }
                v if !v.is_null() => {
                    problems.push(format!("{relative}:metadata.version invalid version"));
                }
                _ => {}
            }
        }
    }

    let cargo_path = root.join("Cargo.toml");
    if cargo_path.is_file() {
        match fs::read_to_string(&cargo_path) {
            Ok(toml_text) => {
                if let Some(ver) = extract_cargo_package_version(&toml_text) {
                    versions.push(("Cargo.toml:[package].version".to_owned(), ver));
                } else if has_cargo_package_section(&toml_text)
                    || !has_cargo_workspace_section(&toml_text)
                {
                    problems.push("Cargo.toml missing [package] version".to_owned());
                }
            }
            Err(_) => problems.push("Cargo.toml unreadable".to_owned()),
        }
    }

    let unique: BTreeSet<&str> = versions.iter().map(|(_, v)| v.as_str()).collect();
    if unique.len() > 1 {
        let details: Vec<String> = versions.iter().map(|(k, v)| format!("{k}={v}")).collect();
        problems.push(format!("Version mismatch: {}", details.join(", ")));
    }
    Some(problems)
}

fn extract_cargo_package_version(toml_text: &str) -> Option<String> {
    let mut in_pkg = false;
    for raw in toml_text.lines() {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            let header = trimmed.split('#').next().unwrap_or(trimmed).trim();
            in_pkg = header == "[package]" || header == "[workspace.package]";
            continue;
        }
        if in_pkg
            && let Some((k, rest)) = trimmed.split_once('=')
            && k.trim() == "version"
        {
            let v = rest.trim();
            if let Some(inner) = v.strip_prefix('"').and_then(|s| s.split('"').next())
                && !inner.trim().is_empty()
            {
                return Some(inner.to_owned());
            }
            if let Some(inner) = v.strip_prefix('\'').and_then(|s| s.split('\'').next())
                && !inner.trim().is_empty()
            {
                return Some(inner.to_owned());
            }
        }
    }
    None
}

fn has_cargo_package_section(toml_text: &str) -> bool {
    toml_text.lines().any(|l| {
        let h = l.trim().split('#').next().unwrap_or("").trim();
        h == "[package]" || h == "[workspace.package]"
    })
}

fn has_cargo_workspace_section(toml_text: &str) -> bool {
    toml_text
        .lines()
        .any(|l| l.trim().split('#').next().unwrap_or("").trim() == "[workspace]")
}

/// Port of `Test-GitTagCreation` (`hooks/Docs-Freshness-Check/_skillmanifests.ps1:76`).
pub fn test_git_tag_creation(arguments: &[String]) -> bool {
    let mut options = true;
    let mut has_name = false;
    let mut i = 0usize;
    while i < arguments.len() {
        let arg = &arguments[i];
        if options && arg == "--" {
            options = false;
            i += 1;
            continue;
        }
        if !options || !arg.starts_with('-') {
            has_name = true;
            i += 1;
            continue;
        }
        if RE_TAG_FLAG_NO_CREATE
            .as_ref()
            .is_some_and(|re| re.is_match(arg))
        {
            return false;
        }
        if matches!(
            arg.as_str(),
            "-m" | "-F" | "-u" | "--message" | "--file" | "--local-user" | "--trailer"
        ) || RE_TAG_COMBINED_VALUE
            .as_ref()
            .is_some_and(|re| re.is_match(arg))
        {
            i += 2;
            continue;
        }
        i += 1;
    }
    has_name
}
