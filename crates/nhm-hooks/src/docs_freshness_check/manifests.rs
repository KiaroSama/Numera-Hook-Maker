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

    let required_json = [
        ".claude-plugin/plugin.json",
        ".claude-plugin/marketplace.json",
        ".codex-plugin/plugin.json",
        ".cursor-plugin/plugin.json",
        ".antigravity-plugin/plugin.json",
        ".agents/plugins/marketplace.json",
        ".copilot-plugin/plugin.json",
        ".devin-plugin/plugin.json",
        ".kimi-plugin/plugin.json",
        ".muse-plugin/plugin.json",
        ".muse-plugin/marketplace.json",
        "plugin.json",
        "gemini-extension.json",
    ];
    let required_yaml = [".hermes-plugin/plugin.yaml"];
    let required_dirs = [".opencode", ".pi/extensions"];
    let optional_dir_json = [
        ".opencode/plugin.json",
        ".opencode/package.json",
        ".pi/extensions/plugin.json",
        ".pi/extensions/package.json",
    ];
    let mut problems = Vec::new();
    let mut versions = Vec::new();

    for relative in required_json
        .iter()
        .copied()
        .chain(std::iter::once("package.json"))
        .chain(optional_dir_json.iter().copied())
    {
        let path = root.join(relative);
        if !path.is_file() {
            if relative != "package.json" && !optional_dir_json.contains(&relative) {
                problems.push(format!("{relative} missing"));
            }
            continue;
        }
        check_json_manifest(&path, relative, &mut problems, &mut versions);
    }

    for relative in required_yaml {
        let path = root.join(relative);
        if !path.is_file() {
            problems.push(format!("{relative} missing"));
            continue;
        }
        match fs::read_to_string(&path) {
            Ok(yaml_text) => {
                let trimmed = yaml_text.strip_prefix('\u{FEFF}').unwrap_or(&yaml_text);
                if let Some(ver) = extract_yaml_version(trimmed) {
                    versions.push((format!("{relative}:version"), ver));
                } else {
                    problems.push(format!("{relative} missing version"));
                }
            }
            Err(_) => problems.push(format!("{relative} invalid UTF-8 YAML")),
        }
    }

    for relative in required_dirs {
        if !root.join(relative).is_dir() {
            problems.push(format!("{relative}/ missing"));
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
        problems.push(format!(
            "Version mismatch across 14-host manifests: {}",
            details.join(", ")
        ));
    }
    if !problems.is_empty() {
        problems.push(
            "Sync all 14 harness manifests in the same commit; run claude plugin validate ."
                .to_owned(),
        );
    }
    Some(problems)
}

fn check_json_manifest(
    path: &Path,
    relative: &str,
    problems: &mut Vec<String>,
    versions: &mut Vec<(String, String)>,
) {
    let Ok(raw) = fs::read_to_string(path) else {
        problems.push(format!("{relative} invalid JSON"));
        return;
    };
    let trimmed = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
    if !trimmed.trim_start().starts_with('{') {
        problems.push(format!("{relative} invalid JSON"));
        return;
    }
    let Ok(manifest) = serde_json::from_str::<Value>(trimmed) else {
        problems.push(format!("{relative} invalid JSON"));
        return;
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

fn extract_yaml_version(yaml_text: &str) -> Option<String> {
    for raw in yaml_text.lines() {
        if raw.starts_with([' ', '\t']) {
            continue;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, rest)) = trimmed.split_once(':') else {
            continue;
        };
        if key.trim() != "version" {
            continue;
        }
        let val = rest.split('#').next().unwrap_or(rest).trim();
        let unquoted = val
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .or_else(|| val.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
            .unwrap_or(val)
            .trim();
        if !unquoted.is_empty() {
            return Some(unquoted.to_owned());
        }
    }
    None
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

#[cfg(test)]
mod tests {
    use super::*;

    fn write_all_14_manifests(root: &Path, ver: &str) {
        fs::write(root.join("SKILL.md"), "---\nname: demo\n---\n").unwrap();
        let plugin_json = format!(r#"{{"name":"demo","version":"{ver}"}}"#);
        let market_json = format!(
            r#"{{"name":"demo","metadata":{{"version":"{ver}"}},"plugins":[{{"name":"demo","version":"{ver}"}}]}}"#
        );
        for rel in [
            ".claude-plugin/plugin.json",
            ".codex-plugin/plugin.json",
            ".cursor-plugin/plugin.json",
            ".antigravity-plugin/plugin.json",
            ".copilot-plugin/plugin.json",
            ".devin-plugin/plugin.json",
            ".kimi-plugin/plugin.json",
            ".muse-plugin/plugin.json",
            "plugin.json",
            "gemini-extension.json",
        ] {
            let p = root.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, &plugin_json).unwrap();
        }
        for rel in [
            ".claude-plugin/marketplace.json",
            ".agents/plugins/marketplace.json",
            ".muse-plugin/marketplace.json",
        ] {
            let p = root.join(rel);
            fs::create_dir_all(p.parent().unwrap()).unwrap();
            fs::write(p, &market_json).unwrap();
        }
        let hermes = root.join(".hermes-plugin/plugin.yaml");
        fs::create_dir_all(hermes.parent().unwrap()).unwrap();
        fs::write(hermes, format!("name: demo\nversion: \"{ver}\"\n")).unwrap();
        fs::create_dir_all(root.join(".opencode")).unwrap();
        fs::create_dir_all(root.join(".pi/extensions")).unwrap();
    }

    #[test]
    fn passes_when_all_14_harness_manifests_are_synced() {
        let dir = tempfile::tempdir().unwrap();
        write_all_14_manifests(dir.path(), "1.2.3");
        let problems = get_skill_manifest_details(dir.path()).unwrap();
        assert!(problems.is_empty(), "{problems:?}");
    }

    #[test]
    fn flags_missing_v107_manifests_and_hermes_version_mismatch() {
        let dir = tempfile::tempdir().unwrap();
        write_all_14_manifests(dir.path(), "1.2.3");
        fs::remove_file(dir.path().join(".kimi-plugin/plugin.json")).unwrap();
        fs::remove_dir(dir.path().join(".pi/extensions")).unwrap();
        fs::write(
            dir.path().join(".hermes-plugin/plugin.yaml"),
            "name: demo\nversion: '9.9.9'\n",
        )
        .unwrap();
        let problems = get_skill_manifest_details(dir.path()).unwrap();
        let joined = problems.join("\n");
        assert!(
            joined.contains(".kimi-plugin/plugin.json missing"),
            "{joined}"
        );
        assert!(joined.contains(".pi/extensions/ missing"), "{joined}");
        assert!(joined.contains("14-host manifests"), "{joined}");
        assert!(joined.contains("claude plugin validate ."), "{joined}");
    }
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/docs_manifests.rs"]
mod coverage_docs_manifests;
