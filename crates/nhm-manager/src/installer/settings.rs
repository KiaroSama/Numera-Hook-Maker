//! Client settings JSON mutation, ownership checks, backups, and `.env` preservation.

use crate::capability::{CLIENT_IDS, DEFAULT_HOOK_TIMEOUT_SECONDS, get_client_capability};
use crate::catalog::{expected_matcher, find_catalog_entry};
use crate::path_canonical::trim_trailing_dir_sep;
use chrono::Utc;
use nhm_core::json_io::write_json_file_atomic;
use regex::Regex;
use serde_json::{Map, Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

/// Resolves the active `Numera Hook Maker` binary path with forward slashes for JSON portability.
pub fn resolve_binary_command_path(tool_root: Option<&Path>) -> String {
    if let Some(root) = tool_root {
        #[cfg(windows)]
        let candidate = root.join("bin").join("Numera Hook Maker.exe");
        #[cfg(not(windows))]
        let candidate = root.join("bin").join("Numera Hook Maker");
        if candidate.is_file() {
            return trim_trailing_dir_sep(&candidate.to_string_lossy()).replace('\\', "/");
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && exe.is_file()
    {
        return trim_trailing_dir_sep(&exe.to_string_lossy()).replace('\\', "/");
    }
    #[cfg(windows)]
    {
        "Numera Hook Maker.exe".to_owned()
    }
    #[cfg(not(windows))]
    {
        "Numera Hook Maker".to_owned()
    }
}

/// Formats canonical single-binary hook command for a client settings file.
pub fn build_hook_command(binary_path: &str, hook_name: &str, client_id: &str) -> String {
    build_hook_command_with_profile(binary_path, hook_name, client_id, "")
}

/// Formats canonical single-binary hook command, appending `--profile` for sync-engine hooks.
pub fn build_hook_command_with_profile(
    binary_path: &str,
    hook_name: &str,
    client_id: &str,
    profile_id: &str,
) -> String {
    let exe = binary_path.replace('\\', "/");
    if profile_id.trim().is_empty() {
        format!("\"{exe}\" hook {hook_name} --client {client_id}")
    } else {
        format!("\"{exe}\" hook {hook_name} --client {client_id} --profile \"{profile_id}\"")
    }
}

/// Formats statusMessage displayed by Codex / Claude registrations.
pub fn build_status_message(hook_name: &str, profile: &str) -> String {
    if find_catalog_entry(hook_name).is_some_and(|e| e.is_sync_engine) {
        if profile.trim().is_empty() {
            "Checking configured project sync hooks".to_owned()
        } else {
            format!("Checking sync profile: {profile}")
        }
    } else {
        format!("Running hook: {hook_name}")
    }
}

/// Extracts hook name & profile if a command belongs to NHM or legacy Hook Maker.
pub fn parse_nhm_command(cmd: &str) -> Option<(String, String)> {
    static BIN_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static LEGACY_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static PROFILE_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let trimmed = cmd.trim();
    if trimmed.is_empty() {
        return None;
    }

    if let Some(re) = BIN_RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:numera[ -]hook[ -]maker(?:\.exe)?)["']?\s+hook\s+([^\s"']+)"#).ok()
    }) && let Some(caps) = re.captures(trimmed)
    {
        let hook = caps.get(1)?.as_str().to_owned();
        let profile = PROFILE_RE
            .get_or_init(|| Regex::new(r#"(?i)--?profile\s+"?([^"\s]+)"?"#).ok())
            .as_ref()
            .and_then(|p| p.captures(trimmed))
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_owned())
            .unwrap_or_default();
        return Some((hook, profile));
    }

    if let Some(re) = LEGACY_RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:Hook[- ]?Maker|Numera-Hook-Maker)[\\/]+([^\\/"']+)[\\/]+([^\\/"']+\.ps1)"#,
        )
        .ok()
    }) && let Some(caps) = re.captures(trimmed)
    {
        let leaf = caps.get(2)?.as_str();
        let hook = leaf.strip_suffix(".ps1").unwrap_or(leaf).to_owned();
        let profile = PROFILE_RE
            .get_or_init(|| Regex::new(r#"(?i)--?profile\s+"?([^"\s]+)"?"#).ok())
            .as_ref()
            .and_then(|p| p.captures(trimmed))
            .and_then(|c| c.get(1))
            .map(|m| m.as_str().to_owned())
            .unwrap_or_default();
        return Some((hook, profile));
    }
    None
}

pub fn handler_belongs_to_install(
    handler: &Value,
    friendly_name: &str,
    source_name: &str,
    profile_id: &str,
) -> bool {
    let Some(obj) = handler.as_object() else {
        return false;
    };
    for field in ["command", "commandWindows", "command_windows"] {
        let Some(cmd) = obj.get(field).and_then(Value::as_str) else {
            continue;
        };
        let Some((parsed_hook, parsed_profile)) = parse_nhm_command(cmd) else {
            continue;
        };
        let matches_name = parsed_hook.eq_ignore_ascii_case(friendly_name)
            || (!source_name.is_empty() && parsed_hook.eq_ignore_ascii_case(source_name));
        if matches_name && parsed_profile.eq_ignore_ascii_case(profile_id) {
            return true;
        }
    }
    false
}

pub fn read_or_create_settings_object(path: &Path) -> Result<Map<String, Value>, String> {
    if !path.is_file() {
        return Ok(Map::new());
    }
    let raw =
        fs::read_to_string(path).map_err(|e| format!("Failed reading {}: {e}", path.display()))?;
    let cleaned = raw.trim_start_matches('\u{feff}');
    if cleaned.trim().is_empty() {
        return Ok(Map::new());
    }
    let val: Value = serde_json::from_str(cleaned)
        .map_err(|e| format!("Invalid JSON in {}: {e}", path.display()))?;
    val.as_object()
        .cloned()
        .ok_or_else(|| format!("Root of {} is not a JSON object", path.display()))
}

pub fn backup_settings_file(path: &Path, backup_stamp: &str) -> Result<Option<PathBuf>, String> {
    if !path.is_file() {
        return Ok(None);
    }
    let parent = path.parent().ok_or("Settings path missing parent")?;
    let file_name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("Settings path missing filename")?;
    let stamp = if backup_stamp.trim().is_empty() {
        Utc::now().format("%Y%m%d%H%M%S").to_string()
    } else {
        backup_stamp.trim().to_owned()
    };

    // Preserve a per-batch backup once instead of creating redundant snapshots.
    let primary = parent.join(format!("{file_name}.bak-{stamp}"));
    if primary.is_file() {
        return Ok(Some(primary));
    }
    fs::copy(path, &primary).map_err(|e| format!("Backup failed for {}: {e}", path.display()))?;
    prune_superseded_backups(parent, file_name, 5);
    Ok(Some(primary))
}

fn prune_superseded_backups(parent: &Path, file_name: &str, keep: usize) {
    let prefix = format!("{file_name}.bak-");
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };
    let mut baks: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.file_name()
                    .and_then(|n| n.to_str())
                    .is_some_and(|n| n.starts_with(&prefix))
        })
        .collect();
    baks.sort();
    if baks.len() > keep {
        let drop_n = baks.len() - keep;
        for old in &baks[..drop_n] {
            let _ = fs::remove_file(old);
        }
    }
}

pub struct SettingsRegistrationSpec<'a> {
    pub settings_path: &'a Path,
    pub client_id: &'a str,
    pub friendly_name: &'a str,
    pub source_name: &'a str,
    pub profile_id: &'a str,
    pub events: &'a [String],
    pub binary_path: &'a str,
    pub timeout: u64,
    pub backup_stamp: &'a str,
}

pub fn upsert_client_settings_registration(
    spec: &SettingsRegistrationSpec<'_>,
) -> Result<(), String> {
    let settings_path = spec.settings_path;
    let client_id = spec.client_id;
    let friendly_name = spec.friendly_name;
    let source_name = spec.source_name;
    let profile_id = spec.profile_id;
    let events = spec.events;
    let binary_path = spec.binary_path;
    let timeout = spec.timeout;
    let backup_stamp = spec.backup_stamp;
    if let Some(parent) = settings_path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let _ = backup_settings_file(settings_path, backup_stamp)?;
    let mut doc = read_or_create_settings_object(settings_path)?;
    let hooks_val = doc
        .entry("hooks".to_owned())
        .or_insert_with(|| Value::Object(Map::new()));
    if !hooks_val.is_object() {
        *hooks_val = Value::Object(Map::new());
    }
    let Some(hooks_obj) = hooks_val.as_object_mut() else {
        return Err("Invalid hooks object".to_owned());
    };

    // Prune stale registrations across all events for this hook+profile.
    let existing_events: Vec<String> = hooks_obj.keys().cloned().collect();
    for ev in existing_events {
        prune_event_handlers(hooks_obj, &ev, friendly_name, source_name, profile_id);
    }

    let cmd = build_hook_command_with_profile(binary_path, friendly_name, client_id, profile_id);
    let status = build_status_message(friendly_name, profile_id);
    let handler = if client_id == "codex" {
        json!({
            "type": "command",
            "command": cmd,
            "commandWindows": cmd,
            "timeout": timeout,
            "statusMessage": status,
        })
    } else {
        json!({
            "type": "command",
            "command": cmd,
            "timeout": timeout,
        })
    };

    for ev in events {
        let matcher = expected_matcher(ev, client_id, friendly_name);
        let group = if matcher.is_empty() {
            json!({ "hooks": [handler.clone()] })
        } else {
            json!({ "matcher": matcher, "hooks": [handler.clone()] })
        };
        let arr = hooks_obj
            .entry(ev.clone())
            .or_insert_with(|| Value::Array(Vec::new()));
        if !arr.is_array() {
            *arr = Value::Array(Vec::new());
        }
        if let Some(vec) = arr.as_array_mut() {
            vec.push(group);
        }
    }

    write_json_file_atomic(
        Value::Object(doc),
        settings_path.to_string_lossy().into_owned(),
    )?;
    Ok(())
}

pub fn prune_event_handlers(
    hooks_obj: &mut Map<String, Value>,
    event_name: &str,
    friendly_name: &str,
    source_name: &str,
    profile_id: &str,
) -> usize {
    let Some(arr) = hooks_obj.get_mut(event_name).and_then(Value::as_array_mut) else {
        return 0;
    };
    let mut removed = 0usize;
    let mut kept_groups = Vec::with_capacity(arr.len());
    for mut group in arr.drain(..) {
        let Some(group_obj) = group.as_object_mut() else {
            kept_groups.push(group);
            continue;
        };
        let Some(handlers) = group_obj.get_mut("hooks").and_then(Value::as_array_mut) else {
            kept_groups.push(group);
            continue;
        };
        let mut kept_handlers = Vec::with_capacity(handlers.len());
        for h in handlers.drain(..) {
            if handler_belongs_to_install(&h, friendly_name, source_name, profile_id) {
                removed += 1;
            } else {
                kept_handlers.push(h);
            }
        }
        if !kept_handlers.is_empty() {
            *handlers = kept_handlers;
            kept_groups.push(group);
        }
    }
    if kept_groups.is_empty() {
        hooks_obj.remove(event_name);
    } else {
        *arr = kept_groups;
    }
    removed
}

/// Copies any existing user `.env` from legacy `.claude/hooks/Hook-Maker/<hook>/.env` into the
/// canonical `.claude/hooks/Numera-Hook-Maker/<hook>/.env` if the target does not already exist.
pub fn migrate_legacy_user_env(project_root: &Path, client_id: &str, hook_name: &str) {
    let Ok(cap) = get_client_capability(client_id) else {
        return;
    };
    let new_dir = project_root.join(cap.runtime_relative_root).join(hook_name);
    let legacy_dir = project_root
        .join(cap.legacy_runtime_relative_root)
        .join(hook_name);
    let new_env = new_dir.join(".env");
    let legacy_env = legacy_dir.join(".env");
    if !new_env.is_file() && legacy_env.is_file() {
        let _ = fs::create_dir_all(&new_dir);
        let _ = fs::copy(&legacy_env, &new_env);
    }
}

fn is_obsolete_legacy_file(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
        return false;
    };
    let lower = name.to_ascii_lowercase();
    if lower.contains(".bak-")
        || matches!(
            lower.as_str(),
            ".hookmaker-runtime.json" | "_ci-policy.json" | "sync-hooks.json" | "sync-projects.txt"
        )
    {
        return true;
    }
    let ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());
    matches!(ext.as_deref(), Some("ps1" | "cs" | "cmd" | "bat" | "sh"))
}

fn remove_obsolete_files_in_dir(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0usize;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_file() && is_obsolete_legacy_file(&p) && fs::remove_file(&p).is_ok() {
            removed += 1;
        }
    }
    removed
}

fn remove_duplicate_migrated_env(project_root: &Path, client_id: &str, hook_name: &str) -> usize {
    let Ok(cap) = get_client_capability(client_id) else {
        return 0;
    };
    let new_env = project_root
        .join(cap.runtime_relative_root)
        .join(hook_name)
        .join(".env");
    let legacy_env = project_root
        .join(cap.legacy_runtime_relative_root)
        .join(hook_name)
        .join(".env");
    if new_env.is_file()
        && legacy_env.is_file()
        && let (Ok(new_bytes), Ok(old_bytes)) = (fs::read(&new_env), fs::read(&legacy_env))
        && new_bytes == old_bytes
        && fs::remove_file(&legacy_env).is_ok()
    {
        return 1;
    }
    0
}

fn remove_dir_if_empty(dir: &Path) {
    if let Ok(mut entries) = fs::read_dir(dir)
        && entries.next().is_none()
    {
        let _ = fs::remove_dir(dir);
    }
}

/// Removes obsolete legacy script and runtime metadata files for one installed hook after
/// migrating any user `.env` (and removing the byte-identical legacy `.env` duplicate so
/// empty `Hook-Maker/` folders disappear completely), without touching custom hooks.
pub fn cleanup_legacy_hook_scripts(project_root: &Path, client_id: &str, hook_name: &str) -> usize {
    let Ok(cap) = get_client_capability(client_id) else {
        return 0;
    };
    migrate_legacy_user_env(project_root, client_id, hook_name);

    let legacy_root = project_root.join(cap.legacy_runtime_relative_root);
    let runtime_root = project_root.join(cap.runtime_relative_root);
    let mut removed = 0usize;

    for base in [&legacy_root, &runtime_root] {
        if !base.is_dir() {
            continue;
        }
        removed += remove_obsolete_files_in_dir(base);
        let hook_dir = base.join(hook_name);
        if hook_dir.is_dir() {
            removed += cleanup_managed_runtime_root(&hook_dir, false);
            if base == &legacy_root {
                removed += remove_duplicate_migrated_env(project_root, client_id, hook_name);
            }
            remove_dir_if_empty(&hook_dir);
        }
        remove_dir_if_empty(base);
    }
    removed
}

/// Sweeps legacy `Hook-Maker/` and `Numera-Hook-Maker/` runtime directories across
/// Claude and Codex for a project root, migrating `.env` files first and strictly limiting
/// deletion to built-in `HOOK_CATALOG` subdirectories plus top-level legacy helpers so
/// empty `Hook-Maker/` folders disappear cleanly while custom hooks are never touched.
pub fn cleanup_project_legacy_hook_dirs(project_root: &Path) -> usize {
    let mut removed = 0usize;
    for client_id in ["claude", "codex"] {
        let Ok(cap) = get_client_capability(client_id) else {
            continue;
        };
        let legacy_root = project_root.join(cap.legacy_runtime_relative_root);
        let runtime_root = project_root.join(cap.runtime_relative_root);

        if legacy_root.is_dir() {
            if let Ok(entries) = fs::read_dir(&legacy_root) {
                for entry in entries.flatten() {
                    let sub = entry.path();
                    if sub.is_dir()
                        && let Some(hook_name) = sub.file_name().and_then(|s| s.to_str())
                        && find_catalog_entry(hook_name).is_some()
                    {
                        migrate_legacy_user_env(project_root, client_id, hook_name);
                        removed +=
                            remove_duplicate_migrated_env(project_root, client_id, hook_name);
                    }
                }
            }
            removed += cleanup_managed_runtime_root(&legacy_root, true);
        }
        if runtime_root.is_dir() {
            removed += cleanup_managed_runtime_root(&runtime_root, true);
        }
    }
    removed
}

fn cleanup_managed_runtime_root(root: &Path, is_root: bool) -> usize {
    let mut removed = remove_obsolete_files_in_dir(root);
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let sub = entry.path();
            if sub.is_dir() {
                if is_root
                    && let Some(dir_name) = sub.file_name().and_then(|s| s.to_str())
                    && find_catalog_entry(dir_name).is_none()
                {
                    continue;
                }
                removed += cleanup_managed_runtime_root(&sub, false);
                remove_dir_if_empty(&sub);
            }
        }
    }
    remove_dir_if_empty(root);
    removed
}

/// Returns true when any client capability has at least one active Claude hook registered.
pub fn project_has_active_claude_hooks(project_root: &Path) -> bool {
    let local = project_root.join(".claude").join("settings.local.json");
    let shared = project_root.join(".claude").join("settings.json");
    for path in [local, shared] {
        if settings_file_has_active_hooks(&path) {
            return true;
        }
    }
    false
}

/// Returns true when a standalone Antigravity or OpenCode manifest has active hooks.
pub fn project_has_active_client_hooks(project_root: &Path, client_id: &str) -> bool {
    let path = if client_id.eq_ignore_ascii_case("antigravity") {
        project_root.join(".agents").join("numera-hooks.json")
    } else if client_id.eq_ignore_ascii_case("opencode") {
        project_root.join(".opencode").join("numera-hooks.json")
    } else {
        return false;
    };
    settings_file_has_active_hooks(&path)
}

fn settings_file_has_active_hooks(path: &Path) -> bool {
    if let Ok(doc) = read_or_create_settings_object(path) {
        if doc.get("disableAllHooks").and_then(Value::as_bool) == Some(true) {
            return false;
        }
        if let Some(hooks) = doc.get("hooks").and_then(Value::as_object)
            && hooks
                .values()
                .any(|arr| arr.as_array().is_some_and(|a| !a.is_empty()))
        {
            return true;
        }
    }
    false
}

/// Resolves default client runtime root for a managed record.
pub fn client_runtime_root(scope: &str, project_root: &str, client_id: &str) -> Option<String> {
    let cap = get_client_capability(client_id).ok()?;
    let base = if scope.eq_ignore_ascii_case("project") {
        PathBuf::from(project_root)
    } else {
        dirs::home_dir()?
    };
    Some(trim_trailing_dir_sep(
        &base.join(cap.runtime_relative_root).to_string_lossy(),
    ))
}

pub fn normalize_client_ids(clients: &[String]) -> Result<Vec<String>, String> {
    let mut out = Vec::new();
    for c in clients {
        let id = c.trim().to_ascii_lowercase();
        if !CLIENT_IDS.contains(&id.as_str()) {
            return Err(format!("Unsupported client '{c}'"));
        }
        if !out.contains(&id) {
            out.push(id);
        }
    }
    if out.is_empty() {
        return Ok(vec!["claude".to_owned(), "codex".to_owned()]);
    }
    Ok(out)
}

pub fn canonical_timeout_or_default(timeout: Option<u64>) -> u64 {
    timeout
        .filter(|&t| t > 0)
        .unwrap_or(DEFAULT_HOOK_TIMEOUT_SECONDS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recognizes_both_nhm_binary_and_legacy_ps1_commands() {
        assert_eq!(
            parse_nhm_command(
                "\"G:/bin/Numera Hook Maker.exe\" hook Secrets-Check --client claude"
            ),
            Some(("Secrets-Check".to_owned(), String::new()))
        );
        assert_eq!(
            parse_nhm_command(
                r#"pwsh -NoProfile -File "G:\Repo\.claude\hooks\Hook-Maker\Secrets-Check\Secrets-Check.ps1""#
            ),
            Some(("Secrets-Check".to_owned(), String::new()))
        );
        assert_eq!(
            parse_nhm_command(
                r#"powershell -File "G:\Repo\.claude\hooks\Hook-Maker\Sync\Sync.ps1" -Profile "main""#
            ),
            Some(("Sync".to_owned(), "main".to_owned()))
        );
    }

    #[test]
    fn builds_portable_binary_hook_command() {
        let cmd = build_hook_command(r"G:\bin\Numera Hook Maker.exe", "Secrets-Check", "claude");
        assert_eq!(
            cmd,
            "\"G:/bin/Numera Hook Maker.exe\" hook Secrets-Check --client claude"
        );
    }

    #[test]
    fn cleans_legacy_ps1_and_cs_while_preserving_env_and_custom_sibling_hooks() {
        let tmp = tempfile::TempDir::new().expect("temp dir");
        let root = tmp.path();
        let legacy_hook = root
            .join(".claude")
            .join("hooks")
            .join("Hook-Maker")
            .join("Secrets-Check");
        let legacy_root = legacy_hook.parent().expect("parent");
        let custom_hook = root.join(".claude").join("hooks").join("Custom-Hook");
        let custom_in_hm = legacy_root.join("Custom-Project-Hook");

        fs::create_dir_all(&legacy_hook).expect("mkdir legacy");
        fs::create_dir_all(&custom_hook).expect("mkdir custom");
        fs::create_dir_all(&custom_in_hm).expect("mkdir custom in hm");
        fs::write(legacy_root.join("_hooklib.ps1"), "# lib\n").expect("lib");
        fs::write(legacy_hook.join("Secrets-Check.ps1"), "# hook\n").expect("ps1");
        fs::write(legacy_hook.join("Helper.cs"), "// cs\n").expect("cs");
        fs::write(legacy_hook.join(".hookmaker-runtime.json"), "{}\n").expect("rt");
        fs::write(legacy_hook.join(".env"), "API_KEY=keep\n").expect("env");
        fs::write(custom_hook.join("Custom.ps1"), "# keep custom\n").expect("custom ps1");
        fs::write(
            custom_in_hm.join("Custom-Project-Hook.ps1"),
            "# keep custom inside Hook-Maker\n",
        )
        .expect("custom in hm");

        let removed = cleanup_project_legacy_hook_dirs(root);
        assert_eq!(removed, 5);
        assert!(!legacy_root.join("_hooklib.ps1").exists());
        assert!(!legacy_hook.exists());
        assert!(
            root.join(".claude")
                .join("hooks")
                .join("Numera-Hook-Maker")
                .join("Secrets-Check")
                .join(".env")
                .is_file()
        );
        assert!(custom_hook.join("Custom.ps1").is_file());
        assert!(custom_in_hm.join("Custom-Project-Hook.ps1").is_file());
    }
}
