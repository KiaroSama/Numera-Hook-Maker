//! Client settings JSON mutation, ownership checks, backups, and `.env` preservation.

use crate::capability::{CLIENT_IDS, DEFAULT_HOOK_TIMEOUT_SECONDS, get_client_capability};
use crate::catalog::{expected_matcher, find_catalog_entry};
use crate::path_canonical::trim_trailing_dir_sep;
use chrono::Utc;
use nhm_core::json_io::acquire_file_lock;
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

pub(crate) fn registration_command(
    binary: &str,
    hook: &str,
    client: &str,
    profile: &str,
    config: &str,
    record_id: &str,
) -> String {
    let mut cmd = build_hook_command_with_profile(binary, hook, client, profile);
    if find_catalog_entry(hook).is_some_and(|entry| entry.is_sync_engine) && !config.is_empty() {
        cmd.push_str(&format!(" --config-path \"{}\"", config.replace('\\', "/")));
    }
    if !record_id.is_empty() {
        cmd.push_str(&format!(" --record-id {record_id}"));
    }
    cmd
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
            .get_or_init(|| Regex::new(r#"(?i)\s--?profile\s+(?:"([^"]+)"|([^\s"]+))"#).ok())
            .as_ref()
            .and_then(|p| p.captures(trimmed))
            .and_then(|c| c.get(1).or_else(|| c.get(2)))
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
            .get_or_init(|| Regex::new(r#"(?i)\s--?profile\s+(?:"([^"]+)"|([^\s"]+))"#).ok())
            .as_ref()
            .and_then(|p| p.captures(trimmed))
            .and_then(|c| c.get(1).or_else(|| c.get(2)))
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
    pub config_path: &'a str,
    pub record_id: &'a str,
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
    // Keep the snapshot, backup, and publication in one settings transaction.
    let lock = acquire_file_lock(settings_path, 2000)?;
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

    let cmd = registration_command(
        binary_path,
        friendly_name,
        client_id,
        profile_id,
        spec.config_path,
        spec.record_id,
    );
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

    lock.write_json_atomic(Value::Object(doc))?;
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
    if !legacy_env.is_file()
        || new_env.symlink_metadata().is_ok()
        || crate::path_canonical::path_has_reparse_component(&legacy_env)
        || crate::path_canonical::path_has_reparse_component(&new_dir)
    {
        return;
    }
    // A concurrent install or user edit must never be overwritten.
    if fs::create_dir_all(&new_dir).is_ok()
        && let Ok(bytes) = fs::read(legacy_env)
        && let Ok(mut file) = tempfile::NamedTempFile::new_in(&new_dir)
    {
        use std::io::Write;
        if file.write_all(&bytes).is_ok() {
            let _ = file.persist_noclobber(new_env);
        }
    }
}

/// Copy settings for known hooks without removing files from either runtime root.
pub fn migrate_project_legacy_hook_env(project_root: &Path) {
    for client_id in ["claude", "codex"] {
        let Ok(cap) = get_client_capability(client_id) else {
            continue;
        };
        let legacy_root = project_root.join(cap.legacy_runtime_relative_root);
        let Ok(entries) = fs::read_dir(legacy_root) else {
            continue;
        };
        for entry in entries.flatten() {
            if entry.file_type().is_ok_and(|kind| kind.is_dir())
                && let Some(hook_name) = entry.file_name().to_str()
                && find_catalog_entry(hook_name).is_some()
            {
                migrate_legacy_user_env(project_root, client_id, hook_name);
            }
        }
    }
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
    fn concurrent_registrations_preserve_distinct_hooks_and_existing_settings() {
        let temp = tempfile::tempdir().unwrap();
        let settings_path = &temp.path().join("settings.json");
        fs::write(settings_path, r#"{"editor":"preserve-me"}"#).unwrap();
        let events = &["Stop".to_owned()];
        let ready = &std::sync::Barrier::new(4);
        std::thread::scope(|scope| {
            for name in [
                "Rules-Check",
                "Secrets-Check",
                "Utf8-Encoding-Check",
                "CIStatus-Check",
            ] {
                scope.spawn(move || {
                    ready.wait();
                    upsert_client_settings_registration(&SettingsRegistrationSpec {
                        settings_path,
                        client_id: "claude",
                        friendly_name: name,
                        source_name: name,
                        profile_id: "",
                        config_path: "",
                        record_id: "",
                        events,
                        binary_path: "nhm",
                        timeout: 90,
                        backup_stamp: "concurrent-fixture",
                    })
                    .unwrap();
                });
            }
        });
        let saved = read_or_create_settings_object(settings_path).unwrap();
        assert_eq!(saved["editor"], "preserve-me");
        let groups = saved["hooks"]["Stop"].as_array().unwrap();
        let handlers: Vec<_> = groups
            .iter()
            .flat_map(|group| group["hooks"].as_array().unwrap())
            .collect();
        assert_eq!(handlers.len(), 4);
        for name in [
            "Rules-Check",
            "Secrets-Check",
            "Utf8-Encoding-Check",
            "CIStatus-Check",
        ] {
            assert_eq!(
                handlers
                    .iter()
                    .filter(|handler| handler["command"].as_str().unwrap().contains(name))
                    .count(),
                1
            );
        }
    }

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
    fn migrates_env_without_removing_legacy_runtime_files() {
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

        migrate_project_legacy_hook_env(root);
        assert_eq!(
            fs::read(legacy_root.join("_hooklib.ps1")).unwrap(),
            b"# lib\n"
        );
        assert_eq!(
            fs::read(legacy_hook.join("Secrets-Check.ps1")).unwrap(),
            b"# hook\n"
        );
        assert_eq!(fs::read(legacy_hook.join("Helper.cs")).unwrap(), b"// cs\n");
        assert_eq!(
            fs::read(legacy_hook.join(".env")).unwrap(),
            b"API_KEY=keep\n"
        );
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
