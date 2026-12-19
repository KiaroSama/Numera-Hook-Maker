//! Discovered (`disc-*`) hook uninstallation respecting `removalPolicy`.

use crate::installer::bridges::{
    remove_antigravity_bridge_if_unused, remove_opencode_bridge_if_unused,
};
use crate::installer::native_git::{LEGACY_PRE_PUSH_MARKER, PRE_PUSH_MARKER};
use crate::installer::settings::{
    backup_settings_file, parse_nhm_command, project_has_active_claude_hooks,
    read_or_create_settings_object,
};
use crate::path_canonical::canonical_path_key;
use crate::registry::discovered::validate_discovered_record;
use crate::registry::storage::{
    get_install_registry_dir, read_install_registry, save_install_registry_unlocked,
    with_install_registry_lock,
};
use nhm_core::json_io::write_json_file_atomic;
use serde_json::Value;
use std::fs;
use std::path::Path;

pub fn uninstall_discovered_record(tool_root: &Path, record_id: &str) -> Result<(), String> {
    let reg = read_install_registry(tool_root);
    let record = reg
        .installs
        .iter()
        .find_map(|r| r.as_discovered().filter(|d| d.id == record_id))
        .cloned()
        .ok_or_else(|| format!("Discovered record '{record_id}' not found."))?;

    let verdict = validate_discovered_record(&record);
    if !verdict.ok {
        return Err(verdict.reason);
    }
    if record.removal_policy == "unavailable" {
        return Err(
            "Discovered record has removalPolicy=unavailable; manual removal required.".to_owned(),
        );
    }

    if matches!(record.removal_policy.as_str(), "full" | "registrationOnly") {
        for client_ev in &record.clients {
            let settings_path = Path::new(&client_ev.settings_path);
            if !settings_path.is_file() {
                continue;
            }
            let _ = backup_settings_file(settings_path, "")?;
            let mut doc = read_or_create_settings_object(settings_path)?;
            let target_keys: Vec<String> = client_ev
                .parsed_targets
                .iter()
                .map(|t| canonical_path_key(t))
                .collect();
            let mut changed = false;
            if let Some(hooks_obj) = doc.get_mut("hooks").and_then(Value::as_object_mut) {
                let evs: Vec<String> = hooks_obj.keys().cloned().collect();
                for ev in evs {
                    if let Some(arr) = hooks_obj.get_mut(&ev).and_then(Value::as_array_mut) {
                        for group in arr.iter_mut() {
                            if let Some(hs) = group.get_mut("hooks").and_then(Value::as_array_mut) {
                                let before = hs.len();
                                hs.retain(|h| {
                                    let cmd =
                                        h.get("command").and_then(Value::as_str).unwrap_or("");
                                    let matches_target = target_keys.iter().any(|k| {
                                        !k.is_empty() && canonical_path_key(cmd).contains(k)
                                    });
                                    let matches_friendly =
                                        parse_nhm_command(cmd).is_some_and(|(n, _)| {
                                            n.eq_ignore_ascii_case(&record.friendly_name)
                                        });
                                    !matches_target && !matches_friendly
                                });
                                if hs.len() != before {
                                    changed = true;
                                }
                            }
                        }
                        arr.retain(|g| {
                            g.get("hooks")
                                .and_then(Value::as_array)
                                .is_none_or(|a| !a.is_empty())
                        });
                    }
                    if hooks_obj
                        .get(&ev)
                        .and_then(Value::as_array)
                        .is_some_and(|a| a.is_empty())
                    {
                        hooks_obj.remove(&ev);
                    }
                }
            }
            if changed {
                write_json_file_atomic(
                    Value::Object(doc),
                    settings_path.to_string_lossy().into_owned(),
                )?;
            }
        }
    }

    if record.removal_policy == "full" {
        for art in &record.runtime_artifacts {
            if art.delete_eligibility == "eligible" {
                let p = Path::new(&art.path);
                if p.is_file() {
                    let _ = fs::remove_file(p);
                } else if p.is_dir() {
                    let _ = fs::remove_dir_all(p);
                }
            }
        }
    }

    if matches!(record.removal_policy.as_str(), "full" | "nativeFileOnly")
        && let Some(ref native) = record.native_git
        && native.classification == "hookMakerWrapper"
    {
        let p = Path::new(&native.hook_path);
        if p.is_file() {
            let text = fs::read_to_string(p).unwrap_or_default();
            if text.contains(PRE_PUSH_MARKER) || text.contains(LEGACY_PRE_PUSH_MARKER) {
                let _ = fs::remove_file(p);
            }
        }
    }

    if record.scope == "project" && !record.target_project_root.is_empty() {
        let proj = Path::new(&record.target_project_root);
        if !project_has_active_claude_hooks(proj) {
            let _ = remove_antigravity_bridge_if_unused(proj);
            let _ = remove_opencode_bridge_if_unused(proj);
        }
    }

    with_install_registry_lock(tool_root, || {
        let dir = get_install_registry_dir(tool_root);
        if dir.is_dir() {
            let p = dir.join(format!("{record_id}.json"));
            if p.is_file() {
                fs::remove_file(p).map_err(|e| e.to_string())?;
            }
            return Ok(());
        }
        let mut full = read_install_registry(tool_root);
        full.installs.retain(|r| r.id() != record_id);
        save_install_registry_unlocked(tool_root, &full)
    })
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/uninstaller_discovered.rs"]
mod coverage_uninstaller_discovered;
