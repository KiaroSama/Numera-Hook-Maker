//! Discovered (`disc-*`) hook uninstallation respecting `removalPolicy`.

use crate::installer::bridges::{
    remove_antigravity_bridge_if_unused, remove_opencode_bridge_if_unused,
};
use crate::installer::native_git::{LEGACY_PRE_PUSH_MARKER, PRE_PUSH_MARKER};
use crate::installer::settings::{
    backup_settings_file, project_has_active_claude_hooks, read_or_create_settings_object,
};
use crate::registry::discovered::validate_discovered_record;
use crate::registry::storage::{
    enter_install_lifecycle, save_install_registry_unlocked, with_install_registry_lock,
};
use crate::status::scan::{handler_fingerprint, resolve_hooks_dir};
use nhm_core::hash::sha256_hex;
use nhm_core::json_io::acquire_file_lock;
use serde_json::Value;
use std::fs;
use std::path::Path;

pub fn uninstall_discovered_record(tool_root: &Path, record_id: &str) -> Result<(), String> {
    uninstall_discovered_with_preview(tool_root, record_id, false)
}

pub fn uninstall_discovered_with_preview(
    tool_root: &Path,
    record_id: &str,
    preview: bool,
) -> Result<(), String> {
    let _guard = (!preview)
        .then(|| enter_install_lifecycle(tool_root))
        .transpose()?;
    let reg = super::checked_registry(tool_root, record_id)?;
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

    let mut artifacts = Vec::new();
    let root = Path::new(&record.target_project_root);
    if record.removal_policy == "full" {
        for art in &record.runtime_artifacts {
            if art.delete_eligibility != "eligible" {
                continue;
            }
            let p = Path::new(&art.path);
            if art.classification != "owned"
                || art.kind != "file"
                || !root.is_absolute()
                || ![".claude/hooks", ".codex/hooks"]
                    .iter()
                    .any(|dir| p.starts_with(root.join(dir)))
                || p.components().any(|c| c == std::path::Component::ParentDir)
                || !record
                    .clients
                    .iter()
                    .any(|c| c.parsed_targets.contains(&art.path))
                || art.referenced_by.iter().any(|id| id != record_id)
                || reg
                    .installs
                    .iter()
                    .filter(|r| r.id() != record_id)
                    .filter_map(|r| r.as_discovered())
                    .any(|other| {
                        other
                            .clients
                            .iter()
                            .any(|c| c.parsed_targets.contains(&art.path))
                    })
            {
                return Err("Cannot verify discovered artifact ownership.".into());
            }
            if super::checked_file(p)? {
                check_hash(p, &art.hash)?;
                artifacts.push((p, &art.hash));
            }
        }
    }
    if matches!(record.removal_policy.as_str(), "full" | "nativeFileOnly")
        && let Some(native) = &record.native_git
        && native.classification == "hookMakerWrapper"
    {
        let p = Path::new(&native.hook_path);
        if native.hook_name.ends_with(".sample")
            || p.file_name() != Some(std::ffi::OsStr::new(&native.hook_name))
            || !root.is_absolute()
            || p != resolve_hooks_dir(root).join(&native.hook_name)
        {
            return Err("Unexpected Git hook location.".into());
        }
        if super::checked_file(p)? {
            let text = fs::read_to_string(p).map_err(|e| e.to_string())?;
            if text
                .lines()
                .any(|line| matches!(line, PRE_PUSH_MARKER | LEGACY_PRE_PUSH_MARKER))
            {
                check_hash(p, &native.hook_hash)?;
                artifacts.push((p, &native.hook_hash));
            }
        }
    }
    let mut writes = Vec::new();
    if matches!(record.removal_policy.as_str(), "full" | "registrationOnly") {
        for client_ev in &record.clients {
            let settings_path = Path::new(&client_ev.settings_path);
            let canonical = crate::registry::validate::get_canonical_client_settings_path(
                &client_ev.client,
                &record.scope,
                &record.target_project_root,
            );
            if !canonical.is_some_and(|s| {
                crate::path_canonical::paths_equal_platform(&s, &client_ev.settings_path)
            }) {
                return Err("Unexpected discovered settings location.".into());
            }
            if !super::checked_file(settings_path)? {
                continue;
            }

            let lock = (!preview)
                .then(|| acquire_file_lock(settings_path, 2000))
                .transpose()?;
            let mut doc = read_or_create_settings_object(settings_path)?;
            let mut pending = client_ev.handler_fingerprints.clone();
            let expected = pending.clone();
            let mut excess = false;
            if pending.is_empty() {
                if !client_ev.parsed_targets.is_empty() {
                    return Err("Registration needs a fresh scan.".into());
                }
                continue;
            }
            if let Some(hooks) = doc.get_mut("hooks").and_then(Value::as_object_mut) {
                hooks.retain(|event, groups| {
                    let Some(groups) = groups.as_array_mut() else {
                        return true;
                    };
                    let before = groups.len();
                    groups.retain_mut(|group| {
                        let matcher = group
                            .get("matcher")
                            .and_then(Value::as_str)
                            .unwrap_or("")
                            .to_owned();
                        let Some(handlers) = group.get_mut("hooks").and_then(Value::as_array_mut)
                        else {
                            return true;
                        };
                        let len = handlers.len();
                        handlers.retain(|h| {
                            let fingerprint = handler_fingerprint(event, &matcher, h);
                            if let Some(i) = pending.iter().position(|fp| *fp == fingerprint) {
                                pending.swap_remove(i);
                                false
                            } else {
                                excess |= expected.contains(&fingerprint);
                                true
                            }
                        });
                        len == 0 || !handlers.is_empty()
                    });
                    before == 0 || !groups.is_empty()
                });
            }
            if !pending.is_empty() || excess {
                return Err("Registration changed since discovery. Scan again.".into());
            }
            if let Some(lock) = lock {
                writes.push((settings_path, lock, Value::Object(doc)));
            }
        }
    }
    if preview {
        return Ok(());
    }
    for (settings, lock, doc) in writes {
        backup_settings_file(settings, "")?;
        lock.write_json_atomic(doc)?;
    }
    for (path, hash) in artifacts {
        check_hash(path, hash)?;
        fs::remove_file(path).map_err(|e| e.to_string())?;
    }

    if record.scope == "project" && !record.target_project_root.is_empty() {
        let proj = Path::new(&record.target_project_root);
        if !project_has_active_claude_hooks(proj) {
            remove_antigravity_bridge_if_unused(proj)?;
            remove_opencode_bridge_if_unused(proj)?;
        }
    }

    with_install_registry_lock(tool_root, || {
        crate::registry::storage::restore_registry_journal(tool_root)?;
        let mut full = super::checked_registry(tool_root, record_id)?;
        if !full
            .installs
            .iter()
            .any(|r| r.as_discovered() == Some(&record))
        {
            return Err("Discovered record changed.".into());
        }
        if let Some(p) = crate::registry::storage::find_record_file(tool_root, record_id)? {
            return fs::remove_file(p).map_err(|e| e.to_string());
        }

        full.installs.retain(|r| r.id() != record_id);
        save_install_registry_unlocked(tool_root, &full)
    })
}

fn check_hash(path: &Path, expected: &str) -> Result<(), String> {
    if !super::checked_file(path)?
        || !sha256_hex(&fs::read(path).map_err(|e| e.to_string())?).eq_ignore_ascii_case(expected)
    {
        return Err("Artifact changed since discovery. Scan again.".into());
    }
    Ok(())
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/uninstaller_discovered.rs"]
mod coverage_uninstaller_discovered;
