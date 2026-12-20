//! Integrity, legacy-upgrade, and event-migration evaluation for managed records.

use crate::catalog::{effective_timeout_seconds, expected_matcher, find_catalog_entry};
use crate::installer::migration::find_retired_default_migration;
use crate::installer::native_git::{build_stage_wrapper, compare_pre_push_wrapper_body};
use crate::installer::settings::{
    handler_belongs_to_install, read_or_create_settings_object, registration_command,
    resolve_binary_command_path,
};
use crate::path_canonical::trim_trailing_dir_sep;
use crate::registry::model::{ClientSubrecord, InstallRecord};
use crate::registry::validate::get_canonical_client_settings_path;
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordUpdateState {
    Current,
    Stale,
    PendingMigration,
    Unreachable,
    Skipped,
}

impl RecordUpdateState {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Current => "current",
            Self::Stale => "stale",
            Self::PendingMigration => "pending-migration",
            Self::Unreachable => "unreachable",
            Self::Skipped => "skipped",
        }
    }
}

#[derive(Debug, Clone)]
pub struct RecordEvaluation {
    pub state: RecordUpdateState,
    pub detail: String,
    pub clients_to_repair: Vec<String>,
    pub migrated_events: BTreeMap<String, Vec<String>>,
    pub missing_bridges: bool,
}

/// Evaluates whether a managed install record is current, drifted, legacy-PS,
/// pending event migration, or unreachable.
pub fn evaluate_record_update_state(record: &InstallRecord, tool_root: &Path) -> RecordEvaluation {
    if record.scope == "project" {
        let proj = Path::new(&record.target_project_root);
        if !proj.is_dir() {
            return RecordEvaluation {
                state: RecordUpdateState::Unreachable,
                detail: format!("project root missing: {}", record.target_project_root),
                clients_to_repair: Vec::new(),
                migrated_events: BTreeMap::new(),
                missing_bridges: false,
            };
        }
    }

    let binary_path = resolve_binary_command_path(Some(tool_root));
    let entry = find_catalog_entry(&record.friendly_name);
    let mut clients_to_repair = Vec::new();
    let mut migrated_events = BTreeMap::new();
    let mut reasons = Vec::new();

    for client_id in record.installed_client_names() {
        let Some(Some(sub)) = record.clients.get(&client_id) else {
            continue;
        };
        if let Some(m) = find_retired_default_migration(&record.friendly_name, &sub.events) {
            migrated_events.insert(client_id.clone(), m.target_events);
            clients_to_repair.push(client_id.clone());
            reasons.push(format!("{client_id}: event migration v{}", m.rule.version));
            continue;
        }
        if let Some(drift) =
            check_client_subrecord_drift(record, &client_id, sub, &binary_path, entry)
        {
            clients_to_repair.push(client_id.clone());
            reasons.push(format!("{client_id}: {drift}"));
        }
    }

    if let Some(ref native) = record.native_git
        && native.installed
    {
        let wrapper = Path::new(&native.wrapper_path);
        let expected_body = build_stage_wrapper(&binary_path, &native.expected_stages);
        let matches = fs::read_to_string(wrapper)
            .ok()
            .is_some_and(|actual| compare_pre_push_wrapper_body(&expected_body, &actual));
        if !matches {
            reasons.push("nativeGit pre-push drifted or legacy".to_owned());
            if clients_to_repair.is_empty() {
                clients_to_repair.extend(record.installed_client_names());
            }
        }
    }

    let missing_bridges = if record.scope == "project" {
        let proj = Path::new(&record.target_project_root);
        let needs_agy =
            record.clients.contains_key("claude") || record.clients.contains_key("antigravity");
        let needs_oc =
            record.clients.contains_key("claude") || record.clients.contains_key("opencode");
        let agy_missing = needs_agy && !proj.join(".agents").join("hooks.json").is_file();
        let oc_missing = needs_oc
            && !proj
                .join(".opencode")
                .join("plugins")
                .join("numera-hook-maker-bridge")
                .join("index.js")
                .is_file();
        agy_missing || oc_missing
    } else {
        false
    };

    if !migrated_events.is_empty() {
        RecordEvaluation {
            state: RecordUpdateState::PendingMigration,
            detail: reasons.join("; "),
            clients_to_repair,
            migrated_events,
            missing_bridges,
        }
    } else if !clients_to_repair.is_empty() || missing_bridges {
        if missing_bridges && reasons.is_empty() {
            reasons.push("missing upstream antigravity/opencode bridge".to_owned());
        }
        RecordEvaluation {
            state: RecordUpdateState::Stale,
            detail: reasons.join("; "),
            clients_to_repair,
            migrated_events: BTreeMap::new(),
            missing_bridges,
        }
    } else {
        RecordEvaluation {
            state: RecordUpdateState::Current,
            detail: String::new(),
            clients_to_repair: Vec::new(),
            migrated_events: BTreeMap::new(),
            missing_bridges: false,
        }
    }
}

fn check_client_subrecord_drift(
    record: &InstallRecord,
    client_id: &str,
    sub: &ClientSubrecord,
    binary_path: &str,
    entry: Option<&crate::catalog::HookCatalogEntry>,
) -> Option<String> {
    let settings_path_str =
        get_canonical_client_settings_path(client_id, &record.scope, &record.target_project_root)?;
    let settings_path = Path::new(&settings_path_str);
    if !settings_path.is_file() {
        return Some("settings file missing".to_owned());
    }
    let doc = match read_or_create_settings_object(settings_path) {
        Ok(doc) => doc,
        Err(e) => return Some(e),
    };
    let Some(hooks_obj) = doc.get("hooks").and_then(Value::as_object) else {
        return Some("hooks section missing".to_owned());
    };

    // Keep registrations written before record IDs were embedded valid.
    let command_id = if sub.command.contains(" --record-id ") {
        crate::registry::model::derive_install_record_id(
            &record.friendly_name,
            if record.scope == "global" {
                "global"
            } else {
                &record.target_project_root
            },
            &record.profile,
        )
    } else {
        String::new()
    };
    let expected_cmd = registration_command(
        binary_path,
        &record.friendly_name,
        client_id,
        &record.profile,
        &record.config_path,
        &command_id,
    );
    let expected_timeout = effective_timeout_seconds(entry, Some(sub.timeout));
    if sub.command.trim() != expected_cmd || sub.timeout < expected_timeout {
        return Some("legacy or drifted command/timeout".to_owned());
    }

    // Verify toolRoot matches current install layout too.
    let expected_root = trim_trailing_dir_sep(&sub.runtime_root);
    if expected_root.contains("Hook-Maker") && !expected_root.contains("Numera-Hook-Maker") {
        return Some("legacy runtimeRoot needs upgrade".to_owned());
    }

    for (event, groups) in hooks_obj {
        if !sub.events.contains(event)
            && groups.as_array().is_some_and(|list| {
                list.iter()
                    .filter_map(|group| group.get("hooks").and_then(Value::as_array))
                    .flatten()
                    .any(|handler| {
                        handler_belongs_to_install(
                            handler,
                            &record.friendly_name,
                            &record.internal_name,
                            &record.profile,
                        )
                    })
            })
        {
            return Some(format!("unexpected registration for '{event}'"));
        }
    }
    for ev in &sub.events {
        let Some(groups) = hooks_obj.get(ev).and_then(Value::as_array) else {
            return Some(format!("missing event '{ev}'"));
        };
        let exp_matcher = expected_matcher(ev, client_id, &record.friendly_name);
        let mut found_exact = false;
        let mut count_owned = 0usize;
        for group in groups {
            let group_matcher = group.get("matcher").and_then(Value::as_str).unwrap_or("");
            let Some(handlers) = group.get("hooks").and_then(Value::as_array) else {
                continue;
            };
            for h in handlers {
                if handler_belongs_to_install(
                    h,
                    &record.friendly_name,
                    &record.internal_name,
                    &record.profile,
                ) {
                    count_owned += 1;
                    let cmd = h.get("command").and_then(Value::as_str).unwrap_or("");
                    let to = h.get("timeout").and_then(Value::as_u64).unwrap_or(0);
                    if cmd == expected_cmd
                        && to == expected_timeout
                        && group_matcher == exp_matcher
                        && h.get("type").and_then(Value::as_str) == Some("command")
                        && (client_id != "codex"
                            || h.get("commandWindows").and_then(Value::as_str)
                                == Some(expected_cmd.as_str()))
                    {
                        found_exact = true;
                    }
                }
            }
        }
        if count_owned == 0 {
            return Some(format!("registration missing for '{ev}'"));
        }
        if count_owned > 1 || !found_exact {
            return Some(format!("registration drifted for '{ev}'"));
        }
    }
    None
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/installer_evaluate.rs"]
mod coverage_installer_evaluate;
