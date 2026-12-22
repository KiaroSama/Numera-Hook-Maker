//! Integrity, legacy-upgrade, and event-migration evaluation for managed records.

use crate::catalog::{effective_timeout_seconds, expected_matcher, find_catalog_entry};
use crate::installer::migration::find_retired_default_migration;
use crate::installer::native_git::{build_stage_wrapper, compare_pre_push_wrapper_body};
use crate::installer::settings::{
    parse_nhm_command, read_or_create_settings_object, registration_command,
    resolve_binary_command_path,
};
use crate::path_canonical::trim_trailing_dir_sep;
use crate::registry::model::{ClientSubrecord, InstallRecord};
use crate::registry::validate::get_canonical_client_settings_path;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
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
    evaluate_with_snapshot(record, tool_root, &mut EvaluationSnapshot::default())
}

#[derive(Default)]
pub(crate) struct EvaluationSnapshot {
    binary_path: String,
    project_dirs: BTreeMap<String, bool>,
    native_wrappers: BTreeMap<String, Option<String>>,
    settings: BTreeMap<String, Result<IndexedSettings, String>>,
    paths: BTreeMap<String, String>,
    bridges: BTreeMap<(String, bool, bool), bool>,
}

impl EvaluationSnapshot {
    pub(crate) fn new(tool_root: &Path) -> Self {
        Self {
            binary_path: resolve_binary_command_path(Some(tool_root)),
            ..Self::default()
        }
    }
}

struct IndexedHandler {
    serial: usize,
    matcher: String,
    handler: Value,
}

#[derive(Default)]
struct IndexedSettings {
    events: BTreeSet<String>,
    owners: BTreeMap<(String, String), BTreeMap<String, Vec<IndexedHandler>>>,
}

impl IndexedSettings {
    fn read(path: &Path) -> Result<Self, String> {
        if !path.is_file() {
            return Err("settings file missing".into());
        }
        let doc = read_or_create_settings_object(path)?;
        let hooks = doc
            .get("hooks")
            .and_then(Value::as_object)
            .ok_or("hooks section missing")?;
        let mut index = Self::default();
        let mut serial = 0;
        for (event, groups) in hooks {
            let Some(groups) = groups.as_array() else {
                continue;
            };
            index.events.insert(event.clone());
            for group in groups {
                let matcher = group.get("matcher").and_then(Value::as_str).unwrap_or("");
                let Some(handlers) = group.get("hooks").and_then(Value::as_array) else {
                    continue;
                };
                for handler in handlers {
                    serial += 1;
                    let owners: BTreeSet<_> = ["command", "commandWindows", "command_windows"]
                        .iter()
                        .filter_map(|key| {
                            handler
                                .get(key)
                                .and_then(Value::as_str)
                                .and_then(parse_nhm_command)
                        })
                        .map(|(name, profile)| (name.to_ascii_lowercase(), profile))
                        .collect();
                    for owner in owners {
                        index
                            .owners
                            .entry(owner)
                            .or_default()
                            .entry(event.clone())
                            .or_default()
                            .push(IndexedHandler {
                                serial,
                                matcher: matcher.into(),
                                handler: handler.clone(),
                            });
                    }
                }
            }
        }
        Ok(index)
    }
}

pub(crate) fn evaluate_with_snapshot(
    record: &InstallRecord,
    tool_root: &Path,
    snapshot: &mut EvaluationSnapshot,
) -> RecordEvaluation {
    if record.scope == "project" {
        let proj_exists = *snapshot
            .project_dirs
            .entry(record.target_project_root.clone())
            .or_insert_with(|| Path::new(&record.target_project_root).is_dir());
        if !proj_exists {
            return RecordEvaluation {
                state: RecordUpdateState::Unreachable,
                detail: format!("project root missing: {}", record.target_project_root),
                clients_to_repair: Vec::new(),
                migrated_events: BTreeMap::new(),
                missing_bridges: false,
            };
        }
    }

    let binary_path = if snapshot.binary_path.is_empty() {
        snapshot.binary_path = resolve_binary_command_path(Some(tool_root));
        snapshot.binary_path.clone()
    } else {
        snapshot.binary_path.clone()
    };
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
            check_client_subrecord_drift(record, &client_id, sub, &binary_path, entry, snapshot)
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
        let actual_opt = snapshot
            .native_wrappers
            .entry(native.wrapper_path.clone())
            .or_insert_with(|| fs::read_to_string(wrapper).ok());
        let matches = actual_opt
            .as_deref()
            .is_some_and(|actual| compare_pre_push_wrapper_body(&expected_body, actual));
        if !matches || super::native_git::preserved_hook_state(wrapper, native).is_err() {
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
        !*snapshot
            .bridges
            .entry((record.target_project_root.clone(), needs_agy, needs_oc))
            .or_insert_with(|| {
                super::bridges::bridges_current(proj, &binary_path, needs_agy, needs_oc)
            })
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
    snapshot: &mut EvaluationSnapshot,
) -> Option<String> {
    let settings_path_str =
        get_canonical_client_settings_path(client_id, &record.scope, &record.target_project_root)?;
    let settings_path = Path::new(&settings_path_str);
    let key = snapshot
        .paths
        .entry(settings_path_str.clone())
        .or_insert_with(|| crate::path_canonical::canonical_path_key(&settings_path_str))
        .clone();
    let indexed = match snapshot
        .settings
        .entry(key)
        .or_insert_with(|| IndexedSettings::read(settings_path))
    {
        Ok(doc) => doc,
        Err(e) => return Some(e.clone()),
    };
    let names = BTreeSet::from([
        record.friendly_name.to_ascii_lowercase(),
        record.internal_name.to_ascii_lowercase(),
    ]);
    let by_owner: Vec<_> = names
        .into_iter()
        .filter(|name| !name.is_empty())
        .filter_map(|name| indexed.owners.get(&(name, record.profile.clone())))
        .collect();

    // Keep registrations written before record IDs were embedded valid.
    let command_id = if sub.command.contains(" --record-id ") {
        record.id.clone()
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

    for event in by_owner.iter().flat_map(|events| events.keys()) {
        if !sub.events.contains(event) {
            return Some(format!("unexpected registration for '{event}'"));
        }
    }
    for ev in &sub.events {
        if !indexed.events.contains(ev) {
            return Some(format!("missing event '{ev}'"));
        }
        let exp_matcher = expected_matcher(ev, client_id, &record.friendly_name);
        let mut found_exact = false;
        let mut count_owned = 0usize;
        let mut seen = BTreeSet::new();
        for registration in by_owner
            .iter()
            .filter_map(|events| events.get(ev))
            .flatten()
        {
            if seen.insert(registration.serial) {
                count_owned += 1;
                let h = &registration.handler;
                let group_matcher = &registration.matcher;
                let cmd = h.get("command").and_then(Value::as_str).unwrap_or("");
                let to = h.get("timeout").and_then(Value::as_u64).unwrap_or(0);
                if cmd == expected_cmd
                    && to == expected_timeout
                    && group_matcher == exp_matcher
                    && h.get("type").and_then(Value::as_str) == Some("command")
                    && (client_id != "codex"
                        || (h.get("commandWindows").and_then(Value::as_str)
                            == Some(expected_cmd.as_str())
                            && (sub.status_message.is_empty()
                                || h.get("statusMessage").and_then(Value::as_str)
                                    == Some(sub.status_message.as_str()))))
                {
                    found_exact = true;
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
