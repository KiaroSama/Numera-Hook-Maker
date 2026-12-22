//! Strongly typed schema v2/v3 install registry record models.

use crate::capability::client_ids;
use nhm_core::clock::Utc;
use nhm_core::hash::short_hash;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeMap;

pub const INSTALL_REGISTRY_SCHEMA_VERSION: u32 = 3;
pub const MANAGED_RECORD_SCHEMA_VERSION: u32 = 2;
pub const DISCOVERED_RECORD_SCHEMA_VERSION: u32 = 3;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestEntry {
    pub path: String,
    pub hash: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhysicalTriggerEntry {
    pub logical: String,
    pub physical: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentOutcomeSummary {
    pub component: String,
    pub status: String,
    pub reason: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallHistoryEntry {
    pub ts: String,
    pub result: String,
    pub clients: String,
    pub reason: String,
    #[serde(default)]
    pub components: Vec<ComponentOutcomeSummary>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientSubrecord {
    #[serde(default = "default_true")]
    pub installed: bool,
    #[serde(default)]
    pub settings_path: String,
    #[serde(default = "default_registration_kind")]
    pub registration_kind: String,
    #[serde(default)]
    pub registration_path: String,
    #[serde(default)]
    pub runtime_root: String,
    #[serde(default)]
    pub runtime_script: String,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub physical_triggers: Vec<PhysicalTriggerEntry>,
    #[serde(default)]
    pub unsupported_events: Vec<String>,
    #[serde(default)]
    pub degraded_reasons: Vec<String>,
    #[serde(default)]
    pub managed_entry_names: Vec<String>,
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default)]
    pub command: String,
    #[serde(default)]
    pub command_windows: String,
    #[serde(default = "default_handler_type")]
    pub handler_type: String,
    #[serde(default)]
    pub status_message: String,
    #[serde(default = "default_timeout")]
    pub timeout: u64,
    #[serde(default)]
    pub installed_manifest: Vec<ManifestEntry>,
    #[serde(default)]
    pub last_installed_utc: String,
    #[serde(default = "default_ok")]
    pub last_result: String,
    #[serde(default)]
    pub last_error: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NativeGitSubrecord {
    #[serde(default)]
    pub installed: bool,
    #[serde(default)]
    pub repository_root: String,
    #[serde(default)]
    pub hooks_path: String,
    #[serde(default)]
    pub wrapper_path: String,
    #[serde(default)]
    pub expected_stages: Vec<String>,
    #[serde(default)]
    pub previous_hook_path: String,
    #[serde(default)]
    pub previous_hook_preserved: bool,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallRecord {
    pub id: String,
    #[serde(default = "default_managed_schema")]
    pub schema: u32,
    #[serde(default)]
    pub internal_name: String,
    #[serde(default)]
    pub friendly_name: String,
    #[serde(default)]
    pub hook_type: String,
    #[serde(default)]
    pub source_script: String,
    #[serde(default)]
    pub source_dir: String,
    #[serde(default)]
    pub tool_root: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub target_project_root: String,
    #[serde(default)]
    pub profile: String,
    #[serde(default)]
    pub config_path: String,
    #[serde(default)]
    pub source_manifest: Vec<ManifestEntry>,
    #[serde(default)]
    pub clients: BTreeMap<String, Option<ClientSubrecord>>,
    #[serde(default)]
    pub native_git: Option<NativeGitSubrecord>,
    #[serde(default)]
    pub last_updated_utc: String,
    #[serde(default)]
    pub last_result: String,
    #[serde(default)]
    pub last_reason: String,
    #[serde(default)]
    pub last_error: String,
    #[serde(default)]
    pub last_components: Vec<ComponentOutcomeSummary>,
    #[serde(default)]
    pub needs_manual_repair: bool,
    #[serde(default)]
    pub created_utc: String,
    #[serde(default)]
    pub history: Vec<InstallHistoryEntry>,
    #[serde(default = "default_managed_record_type")]
    pub record_type: String,
    #[serde(default = "default_hookmaker_origin")]
    pub origin: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredClientEvidence {
    pub client: String,
    pub settings_path: String,
    pub registration_status: String,
    #[serde(default)]
    pub events: Vec<String>,
    #[serde(default)]
    pub handler_types: Vec<String>,
    #[serde(default)]
    pub command_field_names: Vec<String>,
    #[serde(default)]
    pub parsed_targets: Vec<String>,
    #[serde(default)]
    pub handler_fingerprints: Vec<String>,
    #[serde(default)]
    pub matcher_fingerprints: Vec<String>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredNativeEvidence {
    pub repository_root: String,
    pub hooks_path: String,
    pub hook_path: String,
    pub hook_name: String,
    pub classification: String,
    #[serde(default)]
    pub managed_stages: Vec<String>,
    #[serde(default)]
    pub hook_hash: String,
    #[serde(default)]
    pub hook_size: i64,
    #[serde(default)]
    pub hook_modified_utc: String,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredRuntimeArtifact {
    pub path: String,
    pub kind: String,
    pub classification: String,
    pub delete_eligibility: String,
    #[serde(default)]
    pub delete_reason: String,
    #[serde(default)]
    pub referenced_by: Vec<String>,
    #[serde(default)]
    pub hash: String,
    #[serde(default)]
    pub size: i64,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DiscoveredRecord {
    pub id: String,
    #[serde(default = "default_discovered_schema")]
    pub schema: u32,
    #[serde(default = "default_discovered_record_type")]
    pub record_type: String,
    #[serde(default = "default_status_scan_origin")]
    pub origin: String,
    pub friendly_name: String,
    pub hook_type: String,
    pub scope: String,
    #[serde(default)]
    pub target_project_root: String,
    pub status: String,
    #[serde(default)]
    pub status_reason: String,
    pub managed_by: String,
    pub removal_policy: String,
    #[serde(default)]
    pub needs_manual_repair: bool,
    pub first_seen_utc: String,
    pub last_seen_utc: String,
    pub last_scan_id: String,
    #[serde(default)]
    pub scan_roots: Vec<String>,
    #[serde(default)]
    pub clients: Vec<DiscoveredClientEvidence>,
    #[serde(default)]
    pub native_git: Option<DiscoveredNativeEvidence>,
    #[serde(default)]
    pub runtime_artifacts: Vec<DiscoveredRuntimeArtifact>,
    #[serde(flatten)]
    pub extra: BTreeMap<String, Value>,
}

/// Discriminated union preserved in `install-registry.d/<id>.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RegistryRecord {
    Discovered(DiscoveredRecord),
    Managed(InstallRecord),
}

impl RegistryRecord {
    pub fn from_json_value(mut value: Value) -> Result<Self, serde_json::Error> {
        let is_discovered = value
            .get("recordType")
            .and_then(|v| v.as_str())
            .is_some_and(|s| s == "discovered");
        if is_discovered {
            let rec: DiscoveredRecord = serde_json::from_value(value)?;
            Ok(Self::Discovered(rec))
        } else {
            repair_value_timestamps(&mut value);
            let mut rec: InstallRecord = serde_json::from_value(value)?;
            if rec.record_type.is_empty() {
                rec.record_type = "managed".to_owned();
            }
            if rec.origin.is_empty() {
                rec.origin = "hookMaker".to_owned();
            }
            if rec.schema == 0 {
                rec.schema = MANAGED_RECORD_SCHEMA_VERSION;
            }
            Ok(Self::Managed(rec))
        }
    }

    pub fn id(&self) -> &str {
        match self {
            Self::Discovered(r) => &r.id,
            Self::Managed(r) => &r.id,
        }
    }

    pub fn as_managed(&self) -> Option<&InstallRecord> {
        match self {
            Self::Managed(r) => Some(r),
            Self::Discovered(_) => None,
        }
    }

    pub fn into_managed(self) -> Option<InstallRecord> {
        match self {
            Self::Managed(r) => Some(r),
            Self::Discovered(_) => None,
        }
    }

    pub fn as_discovered(&self) -> Option<&DiscoveredRecord> {
        match self {
            Self::Discovered(r) => Some(r),
            Self::Managed(_) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct InstallRegistry {
    #[serde(default = "default_registry_version")]
    pub version: u32,
    #[serde(default)]
    pub installs: Vec<RegistryRecord>,
}

impl Default for InstallRegistry {
    fn default() -> Self {
        Self {
            version: INSTALL_REGISTRY_SCHEMA_VERSION,
            installs: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegistryStateKind {
    Missing,
    Ok,
    Corrupt,
}

#[derive(Debug, Clone)]
pub struct InstallRegistryLoadState {
    pub state: RegistryStateKind,
    pub registry: InstallRegistry,
    pub warning: String,
    pub corrupt_ids: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct RegistryUpdateOutcome {
    pub ok: bool,
    pub warning: String,
    pub quarantine_path: String,
}

pub fn derive_install_record_id(friendly_name: &str, scope_key: &str, profile_id: &str) -> String {
    let key = format!(
        "{}|{}|{}",
        friendly_name.to_ascii_lowercase(),
        if cfg!(windows) {
            scope_key.to_ascii_lowercase()
        } else {
            scope_key.to_owned()
        },
        profile_id
    );
    short_hash(&key)
}

pub(crate) fn legacy_install_record_id(
    friendly_name: &str,
    scope_key: &str,
    profile_id: &str,
) -> String {
    short_hash(&format!(
        "{}|{}|{}",
        friendly_name.to_ascii_lowercase(),
        scope_key.to_ascii_lowercase(),
        profile_id
    ))
}

pub(crate) fn install_record_id_matches(record: &InstallRecord) -> bool {
    let scope = if record.scope == "global" {
        "global"
    } else {
        &record.target_project_root
    };
    record.id == derive_install_record_id(&record.friendly_name, scope, &record.profile)
        || record.id == legacy_install_record_id(&record.friendly_name, scope, &record.profile)
}

pub fn normalize_utc_timestamp(raw: &str) -> String {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return raw.to_owned();
    }
    if let Ok(dt) = Utc::parse_from_rfc3339(trimmed) {
        return dt.utc_text();
    }
    if let Ok(naive) = nhm_core::clock::Utc::parse_legacy(trimmed, "%Y-%m-%d %H:%M:%S") {
        return naive.utc_seconds();
    }
    if let Ok(naive) = nhm_core::clock::Utc::parse_legacy(trimmed, "%m/%d/%Y %H:%M:%S") {
        return naive.utc_seconds();
    }
    raw.to_owned()
}

pub fn repair_record_timestamps(rec: &mut InstallRecord) {
    if !rec.created_utc.is_empty() && !ends_with_zone(&rec.created_utc) {
        rec.created_utc = normalize_utc_timestamp(&rec.created_utc);
    }
    if !rec.last_updated_utc.is_empty() && !ends_with_zone(&rec.last_updated_utc) {
        rec.last_updated_utc = normalize_utc_timestamp(&rec.last_updated_utc);
    }
}

fn repair_value_timestamps(val: &mut Value) {
    let Some(obj) = val.as_object_mut() else {
        return;
    };
    for field in ["firstSeenUtc", "lastSeenUtc", "createdUtc"] {
        if let Some(s) = obj.get(field).and_then(|v| v.as_str())
            && !s.trim().is_empty()
            && !ends_with_zone(s)
        {
            obj.insert(field.to_owned(), Value::String(normalize_utc_timestamp(s)));
        }
    }
}

fn ends_with_zone(raw: &str) -> bool {
    let t = raw.trim();
    t.ends_with('Z')
        || (t.len() >= 6
            && matches!(t.as_bytes()[t.len() - 6], b'+' | b'-')
            && t.as_bytes()[t.len() - 3] == b':')
}

impl InstallRecord {
    pub fn installed_client_names(&self) -> Vec<String> {
        let mut names = Vec::new();
        for cid in client_ids() {
            if let Some(Some(sub)) = self.clients.get(*cid)
                && sub.installed
            {
                names.push((*cid).to_owned());
            }
        }
        names
    }
}

impl InstallRegistry {
    pub fn upsert_managed(&mut self, mut record: InstallRecord) {
        let now_iso = Utc::now().utc_nanos();
        let touched = record.installed_client_names();
        let entry = InstallHistoryEntry {
            ts: now_iso.clone(),
            result: record.last_result.clone(),
            clients: touched.join(","),
            reason: record.last_reason.clone(),
            components: record.last_components.clone(),
        };

        if let Some(idx) = self.installs.iter().position(|r| r.id() == record.id) {
            if let Some(existing) = self.installs[idx].as_managed().cloned() {
                let created = if existing.created_utc.trim().is_empty() {
                    now_iso
                } else {
                    normalize_utc_timestamp(&existing.created_utc)
                };
                record.created_utc = created;
                for cid in client_ids() {
                    if touched.iter().any(|t| t == cid) {
                        continue;
                    }
                    if let Some(Some(prev)) = existing.clients.get(*cid) {
                        record.clients.insert((*cid).to_owned(), Some(prev.clone()));
                    }
                }
                if record.native_git.is_none() {
                    record.native_git = existing.native_git;
                }
                let mut hist = existing.history;
                hist.push(entry);
                if hist.len() > 10 {
                    let drop_n = hist.len() - 10;
                    hist.drain(0..drop_n);
                }
                record.history = hist;
            } else {
                record.created_utc = now_iso;
                record.history = vec![entry];
            }
            self.installs[idx] = RegistryRecord::Managed(record);
        } else {
            record.created_utc = now_iso;
            record.history = vec![entry];
            self.installs.push(RegistryRecord::Managed(record));
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_registration_kind() -> String {
    "sharedSettingsFile".to_owned()
}
fn default_handler_type() -> String {
    "command".to_owned()
}
fn default_timeout() -> u64 {
    60
}
fn default_ok() -> String {
    "ok".to_owned()
}
fn default_managed_schema() -> u32 {
    MANAGED_RECORD_SCHEMA_VERSION
}
fn default_discovered_schema() -> u32 {
    DISCOVERED_RECORD_SCHEMA_VERSION
}
fn default_registry_version() -> u32 {
    INSTALL_REGISTRY_SCHEMA_VERSION
}
fn default_managed_record_type() -> String {
    "managed".to_owned()
}
fn default_discovered_record_type() -> String {
    "discovered".to_owned()
}
fn default_hookmaker_origin() -> String {
    "hookMaker".to_owned()
}
fn default_status_scan_origin() -> String {
    "statusScan".to_owned()
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/registry_model.rs"]
mod coverage_registry_model;
