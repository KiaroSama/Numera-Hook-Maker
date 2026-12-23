//! Discovered-record identity derivation, strict validation, and managed-record merge.

use crate::path_canonical::{canonical_path_key, trim_trailing_dir_sep};
use crate::registry::model::{
    DISCOVERED_RECORD_SCHEMA_VERSION, DiscoveredRecord, InstallRecord, InstallRegistry,
    RegistryRecord, normalize_utc_timestamp,
};
use crate::registry::validate::{
    ValidationVerdict, get_canonical_path_or_null, is_valid_sha256_hex,
};
use nhm_core::hash::sha256_hex;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

pub const DISCOVERED_HOOK_TYPES: &[&str] =
    &["ClaudeRegistration", "CodexRegistration", "NativeGitHook"];
pub const DISCOVERED_STATUSES: &[&str] = &[
    "active",
    "missingTarget",
    "registrationOnly",
    "sharedRuntime",
    "orphanCandidate",
    "ambiguous",
    "manualRepair",
    "notSeen",
];
pub const DISCOVERED_MANAGED_BY: &[&str] = &["hookMaker", "external", "unknown"];
pub const DISCOVERED_REMOVAL_POLICIES: &[&str] =
    &["full", "registrationOnly", "nativeFileOnly", "unavailable"];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiscoveredMergeAction {
    Added,
    Updated,
    CoveredByManaged,
    Rejected,
}

#[derive(Debug, Clone)]
pub struct DiscoveredMergeOutcome {
    pub action: DiscoveredMergeAction,
    pub reason: String,
    pub managed_id: Option<String>,
}

pub enum DiscoveredIdInput<'a> {
    Native {
        repository_root: &'a str,
        hook_path: &'a str,
        hook_name: &'a str,
    },
    Registration {
        scope: &'a str,
        target_project_root: &'a str,
        client: &'a str,
        settings_path: &'a str,
        handler_fingerprints: &'a [String],
    },
}

pub fn derive_discovered_record_id(input: DiscoveredIdInput<'_>) -> String {
    match input {
        DiscoveredIdInput::Native {
            repository_root,
            hook_path,
            hook_name,
        } => derive_discovered_record_id_with_keys(DiscoveredIdInput::Native {
            repository_root: &canonical_path_key(repository_root),
            hook_path: &canonical_path_key(hook_path),
            hook_name,
        }),
        DiscoveredIdInput::Registration {
            scope,
            target_project_root,
            client,
            settings_path,
            handler_fingerprints,
        } => derive_discovered_record_id_with_keys(DiscoveredIdInput::Registration {
            scope,
            target_project_root: &canonical_path_key(target_project_root),
            client,
            settings_path: &canonical_path_key(settings_path),
            handler_fingerprints,
        }),
    }
}

/// Same identity hash as [`derive_discovered_record_id`], assuming path fields are already canonical keys.
pub(crate) fn derive_discovered_record_id_with_keys(input: DiscoveredIdInput<'_>) -> String {
    let joined = match input {
        DiscoveredIdInput::Native {
            repository_root,
            hook_path,
            hook_name,
        } => [
            "discovered",
            repository_root,
            hook_path,
            &hook_name.to_ascii_lowercase(),
        ]
        .join("|"),
        DiscoveredIdInput::Registration {
            scope,
            target_project_root,
            client,
            settings_path,
            handler_fingerprints,
        } => {
            let mut fps: Vec<String> = handler_fingerprints
                .iter()
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect();
            fps.sort();
            [
                "discovered",
                &scope.to_ascii_lowercase(),
                target_project_root,
                &client.to_ascii_lowercase(),
                settings_path,
                &fps.join(","),
            ]
            .join("|")
        }
    };
    let digest = sha256_hex(joined.as_bytes());
    format!("disc-{}", &digest[..32.min(digest.len())])
}

pub fn validate_discovered_record(record: &DiscoveredRecord) -> ValidationVerdict {
    if record.record_type != "discovered" {
        return ValidationVerdict::fail("record is not a discovered record");
    }
    if record.schema != DISCOVERED_RECORD_SCHEMA_VERSION {
        return ValidationVerdict::fail(format!(
            "discovered record schema {} != expected {}",
            record.schema, DISCOVERED_RECORD_SCHEMA_VERSION
        ));
    }
    if record.origin != "statusScan" {
        return ValidationVerdict::fail("discovered record origin must be statusScan");
    }
    if record.id.trim().is_empty()
        || record.friendly_name.trim().is_empty()
        || record.last_scan_id.trim().is_empty()
    {
        return ValidationVerdict::fail("discovered record missing id/friendlyName/lastScanId");
    }
    if !DISCOVERED_HOOK_TYPES.contains(&record.hook_type.as_str()) {
        return ValidationVerdict::fail("discovered record invalid hookType");
    }
    if !matches!(record.scope.as_str(), "project" | "global") {
        return ValidationVerdict::fail("discovered record invalid scope");
    }
    if record.scope == "project"
        && get_canonical_path_or_null(&record.target_project_root).is_none()
    {
        return ValidationVerdict::fail("project discovered record missing targetProjectRoot");
    }
    if !DISCOVERED_STATUSES.contains(&record.status.as_str()) {
        return ValidationVerdict::fail("discovered record invalid status");
    }
    if !DISCOVERED_MANAGED_BY.contains(&record.managed_by.as_str()) {
        return ValidationVerdict::fail("discovered record invalid managedBy");
    }
    if !DISCOVERED_REMOVAL_POLICIES.contains(&record.removal_policy.as_str()) {
        return ValidationVerdict::fail("discovered record invalid removalPolicy");
    }
    for forbidden in ["command", "commandWindows", "command_windows"] {
        if record.extra.contains_key(forbidden) {
            return ValidationVerdict::fail(format!(
                "discovered record contains forbidden raw command field '{forbidden}'"
            ));
        }
    }
    for client in &record.clients {
        if !matches!(client.client.as_str(), "claude" | "codex") {
            return ValidationVerdict::fail("discovered client evidence invalid client");
        }
        if get_canonical_path_or_null(&client.settings_path).is_none() {
            return ValidationVerdict::fail("discovered client evidence invalid settingsPath");
        }
        for target in &client.parsed_targets {
            if get_canonical_path_or_null(target).is_none() {
                return ValidationVerdict::fail("discovered client parsedTarget unparseable");
            }
        }
        for forbidden in ["command", "commandWindows", "command_windows"] {
            if client.extra.contains_key(forbidden) {
                return ValidationVerdict::fail(format!(
                    "discovered client evidence contains forbidden '{forbidden}'"
                ));
            }
        }
    }
    if let Some(ref native) = record.native_git
        && !native.hook_hash.is_empty()
        && !is_valid_sha256_hex(&native.hook_hash)
    {
        return ValidationVerdict::fail("discovered nativeGit hookHash invalid");
    }
    for art in &record.runtime_artifacts {
        if get_canonical_path_or_null(&art.path).is_none() {
            return ValidationVerdict::fail("discovered runtimeArtifact invalid path");
        }
        if !art.hash.is_empty() && !is_valid_sha256_hex(&art.hash) {
            return ValidationVerdict::fail("discovered runtimeArtifact invalid hash");
        }
    }
    ValidationVerdict::ok()
}

fn managed_registered_targets(command: &str, command_windows: &str) -> Vec<String> {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    let re = RE.get_or_init(|| Regex::new(r#"-File\s+"([^"]+)""#).ok());
    let mut keys = Vec::new();
    for text in [command, command_windows] {
        if text.trim().is_empty() {
            continue;
        }
        if let Some(rx) = re.as_ref() {
            for cap in rx.captures_iter(text) {
                if let Some(m) = cap.get(1) {
                    let key = trim_trailing_dir_sep(m.as_str());
                    if !key.is_empty() && !keys.contains(&key) {
                        keys.push(key);
                    }
                }
            }
        }
    }
    keys
}

pub fn test_discovered_covered_by_managed<'a>(
    registry: &'a InstallRegistry,
    record: &DiscoveredRecord,
) -> Option<&'a InstallRecord> {
    ManagedEvidenceIndex::new(registry).covered(record)
}

pub(crate) struct ManagedEvidenceIndex<'a> {
    records: Vec<&'a InstallRecord>,
    by_settings: BTreeMap<(String, String), Vec<usize>>,
    by_native: BTreeMap<String, Vec<usize>>,
    path_keys: std::cell::RefCell<BTreeMap<String, String>>,
}

impl<'a> ManagedEvidenceIndex<'a> {
    pub(crate) fn new(registry: &'a InstallRegistry) -> Self {
        let mut index = Self {
            records: Vec::new(),
            by_settings: BTreeMap::new(),
            by_native: BTreeMap::new(),
            path_keys: std::cell::RefCell::new(BTreeMap::new()),
        };
        for record in registry
            .installs
            .iter()
            .filter_map(RegistryRecord::as_managed)
        {
            let id = index.records.len();
            index.records.push(record);
            for (client, sub) in &record.clients {
                if let Some(sub) = sub {
                    let key = index.path_key(&sub.settings_path);
                    index
                        .by_settings
                        .entry((client.clone(), key))
                        .or_default()
                        .push(id);
                }
            }
            if let Some(native) = &record.native_git {
                let key = index.path_key(&native.wrapper_path);
                index.by_native.entry(key).or_default().push(id);
            }
        }
        index
    }

    fn path_key(&self, raw: &str) -> String {
        self.path_keys
            .borrow_mut()
            .entry(raw.to_owned())
            .or_insert_with(|| canonical_path_key(raw))
            .clone()
    }

    pub(crate) fn covered(&self, record: &DiscoveredRecord) -> Option<&'a InstallRecord> {
        let mut candidates = BTreeSet::new();
        for client in &record.clients {
            let path = self.path_key(&client.settings_path);
            if let Some(ids) = self.by_settings.get(&(client.client.clone(), path)) {
                candidates.extend(ids.iter().copied());
            }
        }
        if let Some(native) = &record.native_git {
            let path = self.path_key(&native.hook_path);
            if let Some(ids) = self.by_native.get(&path) {
                candidates.extend(ids.iter().copied());
            }
        }
        match_managed(
            candidates.into_iter().map(|id| self.records[id]),
            record,
            |raw| self.path_key(raw),
        )
    }
}

fn match_managed<'a>(
    records: impl Iterator<Item = &'a InstallRecord>,
    record: &DiscoveredRecord,
    path_key: impl Fn(&str) -> String,
) -> Option<&'a InstallRecord> {
    if record.managed_by != "hookMaker" {
        return None;
    }
    let mut matched = None;
    for managed in records {
        if let (Some(disc_native), Some(managed_native)) = (&record.native_git, &managed.native_git)
        {
            let dkey = path_key(&disc_native.hook_path);
            let mkey = path_key(&managed_native.wrapper_path);
            if !dkey.is_empty() && dkey == mkey {
                if matched.replace(managed).is_some() {
                    return None;
                }
                continue;
            }
        }

        for client_ev in &record.clients {
            let Some(Some(sub)) = managed.clients.get(&client_ev.client) else {
                continue;
            };
            let m_settings = path_key(&sub.settings_path);
            let d_settings = path_key(&client_ev.settings_path);
            if m_settings.is_empty() || m_settings != d_settings {
                continue;
            }
            if let Some(id) = client_ev
                .extra
                .get("recordId")
                .and_then(serde_json::Value::as_str)
                .filter(|s| !s.is_empty())
            {
                if id == managed.id
                    && managed
                        .friendly_name
                        .eq_ignore_ascii_case(&record.friendly_name)
                    && client_ev
                        .extra
                        .get("profile")
                        .and_then(serde_json::Value::as_str)
                        == Some(managed.profile.as_str())
                    && client_ev
                        .extra
                        .get("commandFingerprint")
                        .and_then(serde_json::Value::as_str)
                        .is_some_and(|fingerprint| {
                            [sub.command.as_str(), sub.command_windows.as_str()]
                                .iter()
                                .any(|command| sha256_hex(command.trim().as_bytes()) == fingerprint)
                        })
                    && matched.replace(managed).is_some()
                {
                    return None;
                }
                continue;
            }
            if !managed
                .friendly_name
                .eq_ignore_ascii_case(&record.friendly_name)
                || client_ev
                    .extra
                    .get("profile")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|profile| profile != managed.profile)
            {
                continue;
            }
            if client_ev.extra.contains_key("recordId")
                && nhm_protocol::receipts::parse_native_hook_command(&sub.command)
                    .ok()
                    .flatten()
                    .is_some_and(|binding| {
                        binding.record_id.is_none()
                            && binding.client.as_str() == client_ev.client
                            && binding.hook.eq_ignore_ascii_case(&record.friendly_name)
                            && binding.profile.unwrap_or_default() == managed.profile
                    })
            {
                if matched.replace(managed).is_some() {
                    return None;
                }
                continue;
            }
            let mut managed_keys = Vec::new();
            let script_key = path_key(&sub.runtime_script);
            if !script_key.is_empty() {
                managed_keys.push(script_key);
            }
            for t in managed_registered_targets(&sub.command, &sub.command_windows) {
                let t = path_key(&t);
                if !managed_keys.contains(&t) {
                    managed_keys.push(t);
                }
            }
            if client_ev
                .parsed_targets
                .iter()
                .any(|t| managed_keys.contains(&path_key(t)))
                && matched.replace(managed).is_some()
            {
                return None;
            }
        }
    }
    matched
}

pub fn merge_discovered_record(
    registry: &mut InstallRegistry,
    mut record: DiscoveredRecord,
) -> DiscoveredMergeOutcome {
    let verdict = validate_discovered_record(&record);
    if !verdict.ok {
        return DiscoveredMergeOutcome {
            action: DiscoveredMergeAction::Rejected,
            reason: verdict.reason,
            managed_id: None,
        };
    }

    if let Some(managed) = test_discovered_covered_by_managed(registry, &record) {
        let managed_id = managed.id.clone();
        let friendly = managed.friendly_name.clone();
        registry.installs.retain(|r| match r {
            RegistryRecord::Discovered(d) => d.id != record.id,
            RegistryRecord::Managed(_) => true,
        });
        return DiscoveredMergeOutcome {
            action: DiscoveredMergeAction::CoveredByManaged,
            reason: format!("already tracked as the managed install \"{friendly}\""),
            managed_id: Some(managed_id),
        };
    }

    for slot in &mut registry.installs {
        if let RegistryRecord::Discovered(existing) = slot
            && existing.id == record.id
        {
            if !existing.first_seen_utc.trim().is_empty() {
                record.first_seen_utc = normalize_utc_timestamp(&existing.first_seen_utc);
            }
            *existing = record;
            return DiscoveredMergeOutcome {
                action: DiscoveredMergeAction::Updated,
                reason: String::new(),
                managed_id: None,
            };
        }
    }

    registry.installs.push(RegistryRecord::Discovered(record));
    DiscoveredMergeOutcome {
        action: DiscoveredMergeAction::Added,
        reason: String::new(),
        managed_id: None,
    }
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/registry_discovered.rs"]
mod coverage_registry_discovered;

#[cfg(test)]
mod key_equivalence_tests {
    use super::*;

    #[test]
    fn with_keys_matches_derive_discovered_record_id() {
        let fps = vec!["b".to_owned(), "a".to_owned()];
        let a = derive_discovered_record_id(DiscoveredIdInput::Registration {
            scope: "project",
            target_project_root: r"G:\Repos\demo",
            client: "claude",
            settings_path: r"G:\Repos\demo\.claude\settings.local.json",
            handler_fingerprints: &fps,
        });
        let b = derive_discovered_record_id_with_keys(DiscoveredIdInput::Registration {
            scope: "project",
            target_project_root: &canonical_path_key(r"G:\Repos\demo"),
            client: "claude",
            settings_path: &canonical_path_key(r"G:\Repos\demo\.claude\settings.local.json"),
            handler_fingerprints: &fps,
        });
        assert_eq!(a, b);

        let na = derive_discovered_record_id(DiscoveredIdInput::Native {
            repository_root: r"G:\Repos\demo",
            hook_path: r"G:\Repos\demo\.git\hooks\pre-push",
            hook_name: "pre-push",
        });
        let nb = derive_discovered_record_id_with_keys(DiscoveredIdInput::Native {
            repository_root: &canonical_path_key(r"G:\Repos\demo"),
            hook_path: &canonical_path_key(r"G:\Repos\demo\.git\hooks\pre-push"),
            hook_name: "pre-push",
        });
        assert_eq!(na, nb);
    }
}
