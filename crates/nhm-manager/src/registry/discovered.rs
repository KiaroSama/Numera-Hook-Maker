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
    let joined = match input {
        DiscoveredIdInput::Native {
            repository_root,
            hook_path,
            hook_name,
        } => [
            "discovered",
            &canonical_path_key(repository_root),
            &canonical_path_key(hook_path),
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
                &canonical_path_key(target_project_root),
                &client.to_ascii_lowercase(),
                &canonical_path_key(settings_path),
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
                    let key = canonical_path_key(&trim_trailing_dir_sep(m.as_str()));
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
    for entry in &registry.installs {
        let Some(managed) = entry.as_managed() else {
            continue;
        };

        if let (Some(disc_native), Some(managed_native)) = (&record.native_git, &managed.native_git)
        {
            let dkey = canonical_path_key(&disc_native.hook_path);
            let mkey = canonical_path_key(&managed_native.wrapper_path);
            if !dkey.is_empty() && dkey == mkey {
                return Some(managed);
            }
        }

        for client_ev in &record.clients {
            let Some(Some(sub)) = managed.clients.get(&client_ev.client) else {
                continue;
            };
            let m_settings = canonical_path_key(&sub.settings_path);
            let d_settings = canonical_path_key(&client_ev.settings_path);
            if m_settings.is_empty() || m_settings != d_settings {
                continue;
            }
            let mut managed_keys = Vec::new();
            let script_key = canonical_path_key(&sub.runtime_script);
            if !script_key.is_empty() {
                managed_keys.push(script_key);
            }
            for t in managed_registered_targets(&sub.command, &sub.command_windows) {
                if !managed_keys.contains(&t) {
                    managed_keys.push(t);
                }
            }
            if client_ev
                .parsed_targets
                .iter()
                .any(|t| managed_keys.contains(&canonical_path_key(t)))
            {
                return Some(managed);
            }
        }
    }
    None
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
