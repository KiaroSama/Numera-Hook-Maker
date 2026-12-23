//! Discovered-record grouping and locked registry persistence (`Get-HookStatus`).

use crate::path_canonical::canonical_path_key;
use crate::registry::discovered::{
    DiscoveredIdInput, ManagedEvidenceIndex, derive_discovered_record_id_with_keys,
    validate_discovered_record,
};
use crate::registry::model::RegistryStateKind;
use crate::registry::model::{
    DISCOVERED_RECORD_SCHEMA_VERSION, DiscoveredClientEvidence, DiscoveredNativeEvidence,
    DiscoveredRecord, RegistryRecord,
};
use crate::registry::storage::{
    read_install_registry_state, save_install_registry_unlocked, with_install_registry_lock,
};
use crate::status::is_contained_in;
use crate::status::scan::WalkState;
use nhm_core::clock::Utc;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::path::Path;

#[derive(Debug, Default)]
pub struct PersistDiscoveredStats {
    pub added: usize,
    pub updated: usize,
    pub matched: usize,
    pub persisted: bool,
    pub warnings: Vec<String>,
}

/// Groups scanned client registrations and native git hooks into `DiscoveredRecord` entries.
pub fn build_discovered_records(
    scan_id: &str,
    scan_roots: &[String],
    walk: &WalkState,
) -> Vec<DiscoveredRecord> {
    let now = Utc::now().utc_nanos();
    type GroupKey = (
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        String,
        bool,
    );
    let mut path_keys: HashMap<String, String> = HashMap::new();
    let mut reg_groups: BTreeMap<GroupKey, Vec<_>> = BTreeMap::new();
    for reg in &walk.registrations {
        let path_key = path_keys
            .entry(reg.settings_path.clone())
            .or_insert_with(|| canonical_path_key(&reg.settings_path))
            .clone();
        let key = (
            reg.client.clone(),
            reg.scope.clone(),
            path_key,
            reg.friendly_name.to_ascii_lowercase(),
            reg.parsed_target.clone(),
            reg.profile.clone(),
            reg.record_id.clone(),
            reg.command_fingerprint.clone(),
            reg.is_nhm_managed,
        );
        reg_groups.entry(key).or_default().push(reg);
    }

    let mut records = Vec::new();
    for ((client, scope, settings_key, _, _, profile, record_id, command_fingerprint, _), items) in
        reg_groups
    {
        let Some(first) = items.first() else {
            continue;
        };
        let events: BTreeSet<String> = items.iter().map(|i| i.event.clone()).collect();
        let htypes: BTreeSet<String> = items.iter().map(|i| i.handler_type.clone()).collect();
        let cfields: BTreeSet<String> = items.iter().map(|i| i.command_field.clone()).collect();
        let targets: BTreeSet<String> = items
            .iter()
            .map(|i| i.parsed_target.clone())
            .filter(|s| !s.is_empty())
            .collect();
        let mut fps: Vec<String> = items
            .iter()
            .map(|i| i.handler_fingerprint.clone())
            .collect();
        fps.sort();
        let mfps: Vec<String> = items
            .iter()
            .map(|i| i.matcher_fingerprint.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let project_key = path_keys
            .entry(first.project_root.clone())
            .or_insert_with(|| canonical_path_key(&first.project_root))
            .clone();
        let id = derive_discovered_record_id_with_keys(DiscoveredIdInput::Registration {
            scope: &scope,
            target_project_root: &project_key,
            client: &client,
            settings_path: &settings_key,
            handler_fingerprints: &fps,
        });

        let hook_type = if client == "codex" {
            "CodexRegistration"
        } else {
            "ClaudeRegistration"
        };
        let managed_by = if first.is_nhm_managed {
            "hookMaker"
        } else {
            "external"
        };
        let removal_policy = if first.is_nhm_managed {
            "registrationOnly"
        } else {
            "unavailable"
        };

        records.push(DiscoveredRecord {
            id,
            schema: DISCOVERED_RECORD_SCHEMA_VERSION,
            record_type: "discovered".to_owned(),
            origin: "statusScan".to_owned(),
            friendly_name: first.friendly_name.clone(),
            hook_type: hook_type.to_owned(),
            scope: scope.clone(),
            target_project_root: first.project_root.clone(),
            status: "active".to_owned(),
            status_reason: if first.is_nhm_managed {
                "discovered Numera Hook Maker registration".to_owned()
            } else {
                "discovered external hook registration".to_owned()
            },
            managed_by: managed_by.to_owned(),
            removal_policy: removal_policy.to_owned(),
            needs_manual_repair: false,
            first_seen_utc: now.clone(),
            last_seen_utc: now.clone(),
            last_scan_id: scan_id.to_owned(),
            scan_roots: scan_roots.to_vec(),
            clients: vec![DiscoveredClientEvidence {
                client,
                settings_path: first.settings_path.clone(),
                registration_status: "registered".to_owned(),
                events: events.into_iter().collect(),
                handler_types: htypes.into_iter().collect(),
                command_field_names: cfields.into_iter().collect(),
                parsed_targets: targets.into_iter().collect(),
                handler_fingerprints: fps,
                matcher_fingerprints: mfps,
                extra: BTreeMap::from([
                    ("profile".into(), serde_json::json!(profile)),
                    ("recordId".into(), serde_json::json!(record_id)),
                    (
                        "commandFingerprint".into(),
                        serde_json::json!(command_fingerprint),
                    ),
                ]),
            }],
            native_git: None,
            runtime_artifacts: Vec::new(),
            extra: BTreeMap::new(),
        });
    }

    for nat in &walk.natives {
        let repo_key = path_keys
            .entry(nat.repository_root.clone())
            .or_insert_with(|| canonical_path_key(&nat.repository_root))
            .clone();
        let hook_key = path_keys
            .entry(nat.hook_path.clone())
            .or_insert_with(|| canonical_path_key(&nat.hook_path))
            .clone();
        let id = derive_discovered_record_id_with_keys(DiscoveredIdInput::Native {
            repository_root: &repo_key,
            hook_path: &hook_key,
            hook_name: &nat.hook_name,
        });
        let removal_policy = if nat.is_nhm_managed {
            "nativeFileOnly"
        } else {
            "unavailable"
        };
        records.push(DiscoveredRecord {
            id,
            schema: DISCOVERED_RECORD_SCHEMA_VERSION,
            record_type: "discovered".to_owned(),
            origin: "statusScan".to_owned(),
            friendly_name: if nat.is_nhm_managed {
                "Ignore-Rules-Check".to_owned()
            } else {
                format!("git-{}", nat.hook_name)
            },
            hook_type: "NativeGitHook".to_owned(),
            scope: "project".to_owned(),
            target_project_root: nat.repository_root.clone(),
            status: "active".to_owned(),
            status_reason: if nat.is_nhm_managed {
                "discovered Numera Hook Maker native git hook".to_owned()
            } else {
                "discovered external native git hook".to_owned()
            },
            managed_by: if nat.is_nhm_managed {
                "hookMaker"
            } else {
                "external"
            }
            .to_owned(),
            removal_policy: removal_policy.to_owned(),
            needs_manual_repair: false,
            first_seen_utc: now.clone(),
            last_seen_utc: now.clone(),
            last_scan_id: scan_id.to_owned(),
            scan_roots: scan_roots.to_vec(),
            clients: Vec::new(),
            native_git: Some(DiscoveredNativeEvidence {
                repository_root: nat.repository_root.clone(),
                hooks_path: nat.hooks_path.clone(),
                hook_path: nat.hook_path.clone(),
                hook_name: nat.hook_name.clone(),
                classification: if nat.is_nhm_managed {
                    "hookMakerWrapper"
                } else {
                    "external"
                }
                .to_owned(),
                managed_stages: nat.managed_stages.clone(),
                hook_hash: nat.hook_hash.clone(),
                hook_size: nat.hook_size,
                hook_modified_utc: now.clone(),
                extra: BTreeMap::new(),
            }),
            runtime_artifacts: Vec::new(),
            extra: BTreeMap::new(),
        });
    }

    records
}

/// Merges discovered records into `install-registry` under the registry lock.
pub fn save_discovered_records(
    tool_root: &Path,
    scan_id: &str,
    scan_roots: &[String],
    records: &mut [DiscoveredRecord],
    coverage_complete: bool,
) -> Result<PersistDiscoveredStats, String> {
    save_discovered_records_with_global(
        tool_root,
        scan_id,
        scan_roots,
        &[],
        records,
        coverage_complete,
    )
}

pub(crate) fn save_discovered_records_with_global(
    tool_root: &Path,
    scan_id: &str,
    scan_roots: &[String],
    global_files: &[String],
    records: &mut [DiscoveredRecord],
    coverage_complete: bool,
) -> Result<PersistDiscoveredStats, String> {
    with_install_registry_lock(tool_root, || {
        let mut stats = PersistDiscoveredStats::default();
        let state = read_install_registry_state(tool_root);
        if state.state == RegistryStateKind::Corrupt {
            stats.warnings.push(format!(
                "the install registry is unreadable ({}); no scan results were persisted",
                state.warning
            ));
            return Ok(stats);
        }

        let mut registry = state.registry;
        let mut existing = BTreeMap::new();
        registry.installs.retain(|r| {
            if let RegistryRecord::Discovered(record) = r {
                existing.insert(record.id.clone(), record.clone());
                false
            } else {
                true
            }
        });
        let managed_index = ManagedEvidenceIndex::new(&registry);
        let mut incoming_ids = HashSet::new();
        for rec in records.iter_mut() {
            incoming_ids.insert(rec.id.clone());
            let verdict = validate_discovered_record(rec);
            if !verdict.ok {
                stats
                    .warnings
                    .push(format!("a finding was not recorded: {}", verdict.reason));
            } else if managed_index.covered(rec).is_some() {
                stats.matched += 1;
                existing.remove(&rec.id);
                rec.removal_policy = "managedInstall".to_owned();
                rec.status_reason =
                    "installed and tracked by Numera Hook Maker; remove it with uninstall"
                        .to_owned();
            } else {
                if let Some(previous) = existing.get(&rec.id) {
                    if !previous.first_seen_utc.trim().is_empty() {
                        rec.first_seen_utc = crate::registry::model::normalize_utc_timestamp(
                            &previous.first_seen_utc,
                        );
                    }
                    stats.updated += 1;
                } else {
                    stats.added += 1;
                }
                existing.insert(rec.id.clone(), rec.clone());
            }
        }

        if coverage_complete {
            for d in existing.values_mut().filter(|d| {
                !incoming_ids.contains(&d.id)
                    && d.status != "notSeen"
                    && if d.scope == "global" {
                        !d.clients.is_empty()
                            && d.clients.iter().all(|client| {
                                global_files.iter().any(|path| {
                                    crate::path_canonical::paths_equal_platform(
                                        path,
                                        &client.settings_path,
                                    )
                                })
                            })
                    } else {
                        test_record_covered_by_scan(d, scan_roots)
                    }
            }) {
                d.status = "notSeen".to_owned();
                d.status_reason =
                    "covered by a later scan of the same roots but no longer present".to_owned();
                d.last_scan_id = scan_id.to_owned();
                stats.updated += 1;
            }
        }

        drop(managed_index);
        registry
            .installs
            .extend(existing.into_values().map(RegistryRecord::Discovered));
        save_install_registry_unlocked(tool_root, &registry)?;
        let verify = read_install_registry_state(tool_root);
        if verify.state != RegistryStateKind::Ok {
            return Err(format!(
                "registry read-back verification failed: {}",
                verify.warning
            ));
        }
        stats.persisted = true;
        Ok(stats)
    })
}

fn test_record_covered_by_scan(record: &DiscoveredRecord, scan_roots: &[String]) -> bool {
    let mut refs: Vec<String> = Vec::new();
    if !record.target_project_root.trim().is_empty() {
        refs.push(record.target_project_root.clone());
    }
    for c in &record.clients {
        if !c.settings_path.trim().is_empty() {
            refs.push(c.settings_path.clone());
        }
    }
    if let Some(ref nat) = record.native_git
        && !nat.repository_root.trim().is_empty()
    {
        refs.push(nat.repository_root.clone());
    }
    if refs.is_empty() {
        return false;
    }
    refs.iter()
        .all(|p| scan_roots.iter().any(|root| is_contained_in(p, root)))
}
