//! Discovered-record grouping and locked registry persistence (`Get-HookStatus`).

use crate::path_canonical::canonical_path_key;
use crate::registry::discovered::{
    DiscoveredIdInput, DiscoveredMergeAction, derive_discovered_record_id, merge_discovered_record,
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
use chrono::{SecondsFormat, Utc};
use std::collections::{BTreeMap, BTreeSet, HashSet};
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
    let now = Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true);
    type GroupKey = (String, String, String, String);
    let mut reg_groups: BTreeMap<GroupKey, Vec<_>> = BTreeMap::new();

    for reg in &walk.registrations {
        let key = (
            reg.client.clone(),
            reg.scope.clone(),
            canonical_path_key(&reg.settings_path),
            reg.friendly_name.to_ascii_lowercase(),
        );
        reg_groups.entry(key).or_default().push(reg);
    }

    let mut records = Vec::new();
    for ((client, scope, _s_key, _name_key), items) in reg_groups {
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
        let fps: Vec<String> = items
            .iter()
            .map(|i| i.handler_fingerprint.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mfps: Vec<String> = items
            .iter()
            .map(|i| i.matcher_fingerprint.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let id = derive_discovered_record_id(DiscoveredIdInput::Registration {
            scope: &scope,
            target_project_root: &first.project_root,
            client: &client,
            settings_path: &first.settings_path,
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
                extra: BTreeMap::new(),
            }],
            native_git: None,
            runtime_artifacts: Vec::new(),
            extra: BTreeMap::new(),
        });
    }

    for nat in &walk.natives {
        let id = derive_discovered_record_id(DiscoveredIdInput::Native {
            repository_root: &nat.repository_root,
            hook_path: &nat.hook_path,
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
        let mut incoming_ids = HashSet::new();
        for rec in records.iter_mut() {
            incoming_ids.insert(rec.id.clone());
            let outcome = merge_discovered_record(&mut registry, rec.clone());
            match outcome.action {
                DiscoveredMergeAction::Added => stats.added += 1,
                DiscoveredMergeAction::Updated => stats.updated += 1,
                DiscoveredMergeAction::CoveredByManaged => {
                    stats.matched += 1;
                    rec.removal_policy = "managedInstall".to_owned();
                    rec.status_reason =
                        "installed and tracked by Numera Hook Maker; remove it with uninstall"
                            .to_owned();
                }
                DiscoveredMergeAction::Rejected => {
                    stats
                        .warnings
                        .push(format!("a finding was not recorded: {}", outcome.reason));
                }
            }
        }

        if coverage_complete {
            let now = Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true);
            let existing: Vec<DiscoveredRecord> = registry
                .installs
                .iter()
                .filter_map(|r| match r {
                    RegistryRecord::Discovered(d)
                        if !incoming_ids.contains(&d.id)
                            && d.status != "notSeen"
                            && test_record_covered_by_scan(d, scan_roots) =>
                    {
                        Some(d.clone())
                    }
                    _ => None,
                })
                .collect();
            for mut d in existing {
                d.status = "notSeen".to_owned();
                d.status_reason =
                    "covered by a later scan of the same roots but no longer present".to_owned();
                d.last_scan_id = scan_id.to_owned();
                d.last_seen_utc = now.clone();
                let outcome = merge_discovered_record(&mut registry, d);
                if outcome.action == DiscoveredMergeAction::Updated {
                    stats.updated += 1;
                }
            }
        }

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
