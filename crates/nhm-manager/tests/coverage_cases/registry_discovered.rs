use super::*;
use crate::registry::model::{
    ClientSubrecord, DiscoveredClientEvidence, DiscoveredNativeEvidence, NativeGitSubrecord,
};
use serde_json::json;
use std::collections::BTreeMap;

fn base_discovered(project_root: &str) -> DiscoveredRecord {
    DiscoveredRecord {
        id: "disc-0123456789abcdef0123456789abcdef".to_owned(),
        schema: DISCOVERED_RECORD_SCHEMA_VERSION,
        record_type: "discovered".to_owned(),
        origin: "statusScan".to_owned(),
        friendly_name: "Secrets-Check".to_owned(),
        hook_type: "ClaudeRegistration".to_owned(),
        scope: "project".to_owned(),
        target_project_root: project_root.to_owned(),
        status: "active".to_owned(),
        status_reason: "seen".to_owned(),
        managed_by: "hookMaker".to_owned(),
        removal_policy: "registrationOnly".to_owned(),
        needs_manual_repair: false,
        first_seen_utc: "2026-01-01 00:00:00".to_owned(),
        last_seen_utc: "2026-01-01T00:00:00Z".to_owned(),
        last_scan_id: "scan-1".to_owned(),
        scan_roots: vec![project_root.to_owned()],
        clients: vec![DiscoveredClientEvidence {
            client: "claude".to_owned(),
            settings_path: format!("{project_root}/.claude/settings.local.json"),
            registration_status: "registered".to_owned(),
            events: vec!["PreToolUse".to_owned()],
            handler_types: vec!["command".to_owned()],
            command_field_names: vec!["command".to_owned()],
            parsed_targets: vec![format!("{project_root}/bin/hook.exe")],
            handler_fingerprints: vec!["fp1".to_owned()],
            matcher_fingerprints: Vec::new(),
            extra: BTreeMap::new(),
        }],
        native_git: None,
        runtime_artifacts: Vec::new(),
        extra: BTreeMap::new(),
    }
}

#[test]
fn id_derivation_is_order_independent_and_validation_rejects_bad_fields() {
    let reg_a = derive_discovered_record_id(DiscoveredIdInput::Registration {
        scope: "project",
        target_project_root: "/tmp/proj/",
        client: "claude",
        settings_path: "/tmp/proj/.claude/settings.local.json",
        handler_fingerprints: &["b".to_owned(), " A ".to_owned(), "".to_owned()],
    });
    let reg_b = derive_discovered_record_id(DiscoveredIdInput::Registration {
        scope: "PROJECT",
        target_project_root: "/tmp/proj",
        client: "CLAUDE",
        settings_path: "/tmp/proj/.claude/settings.local.json",
        handler_fingerprints: &["a".to_owned(), "b".to_owned()],
    });
    assert_eq!(reg_a, reg_b);
    assert!(reg_a.starts_with("disc-"));

    let nat = derive_discovered_record_id(DiscoveredIdInput::Native {
        repository_root: "/tmp/proj",
        hook_path: "/tmp/proj/.git/hooks/pre-push",
        hook_name: "pre-push",
    });
    assert!(nat.starts_with("disc-"));

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_string_lossy().into_owned();
    let ok = base_discovered(&root);
    assert!(validate_discovered_record(&ok).ok);

    let mut bad = ok.clone();
    bad.record_type = "managed".to_owned();
    assert!(!validate_discovered_record(&bad).ok);
    bad = ok.clone();
    bad.schema = 99;
    assert!(!validate_discovered_record(&bad).ok);
    bad = ok.clone();
    bad.origin = "manual".to_owned();
    assert!(!validate_discovered_record(&bad).ok);
    bad = ok.clone();
    bad.hook_type = "Invalid".to_owned();
    assert!(!validate_discovered_record(&bad).ok);
    bad = ok.clone();
    bad.scope = "workspace".to_owned();
    assert!(!validate_discovered_record(&bad).ok);
    bad = ok.clone();
    bad.status = "unknown".to_owned();
    assert!(!validate_discovered_record(&bad).ok);
    bad = ok.clone();
    bad.managed_by = "other".to_owned();
    assert!(!validate_discovered_record(&bad).ok);
    bad = ok.clone();
    bad.removal_policy = "nuke".to_owned();
    assert!(!validate_discovered_record(&bad).ok);
    bad = ok.clone();
    bad.extra.insert("command".to_owned(), json!("pwsh"));
    assert!(!validate_discovered_record(&bad).ok);
    bad = ok.clone();
    bad.clients[0].client = "antigravity".to_owned();
    assert!(!validate_discovered_record(&bad).ok);
    bad = ok.clone();
    bad.clients[0]
        .extra
        .insert("command".to_owned(), json!("x"));
    assert!(!validate_discovered_record(&bad).ok);
    bad = ok.clone();
    bad.native_git = Some(DiscoveredNativeEvidence {
        hook_hash: "not-sha256".to_owned(),
        ..DiscoveredNativeEvidence::default()
    });
    assert!(!validate_discovered_record(&bad).ok);
}

#[test]
fn merge_discovered_covers_add_update_reject_and_managed_dedup() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().to_string_lossy().into_owned();
    let mut registry = InstallRegistry::default();

    let mut invalid = base_discovered(&root);
    invalid.id.clear();
    assert_eq!(
        merge_discovered_record(&mut registry, invalid).action,
        DiscoveredMergeAction::Rejected
    );

    let first = base_discovered(&root);
    assert_eq!(
        merge_discovered_record(&mut registry, first.clone()).action,
        DiscoveredMergeAction::Added
    );

    let mut second = first.clone();
    second.first_seen_utc = "2026-02-02T00:00:00Z".to_owned();
    second.last_scan_id = "scan-2".to_owned();
    assert_eq!(
        merge_discovered_record(&mut registry, second).action,
        DiscoveredMergeAction::Updated
    );
    let stored = registry.installs[0].as_discovered().unwrap();
    assert_eq!(stored.last_scan_id, "scan-2");
    assert_eq!(stored.first_seen_utc, "2026-01-01T00:00:00Z");

    // Matching managed record absorbs and removes discovered entry
    let mut managed = InstallRecord {
        id: "m1".to_owned(),
        schema: 2,
        friendly_name: "Secrets-Check".to_owned(),
        scope: "project".to_owned(),
        target_project_root: root.clone(),
        native_git: Some(NativeGitSubrecord {
            installed: true,
            wrapper_path: format!("{root}/.git/hooks/pre-push"),
            ..NativeGitSubrecord::default()
        }),
        ..InstallRecord::default()
    };
    managed.clients.insert(
        "claude".to_owned(),
        Some(ClientSubrecord {
            installed: true,
            settings_path: format!("{root}/.claude/settings.local.json"),
            runtime_script: format!("{root}/bin/other.exe"),
            command: format!("pwsh -File \"{root}/bin/hook.exe\""),
            events: vec!["PreToolUse".to_owned()],
            ..ClientSubrecord::default()
        }),
    );
    registry.installs.push(RegistryRecord::Managed(managed));

    let covered = merge_discovered_record(&mut registry, first);
    assert_eq!(covered.action, DiscoveredMergeAction::CoveredByManaged);
    assert_eq!(covered.managed_id.as_deref(), Some("m1"));
    assert_eq!(registry.installs.len(), 1);

    // Native git hook wrapper match also counts as covered
    let mut nat_disc = base_discovered(&root);
    nat_disc.id = "disc-native".to_owned();
    nat_disc.clients.clear();
    nat_disc.native_git = Some(DiscoveredNativeEvidence {
        hook_path: format!("{root}/.git/hooks/pre-push"),
        ..DiscoveredNativeEvidence::default()
    });
    assert_eq!(
        test_discovered_covered_by_managed(&registry, &nat_disc)
            .unwrap()
            .id,
        "m1"
    );
}

#[test]
fn discovery_matches_unique_legacy_native_command_and_rejects_ambiguous_ownership() {
    let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let root = temp.path().to_string_lossy();
    let mut discovered = base_discovered(&root);
    let command = format!(
        "\"{root}/Numera Hook Maker.exe\" hook Secrets-Check --client claude --profile Main"
    );
    discovered.clients[0]
        .extra
        .insert("recordId".into(), json!(""));
    discovered.clients[0]
        .extra
        .insert("profile".into(), json!("Main"));
    let mut managed = InstallRecord {
        id: "legacy".into(),
        friendly_name: "Secrets-Check".into(),
        scope: "project".into(),
        target_project_root: root.to_string(),
        profile: "Main".into(),
        ..InstallRecord::default()
    };
    managed.clients.insert(
        "claude".into(),
        Some(ClientSubrecord {
            installed: true,
            settings_path: discovered.clients[0].settings_path.clone(),
            command,
            ..ClientSubrecord::default()
        }),
    );
    let mut registry = InstallRegistry {
        installs: vec![RegistryRecord::Managed(managed.clone())],
        ..InstallRegistry::default()
    };
    assert_eq!(
        test_discovered_covered_by_managed(&registry, &discovered)
            .unwrap()
            .id,
        "legacy"
    );
    discovered.clients[0]
        .extra
        .insert("profile".into(), json!("main"));
    assert!(test_discovered_covered_by_managed(&registry, &discovered).is_none());
    discovered.clients[0]
        .extra
        .insert("profile".into(), json!("Main"));
    managed.id = "other".into();
    registry.installs.push(RegistryRecord::Managed(managed));
    assert!(test_discovered_covered_by_managed(&registry, &discovered).is_none());
    discovered.managed_by = "external".into();
    registry.installs.pop();
    assert!(test_discovered_covered_by_managed(&registry, &discovered).is_none());
}

#[test]
fn discovered_validation_rejects_untrusted_paths_and_artifact_hashes() {
    use crate::registry::model::DiscoveredRuntimeArtifact;
    let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let root = temp.path().to_string_lossy();
    let good = base_discovered(&root);
    let mut invalid = good.clone();
    invalid.target_project_root.clear();
    assert!(!validate_discovered_record(&invalid).ok);
    invalid = good.clone();
    invalid.clients[0].settings_path = "bad\0path".into();
    assert!(!validate_discovered_record(&invalid).ok);
    invalid = good.clone();
    invalid.clients[0].parsed_targets = vec!["bad\0target".into()];
    assert!(!validate_discovered_record(&invalid).ok);
    invalid = good;
    invalid.runtime_artifacts.push(DiscoveredRuntimeArtifact {
        path: String::new(),
        ..DiscoveredRuntimeArtifact::default()
    });
    assert!(!validate_discovered_record(&invalid).ok);
    invalid.runtime_artifacts[0].path = format!("{root}/owned");
    invalid.runtime_artifacts[0].hash = "invalid digest".into();
    assert!(!validate_discovered_record(&invalid).ok);
}

#[test]
fn regression_discovery_index() {
    let tmp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let root = tmp.path().to_str().unwrap();
    let discovery = base_discovered(root);
    let make = |id: usize, settings_path: String| {
        let mut managed = InstallRecord {
            id: id.to_string(),
            friendly_name: discovery.friendly_name.clone(),
            ..InstallRecord::default()
        };
        managed.clients.insert(
            "claude".into(),
            Some(ClientSubrecord {
                installed: true,
                settings_path,
                runtime_script: discovery.clients[0].parsed_targets[0].clone(),
                ..Default::default()
            }),
        );
        RegistryRecord::Managed(managed)
    };
    for n in [10, 100, 1000] {
        let mut registry = InstallRegistry::default();
        for id in 0..n {
            registry
                .installs
                .push(make(id, format!("{root}/peer-{id}.json")));
        }
        registry
            .installs
            .push(make(n, discovery.clients[0].settings_path.clone()));
        let index = ManagedEvidenceIndex::new(&registry);
        for _ in 0..10 {
            assert_eq!(index.covered(&discovery).unwrap().id, n.to_string());
            assert_eq!(index.path_keys.borrow().len(), n + 2);
        }
        registry
            .installs
            .push(make(n + 1, discovery.clients[0].settings_path.clone()));
        assert!(
            ManagedEvidenceIndex::new(&registry)
                .covered(&discovery)
                .is_none()
        );
    }
}
