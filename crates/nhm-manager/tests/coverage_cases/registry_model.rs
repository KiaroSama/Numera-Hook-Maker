use super::*;
use serde_json::json;

#[test]
fn timestamp_normalization_and_record_defaults_behave_predictably() {
    assert_eq!(normalize_utc_timestamp("   "), "   ");
    assert_eq!(
        normalize_utc_timestamp("2026-01-02 03:04:05"),
        "2026-01-02T03:04:05Z"
    );
    assert_eq!(
        normalize_utc_timestamp("01/02/2026 03:04:05"),
        "2026-01-02T03:04:05Z"
    );
    assert_eq!(
        normalize_utc_timestamp("2026-01-02T05:04:05+02:00"),
        "2026-01-02T03:04:05Z"
    );
    assert_eq!(normalize_utc_timestamp("not-a-date"), "not-a-date");
    assert!(ends_with_zone("2026-01-02T03:04:05Z"));
    assert!(ends_with_zone("2026-01-02T03:04:05+02:00"));
    assert!(!ends_with_zone("2026-01-02 03:04:05"));

    let mut rec = InstallRecord {
        id: "r1".to_owned(),
        created_utc: "2026-01-02 03:04:05".to_owned(),
        last_updated_utc: "01/02/2026 03:04:05".to_owned(),
        ..InstallRecord::default()
    };
    repair_record_timestamps(&mut rec);
    assert_eq!(rec.created_utc, "2026-01-02T03:04:05Z");
    assert_eq!(rec.last_updated_utc, "2026-01-02T03:04:05Z");

    let managed_val = json!({
        "id": "m1",
        "schema": 0,
        "recordType": "",
        "origin": "",
        "createdUtc": "2026-01-02 03:04:05"
    });
    let parsed = RegistryRecord::from_json_value(managed_val).unwrap();
    let m = parsed.as_managed().unwrap();
    assert_eq!(m.schema, MANAGED_RECORD_SCHEMA_VERSION);
    assert_eq!(m.record_type, "managed");
    assert_eq!(m.origin, "hookMaker");
    assert_eq!(m.created_utc, "2026-01-02T03:04:05Z");
    assert_eq!(parsed.id(), "m1");
    assert!(parsed.as_discovered().is_none());

    let disc_val = json!({
        "id": "d1",
        "recordType": "discovered",
        "friendlyName": "H",
        "hookType": "ClaudeRegistration",
        "scope": "project",
        "status": "active",
        "managedBy": "hookMaker",
        "removalPolicy": "registrationOnly",
        "firstSeenUtc": "2026-01-01T00:00:00Z",
        "lastSeenUtc": "2026-01-01T00:00:00Z",
        "lastScanId": "s1"
    });
    let parsed_disc = RegistryRecord::from_json_value(disc_val).unwrap();
    assert_eq!(parsed_disc.id(), "d1");
    assert!(parsed_disc.as_managed().is_none());
    assert!(parsed_disc.as_discovered().is_some());
    assert!(parsed_disc.into_managed().is_none());
}

#[test]
fn upsert_managed_merges_untouched_clients_native_git_and_caps_history() {
    let id1 = derive_install_record_id("Secrets-Check", "/Tmp/Proj", "p1");
    let id2 = derive_install_record_id("secrets-check", "/tmp/proj", "p1");
    assert_eq!(
        id1,
        derive_install_record_id("secrets-check", "/Tmp/Proj", "p1")
    );
    assert_eq!(id1 == id2, cfg!(windows));
    assert_eq!(
        legacy_install_record_id("Secrets-Check", "/Tmp/Proj", "p1"),
        id2
    );

    let mut reg = InstallRegistry::default();
    let mut first = InstallRecord {
        id: "r1".to_owned(),
        schema: 2,
        friendly_name: "Secrets-Check".to_owned(),
        native_git: Some(NativeGitSubrecord {
            installed: true,
            wrapper_path: "/tmp/.git/hooks/pre-push".to_owned(),
            ..NativeGitSubrecord::default()
        }),
        ..InstallRecord::default()
    };
    first.clients.insert(
        "claude".to_owned(),
        Some(ClientSubrecord {
            installed: true,
            ..ClientSubrecord::default()
        }),
    );
    reg.upsert_managed(first);

    for i in 0..12 {
        let mut update = InstallRecord {
            id: "r1".to_owned(),
            schema: 2,
            friendly_name: "Secrets-Check".to_owned(),
            last_reason: format!("step-{i}"),
            ..InstallRecord::default()
        };
        update.clients.insert(
            "codex".to_owned(),
            Some(ClientSubrecord {
                installed: true,
                ..ClientSubrecord::default()
            }),
        );
        reg.upsert_managed(update);
    }

    let merged = reg.installs[0].as_managed().unwrap();
    assert!(merged.clients.contains_key("claude"));
    assert!(merged.clients.contains_key("codex"));
    assert!(merged.native_git.is_some());
    assert_eq!(merged.history.len(), 10);
    assert_eq!(merged.history.last().unwrap().reason, "step-11");

    // Replacing a discovered record with a managed one resets history
    let mut reg2 = InstallRegistry::default();
    reg2.installs
        .push(RegistryRecord::Discovered(DiscoveredRecord {
            id: "x1".to_owned(),
            ..DiscoveredRecord::default()
        }));
    reg2.upsert_managed(InstallRecord {
        id: "x1".to_owned(),
        schema: 2,
        friendly_name: "Secrets-Check".to_owned(),
        ..InstallRecord::default()
    });
    assert!(reg2.installs[0].as_managed().is_some());
    assert_eq!(reg2.installs[0].as_managed().unwrap().history.len(), 1);
}
