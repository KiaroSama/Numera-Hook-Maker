use nhm_manager::registry::model::{
    ClientSubrecord, DISCOVERED_RECORD_SCHEMA_VERSION, DiscoveredRecord,
    INSTALL_REGISTRY_SCHEMA_VERSION, InstallHistoryEntry, InstallRecord, InstallRegistry,
    MANAGED_RECORD_SCHEMA_VERSION, RegistryRecord,
};
use serde_json::json;

#[test]
fn w6b_registry_model_serde_defaults_and_history_cap() {
    let reg: InstallRegistry = serde_json::from_value(json!({})).unwrap();
    assert_eq!(reg.version, INSTALL_REGISTRY_SCHEMA_VERSION);
    assert!(reg.installs.is_empty());

    let client: ClientSubrecord = serde_json::from_value(json!({})).unwrap();
    assert!(client.installed);
    assert!(client.enabled);
    assert_eq!(client.registration_kind, "sharedSettingsFile");
    assert_eq!(client.handler_type, "command");
    assert_eq!(client.timeout, 60);
    assert_eq!(client.last_result, "ok");

    let managed: InstallRecord = serde_json::from_value(json!({ "id": "m1" })).unwrap();
    assert_eq!(managed.schema, MANAGED_RECORD_SCHEMA_VERSION);
    assert_eq!(managed.record_type, "managed");
    assert_eq!(managed.origin, "hookMaker");

    let disc: DiscoveredRecord = serde_json::from_value(json!({
        "id": "d1",
        "friendlyName": "Custom-Hook",
        "hookType": "custom",
        "scope": "project",
        "status": "found",
        "managedBy": "external",
        "removalPolicy": "manual",
        "firstSeenUtc": "2026-12-01T00:00:00Z",
        "lastSeenUtc": "2026-12-01T00:00:00Z",
        "lastScanId": "scan1"
    }))
    .unwrap();
    assert_eq!(disc.schema, DISCOVERED_RECORD_SCHEMA_VERSION);
    assert_eq!(disc.record_type, "discovered");
    assert_eq!(disc.origin, "statusScan");

    let mut existing = InstallRecord {
        id: "cap1".to_owned(),
        friendly_name: "Rules-Check".to_owned(),
        internal_name: "Rules-Check".to_owned(),
        scope: "project".to_owned(),
        created_utc: String::new(),
        history: (0..11)
            .map(|i| InstallHistoryEntry {
                ts: format!("2026-12-01T00:00:{i:02}Z"),
                result: "ok".to_owned(),
                clients: "claude".to_owned(),
                reason: "install".to_owned(),
                components: Vec::new(),
            })
            .collect(),
        ..InstallRecord::default()
    };
    existing
        .clients
        .insert("codex".to_owned(), Some(ClientSubrecord::default()));
    let mut store = InstallRegistry::default();
    store.installs.push(RegistryRecord::Managed(existing));

    let mut incoming = InstallRecord {
        id: "cap1".to_owned(),
        friendly_name: "Rules-Check".to_owned(),
        internal_name: "Rules-Check".to_owned(),
        scope: "project".to_owned(),
        last_result: "ok".to_owned(),
        last_reason: "refresh".to_owned(),
        ..InstallRecord::default()
    };
    incoming
        .clients
        .insert("claude".to_owned(), Some(ClientSubrecord::default()));
    store.upsert_managed(incoming);
    let updated = store.installs[0].as_managed().unwrap();
    assert!(!updated.created_utc.is_empty());
    assert_eq!(updated.history.len(), 10);
    assert!(updated.clients.contains_key("codex"));
}
