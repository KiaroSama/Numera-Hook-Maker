use super::*;
use crate::registry::model::ClientSubrecord;

fn sample_managed(id: &str, project_root: &Path) -> InstallRecord {
    let mut rec = InstallRecord {
        id: id.to_owned(),
        schema: 2,
        internal_name: "Secrets-Check".to_owned(),
        friendly_name: "Secrets-Check".to_owned(),
        scope: "project".to_owned(),
        target_project_root: project_root.to_string_lossy().into_owned(),
        record_type: "managed".to_owned(),
        ..InstallRecord::default()
    };
    rec.clients.insert(
        "claude".to_owned(),
        Some(ClientSubrecord {
            installed: true,
            settings_path: project_root
                .join(".claude")
                .join("settings.local.json")
                .to_string_lossy()
                .into_owned(),
            events: vec!["PreToolUse".to_owned()],
            ..ClientSubrecord::default()
        }),
    );
    rec
}

#[test]
fn record_id_safety_rejects_reserved_traversal_and_oversized_names() {
    for reserved in [
        "_meta",
        "_META.json",
        "_writing",
        "con",
        "PRN.json",
        "aux",
        "nul",
        "com1",
        "com9.txt",
        "lpt1",
        "lpt9",
    ] {
        assert!(is_record_id_reserved(reserved), "{reserved}");
        assert!(!is_record_id_safe(reserved), "{reserved}");
    }
    for unsafe_id in [
        "",
        "   ",
        ".",
        "..",
        "a/b",
        r"a\b",
        "bad id",
        &"a".repeat(65),
    ] {
        assert!(!is_record_id_safe(unsafe_id), "{unsafe_id}");
    }
    for safe in ["0123456789", "disc-abc123", "my_record.v2"] {
        assert!(!is_record_id_reserved(safe), "{safe}");
        assert!(is_record_id_safe(safe), "{safe}");
    }
    let tmp = tempfile::tempdir().unwrap();
    assert!(record_path(tmp.path(), "con").is_err());
    assert!(
        record_path(tmp.path(), "abc123")
            .unwrap()
            .ends_with("abc123.json")
    );
}

#[test]
fn lifecycle_lock_blocks_concurrent_acquisition_until_dropped() {
    let tmp = tempfile::tempdir().unwrap();
    let guard = enter_install_lifecycle(tmp.path()).unwrap();
    let err = enter_install_lifecycle(tmp.path()).unwrap_err();
    assert!(err.contains("Another install or uninstall"));
    drop(guard);
    assert!(enter_install_lifecycle(tmp.path()).is_ok());
}

#[test]
fn directory_registry_reports_markers_bad_meta_and_corrupt_records() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    assert_eq!(
        read_install_registry_state(root).state,
        RegistryStateKind::Missing
    );

    let dir = get_install_registry_dir(root);
    fs::create_dir_all(&dir).unwrap();
    let state_dir = get_install_state_dir(root);

    // Transaction journal marks corrupt
    let tx = state_dir.join(REGISTRY_TX_NAME);
    fs::write(&tx, b"{}").unwrap();
    let loaded = read_install_registry_state(root);
    assert_eq!(loaded.state, RegistryStateKind::Corrupt);
    assert!(loaded.warning.contains("journal"));
    fs::remove_file(&tx).unwrap();

    // Writing marker marks corrupt
    let marker = dir.join(REGISTRY_WRITING_MARKER_NAME);
    fs::write(&marker, b"{}").unwrap();
    let loaded = read_install_registry_state(root);
    assert_eq!(loaded.state, RegistryStateKind::Corrupt);
    assert!(loaded.warning.contains("marker"));
    fs::remove_file(&marker).unwrap();

    // Unsupported meta version
    let meta = dir.join(REGISTRY_META_NAME);
    fs::write(
        &meta,
        format!(r#"{{"version":{}}}"#, INSTALL_REGISTRY_SCHEMA_VERSION + 1),
    )
    .unwrap();
    let loaded = read_install_registry_state(root);
    assert_eq!(loaded.state, RegistryStateKind::Corrupt);
    assert!(loaded.warning.contains("Unsupported"));

    // Malformed _meta.json
    fs::write(&meta, b"{broken").unwrap();
    let loaded = read_install_registry_state(root);
    assert_eq!(loaded.state, RegistryStateKind::Corrupt);
    assert!(loaded.warning.contains("Malformed _meta.json"));

    // Valid BOM-prefixed _meta.json + one corrupt record + ignored non-json file
    fs::write(
        &meta,
        format!("\u{feff}{{\"version\":{INSTALL_REGISTRY_SCHEMA_VERSION}}}"),
    )
    .unwrap();
    fs::write(dir.join("badrec.json"), b"{not-a-record").unwrap();
    fs::write(dir.join("ignore.txt"), b"hello").unwrap();
    let loaded = read_install_registry_state(root);
    assert_eq!(loaded.state, RegistryStateKind::Corrupt);
    assert_eq!(loaded.corrupt_ids, vec!["badrec".to_owned()]);

    // Quarantining the corrupt record makes the registry clean
    let moved = move_corrupt_record(root, "badrec").unwrap();
    assert!(!moved.is_empty());
    assert!(Path::new(&moved).is_file());
    assert_eq!(move_corrupt_record(root, "missing").unwrap(), "");
    assert_eq!(
        read_install_registry_state(root).state,
        RegistryStateKind::Ok
    );
}

#[test]
fn legacy_single_file_registry_handles_corruption_lookup_and_migration() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let proj = tmp.path().join("proj");
    fs::create_dir_all(&proj).unwrap();
    let state_dir = get_install_state_dir(root);
    fs::create_dir_all(&state_dir).unwrap();
    let single = get_install_registry_path(root);

    // Malformed JSON
    fs::write(&single, b"{bad").unwrap();
    assert!(
        read_install_registry_state(root)
            .warning
            .contains("Malformed JSON")
    );

    // Missing installs array
    fs::write(&single, br#"{"version":3}"#).unwrap();
    assert!(
        read_install_registry_state(root)
            .warning
            .contains("Missing installs")
    );

    // Corrupt record entry
    fs::write(&single, br#"{"version":3,"installs":[42]}"#).unwrap();
    assert!(
        read_install_registry_state(root)
            .warning
            .contains("Corrupt record")
    );

    // Valid BOM-prefixed legacy file
    let first = sample_managed("rec1", &proj);
    let legacy = json!({
        "version": 3,
        "installs": [serde_json::to_value(RegistryRecord::Managed(first.clone())).unwrap()]
    });
    fs::write(&single, format!("\u{feff}{legacy}")).unwrap();
    assert_eq!(
        read_install_registry_state(root).state,
        RegistryStateKind::Ok
    );
    assert_eq!(get_install_record_by_id(root, "rec1").unwrap().id, "rec1");
    assert!(get_install_record_by_id(root, "absent").is_none());

    // update_install_registry rejects invalid records
    let mut invalid = sample_managed("bad", &proj);
    invalid.schema = 1;
    let rejected = update_install_registry(root, invalid);
    assert!(!rejected.ok);

    // update_install_registry migrates legacy single file to directory layout
    let second = sample_managed("rec2", &proj);
    let out = update_install_registry(root, second);
    assert!(out.ok);
    assert!(get_install_registry_dir(root).is_dir());
    assert_eq!(read_install_registry(root).installs.len(), 2);

    // Saving a smaller registry removes stale json files while preserving _meta.json
    let mut trimmed = InstallRegistry::default();
    trimmed.installs.push(RegistryRecord::Managed(first));
    save_install_registry(root, &trimmed).unwrap();
    assert!(get_install_registry_dir(root).join("rec1.json").is_file());
    assert!(!get_install_registry_dir(root).join("rec2.json").exists());
    assert!(
        get_install_registry_dir(root)
            .join(REGISTRY_META_NAME)
            .is_file()
    );
}

#[test]
fn quarantine_complete_and_journal_restore_preserve_expected_state() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let proj = tmp.path().join("proj");
    fs::create_dir_all(&proj).unwrap();

    // No registry/journal to move or restore
    assert_eq!(move_corrupt_registry(root).unwrap(), "");
    assert!(!restore_registry_journal(root).unwrap());
    assert!(!repair_interrupted_generation(root).unwrap());

    // Quarantine legacy single file
    let single = get_install_registry_path(root);
    fs::create_dir_all(get_install_state_dir(root)).unwrap();
    fs::write(&single, b"{}").unwrap();
    let q_single = move_corrupt_registry(root).unwrap();
    assert!(Path::new(&q_single).is_file());
    assert!(!single.exists());

    // Quarantine directory registry
    let rec = sample_managed("keep1", &proj);
    let mut reg = InstallRegistry::default();
    reg.installs.push(RegistryRecord::Managed(rec));
    save_install_registry(root, &reg).unwrap();
    let q_dir = move_corrupt_registry(root).unwrap();
    assert!(Path::new(&q_dir).is_dir());

    // complete_registry_generation clears _writing.json and tx file
    let dir = get_install_registry_dir(root);
    fs::create_dir_all(&dir).unwrap();
    let marker = dir.join(REGISTRY_WRITING_MARKER_NAME);
    let tx = get_install_state_dir(root).join(REGISTRY_TX_NAME);
    fs::write(&marker, b"{}").unwrap();
    fs::write(&tx, b"{}").unwrap();
    complete_registry_generation(root).unwrap();
    assert!(!marker.exists());
    assert!(!tx.exists());

    // restore_registry_journal with had_directory=true restores backup files
    let backup = get_install_state_dir(root).join("install-registry-backup-gen1.d");
    fs::create_dir_all(&backup).unwrap();
    fs::write(backup.join("orig.json"), br#"{"ok":true}"#).unwrap();
    let journal = RegistryTransactionJournal {
        generation: "gen1".to_owned(),
        had_directory: true,
        before_files: vec![JournalFileEntry {
            name: "orig.json".to_owned(),
            sha256: "0".repeat(64),
        }],
        intended_files: Vec::new(),
    };
    fs::write(&tx, serde_json::to_vec(&journal).unwrap()).unwrap();
    assert!(restore_registry_journal(root).unwrap());
    assert!(dir.join("orig.json").is_file());
    assert!(!tx.exists());
    assert!(!backup.exists());

    // restore_registry_journal with had_directory=false removes active dir and tx
    let journal2 = RegistryTransactionJournal {
        generation: "gen2".to_owned(),
        had_directory: false,
        before_files: Vec::new(),
        intended_files: Vec::new(),
    };
    fs::write(&tx, serde_json::to_vec(&journal2).unwrap()).unwrap();
    assert!(restore_registry_journal(root).unwrap());
    assert!(!dir.exists());
    assert!(!tx.exists());

    // Malformed journal returns error
    fs::write(&tx, b"{bad").unwrap();
    assert!(restore_registry_journal(root).is_err());
}
