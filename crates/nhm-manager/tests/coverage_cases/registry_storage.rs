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
fn directory_lookup_uses_matching_record_id_and_legacy_extension_case() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let dir = get_install_registry_dir(root);
    fs::create_dir_all(&dir).unwrap();
    let record = sample_managed("actual-id", root);
    let value = serde_json::to_value(RegistryRecord::Managed(record)).unwrap();
    fs::write(
        dir.join("wrong-id.json"),
        serde_json::to_vec(&value).unwrap(),
    )
    .unwrap();
    fs::write(
        get_install_registry_path(root),
        serde_json::to_vec(&json!({"version": 3, "installs": [value.clone()]})).unwrap(),
    )
    .unwrap();
    assert!(get_install_record_by_id(root, "wrong-id").is_none());
    assert!(get_install_record_by_id(root, "actual-id").is_none());

    fs::write(
        dir.join("actual-id.JsOn"),
        serde_json::to_vec(&value).unwrap(),
    )
    .unwrap();
    assert_eq!(
        get_install_record_by_id(root, "actual-id").unwrap().id,
        "actual-id"
    );
}

#[cfg(not(windows))]
#[test]
fn update_reuses_existing_mixed_case_record_filename() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let mut record = sample_managed("mixed", root);
    assert!(update_install_registry(root, record.clone()).ok);
    let dir = get_install_registry_dir(root);
    let canonical = dir.join("mixed.json");
    let legacy = dir.join("MIXED.JSON");
    fs::rename(&canonical, &legacy).unwrap();
    assert_eq!(get_install_record_by_id(root, "mixed").unwrap().id, "mixed");
    record.last_reason = "updated".to_owned();
    let outcome = update_install_registry(root, record);
    assert!(outcome.ok, "{}", outcome.warning);
    assert!(!canonical.exists());
    assert!(legacy.exists());
    assert_eq!(
        get_install_record_by_id(root, "mixed").unwrap().last_reason,
        "updated"
    );
    assert_eq!(read_install_registry(root).installs.len(), 1);
}

#[test]
fn registry_generation_preserves_unchanged_file_times_and_writes_changes() {
    use std::fs::FileTimes;
    use std::time::{Duration, SystemTime};

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let first = RegistryRecord::Managed(sample_managed("first", root));
    let second = RegistryRecord::Managed(sample_managed("second", root));
    let stale = RegistryRecord::Managed(sample_managed("stale", root));
    let mut registry = InstallRegistry::default();
    registry.installs.extend([first, second, stale]);
    save_install_registry(root, &registry).unwrap();

    let first_path = record_path(root, "first").unwrap();
    let meta_path = get_install_registry_dir(root).join(REGISTRY_META_NAME);
    let modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1_500_000_000);
    for path in [&first_path, &meta_path] {
        OpenOptions::new()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(FileTimes::new().set_modified(modified))
            .unwrap();
    }
    let first_modified = fs::metadata(&first_path).unwrap().modified().unwrap();
    let meta_modified = fs::metadata(&meta_path).unwrap().modified().unwrap();
    let first_bytes = fs::read(&first_path).unwrap();
    let RegistryRecord::Managed(second) = &mut registry.installs[1] else {
        panic!("expected managed fixture record")
    };
    second.last_reason = "updated".into();
    registry.installs.pop();
    save_install_registry(root, &registry).unwrap();

    assert_eq!(fs::read(&first_path).unwrap(), first_bytes);
    assert_eq!(
        fs::metadata(&first_path).unwrap().modified().unwrap(),
        first_modified
    );
    assert_eq!(
        fs::metadata(&meta_path).unwrap().modified().unwrap(),
        meta_modified
    );
    assert_eq!(
        get_install_record_by_id(root, "second")
            .unwrap()
            .last_reason,
        "updated"
    );
    assert!(!record_path(root, "stale").unwrap().exists());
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

    // Unverifiable markers must remain intact.
    let dir = get_install_registry_dir(root);
    fs::create_dir_all(&dir).unwrap();
    let marker = dir.join(REGISTRY_WRITING_MARKER_NAME);
    let tx = get_install_state_dir(root).join(REGISTRY_TX_NAME);
    fs::write(&marker, b"{}").unwrap();
    fs::write(&tx, b"{}").unwrap();
    assert!(complete_registry_generation(root).is_err());
    assert!(restore_registry_journal(root).is_err());
    assert!(marker.exists() && tx.exists());
    fs::remove_file(marker).unwrap();
    assert!(restore_registry_journal(root).is_err());
}

fn record_text(record: &RegistryRecord) -> String {
    serde_json::to_string_pretty(record).unwrap()
}

fn sha(raw: &str) -> String {
    nhm_core::hash::sha256_hex(raw.as_bytes())
}

fn entries(files: &[(&str, &str)]) -> Vec<Value> {
    files
        .iter()
        .map(|(name, raw)| json!({"name":name, "sha256":sha(raw)}))
        .collect()
}

#[test]
fn delta_journal_keeps_previous_view_recovers_on_write_and_preserves_failed_bytes() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let records: Vec<_> = ["keep", "change", "delete"]
        .map(|id| RegistryRecord::Managed(sample_managed(id, root)))
        .into_iter()
        .collect();
    let registry = InstallRegistry {
        installs: records,
        ..InstallRegistry::default()
    };
    save_install_registry(root, &registry).unwrap();
    let dir = get_install_registry_dir(root);
    let meta = fs::read_to_string(dir.join(REGISTRY_META_NAME)).unwrap();
    let keep = fs::read_to_string(dir.join("keep.json")).unwrap();
    let old = fs::read_to_string(dir.join("change.json")).unwrap();
    let deleted = fs::read_to_string(dir.join("delete.json")).unwrap();
    let mut changed = sample_managed("change", root);
    changed.last_reason = "uncommitted".to_owned();
    let changed = record_text(&RegistryRecord::Managed(changed));
    let added = record_text(&RegistryRecord::Managed(sample_managed("added", root)));
    let before = [
        ("_meta.json", meta.as_str()),
        ("keep.json", keep.as_str()),
        ("change.json", old.as_str()),
        ("delete.json", deleted.as_str()),
    ];
    let after = [
        ("_meta.json", meta.as_str()),
        ("keep.json", keep.as_str()),
        ("change.json", changed.as_str()),
        ("added.json", added.as_str()),
    ];
    let tx = get_install_state_dir(root).join(REGISTRY_TX_NAME);
    let journal = json!({
        "schema":2, "generation":"a".repeat(32), "hadDirectory":true,
        "beforeFiles":entries(&before), "intendedFiles":entries(&after),
        "changes":[{"name":"change.json","before":old},{"name":"delete.json","before":deleted},{"name":"added.json","before":null}]
    });
    fs::write(&tx, serde_json::to_vec(&journal).unwrap()).unwrap();
    fs::write(dir.join("change.json"), &changed).unwrap();
    fs::remove_file(dir.join("delete.json")).unwrap();
    // The first two changes landed, but the new record has not been created.
    assert!(complete_registry_generation(root).is_err());
    assert!(tx.exists());
    let loaded = read_install_registry_state(root);
    assert_eq!(loaded.state, RegistryStateKind::Ok);
    assert_eq!(loaded.registry.installs.len(), 3);
    assert!(get_install_record_by_id(root, "delete").is_some());
    assert!(get_install_record_by_id(root, "added").is_none());
    assert_ne!(
        get_install_record_by_id(root, "change")
            .unwrap()
            .last_reason,
        "uncommitted"
    );
    // A modified preimage cannot become authoritative or be used for rollback.
    let mut tampered = journal.clone();
    tampered["changes"][0]["before"] = json!("bad preimage");
    fs::write(&tx, serde_json::to_vec(&tampered).unwrap()).unwrap();
    assert_eq!(
        read_install_registry_state(root).state,
        RegistryStateKind::Corrupt
    );
    assert!(restore_registry_journal(root).is_err());
    assert_eq!(
        fs::read_to_string(dir.join("change.json")).unwrap(),
        changed
    );
    fs::write(&tx, serde_json::to_vec(&journal).unwrap()).unwrap();
    // The next ordinary update restores the last committed state first.
    let update = update_install_registry(root, sample_managed("fresh", root));
    assert!(update.ok, "{}", update.warning);
    assert!(!tx.exists());
    assert_eq!(fs::read_to_string(dir.join("change.json")).unwrap(), old);
    assert_eq!(
        fs::read_to_string(dir.join("delete.json")).unwrap(),
        deleted
    );
    assert_eq!(fs::read_to_string(dir.join("keep.json")).unwrap(), keep);
    assert!(get_install_record_by_id(root, "fresh").is_some());
    assert!(!restore_registry_journal(root).unwrap());
    let failed: Vec<_> = fs::read_dir(get_install_state_dir(root))
        .unwrap()
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|p| {
            p.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("install-registry-failed-")
        })
        .collect();
    assert_eq!(failed.len(), 1);
    assert_eq!(
        fs::read_to_string(failed[0].join("change.json")).unwrap(),
        changed
    );
    assert!(!failed[0].join("keep.json").exists());
}

#[test]
fn first_transaction_and_future_schema_remain_fail_closed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let state = get_install_state_dir(root);
    fs::create_dir_all(&state).unwrap();
    let single = get_install_registry_path(root);
    let old = RegistryRecord::Managed(sample_managed("legacy", root));
    let legacy = serde_json::to_vec(&json!({"version":1,"installs":[old]})).unwrap();
    fs::write(&single, &legacy).unwrap();
    let tx = state.join(REGISTRY_TX_NAME);
    let meta = r#"{"version":3}"#;
    let journal = json!({"schema":2,"generation":"b".repeat(32),"hadDirectory":false,"beforeFiles":[],"intendedFiles":entries(&[("_meta.json",meta)]),"changes":[{"name":"_meta.json","before":null}]});
    fs::write(&tx, serde_json::to_vec(&journal).unwrap()).unwrap();
    let view = read_install_registry_state(root);
    assert_eq!(view.state, RegistryStateKind::Ok);
    assert_eq!(view.registry.installs.len(), 1);
    assert!(!get_install_registry_dir(root).exists());
    assert!(restore_registry_journal(root).unwrap());
    assert_eq!(fs::read(&single).unwrap(), legacy);
    assert!(update_install_registry(root, sample_managed("new", root)).ok);
    let dir = get_install_registry_dir(root);
    fs::write(dir.join(REGISTRY_META_NAME), br#"{"version":999}"#).unwrap();
    let previous = fs::read(dir.join("legacy.json")).unwrap();
    assert!(!update_install_registry(root, sample_managed("newer", root)).ok);
    assert!(save_install_registry(root, &InstallRegistry::default()).is_err());
    assert_eq!(fs::read(dir.join("legacy.json")).unwrap(), previous);
    assert_eq!(
        fs::read(dir.join(REGISTRY_META_NAME)).unwrap(),
        br#"{"version":999}"#
    );
    assert!(!tx.exists());
}

#[test]
fn duplicate_snapshot_and_failed_deletion_cannot_activate() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let first = RegistryRecord::Managed(sample_managed("first", root));
    let second = RegistryRecord::Managed(sample_managed("FIRST", root));
    let duplicated = InstallRegistry {
        installs: vec![first.clone(), second],
        ..InstallRegistry::default()
    };
    assert!(save_install_registry(root, &duplicated).is_err());
    assert!(!get_install_registry_dir(root).exists());
    save_install_registry(
        root,
        &InstallRegistry {
            installs: vec![first],
            ..InstallRegistry::default()
        },
    )
    .unwrap();
    let dir = get_install_registry_dir(root);
    let meta = fs::read_to_string(dir.join(REGISTRY_META_NAME)).unwrap();
    let raw = fs::read_to_string(dir.join("first.json")).unwrap();
    let tx = get_install_state_dir(root).join(REGISTRY_TX_NAME);
    let marker = json!({"schema":2,"generation":"c".repeat(32),"hadDirectory":true,
        "beforeFiles":entries(&[("_meta.json",&meta),("first.json",&raw)]),
        "intendedFiles":entries(&[("_meta.json",&meta)]),
        "changes":[{"name":"first.json","before":raw}]});
    fs::write(&tx, serde_json::to_vec(&marker).unwrap()).unwrap();
    assert!(complete_registry_generation(root).is_err());
    assert!(get_install_record_by_id(root, "first").is_some());
    fs::remove_file(dir.join("first.json")).unwrap();
    assert!(get_install_record_by_id(root, "first").is_some());
    complete_registry_generation(root).unwrap();
    assert!(!tx.exists());
    assert!(read_install_registry(root).installs.is_empty());
}

#[test]
fn unsupported_record_remains_visible_but_cannot_be_overwritten_by_ordinary_update() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let record = sample_managed("future", root);
    assert!(update_install_registry(root, record.clone()).ok);
    let path = record_path(root, "future").unwrap();
    let mut raw: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    raw["schema"] = json!(99);
    let bytes = serde_json::to_vec(&raw).unwrap();
    fs::write(&path, &bytes).unwrap();
    let view = read_install_registry_state(root);
    assert_eq!(view.state, RegistryStateKind::Ok);
    assert_eq!(view.registry.installs[0].as_managed().unwrap().schema, 99);
    assert!(!update_install_registry(root, record).ok);
    assert!(save_install_registry(root, &InstallRegistry::default()).is_err());
    assert_eq!(fs::read(path).unwrap(), bytes);
}

#[test]
fn redirected_or_wrong_type_registry_paths_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let first = sample_managed("first", root);
    assert!(update_install_registry(root, first.clone()).ok);
    let dir = get_install_registry_dir(root);
    let original = fs::read(dir.join("first.json")).unwrap();
    fs::create_dir(dir.join("unexpected.json")).unwrap();
    assert!(save_install_registry(root, &InstallRegistry::default()).is_err());
    assert_eq!(fs::read(dir.join("first.json")).unwrap(), original);
    fs::remove_dir(dir.join("unexpected.json")).unwrap();
    #[cfg(unix)]
    {
        let outside = root.join("outside.json");
        fs::write(&outside, &original).unwrap();
        std::os::unix::fs::symlink(&outside, dir.join("linked.json")).unwrap();
        assert!(save_install_registry(root, &InstallRegistry::default()).is_err());
        assert!(!update_install_registry(root, sample_managed("linked", root)).ok);
        assert_eq!(fs::read(outside).unwrap(), original);
        fs::remove_file(dir.join("linked.json")).unwrap();
        fs::rename(dir.join(REGISTRY_META_NAME), dir.join("_META.JSON")).unwrap();
        fs::write(dir.join("_META.JSON"), br#"{"version":999}"#).unwrap();
        assert!(!update_install_registry(root, first).ok);
        assert!(!dir.join(REGISTRY_META_NAME).exists());
    }
}

#[test]
fn regression_registry_growth() {
    let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let dir = temp.path();
    let record = dir.join("record.json");
    let meta = dir.join(REGISTRY_META_NAME);
    let check =
        |bytes, metadata, limit| verify_growth_with_limits(dir, &record, bytes, metadata, 2, limit);
    assert!(check(6, 4, 10).is_ok());
    assert!(check(7, 4, 10).is_err());
    fs::write(&meta, b"1234").unwrap();
    fs::write(&record, b"12345").unwrap();
    fs::write(dir.join("other.lock"), [0; 100]).unwrap();
    assert!(check(6, 0, 10).is_ok());
    assert!(check(7, 0, 10).is_err());
    assert_eq!(fs::read(&record).unwrap(), b"12345");
    fs::write(dir.join("peer.JSON"), b"1").unwrap();
    assert!(check(6, 0, 100).is_err());
    assert!(check(4, 0, 3).is_ok());
    fs::remove_file(&meta).unwrap();
    assert!(check(4, 1, 100).is_err());
}

#[test]
fn regression_fleet_journal_io() {
    let tmp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let root = tmp.path();
    let mut registry = InstallRegistry::default();
    for i in 0..10 {
        let mut sample = sample_managed(&format!("record-{i}"), root);
        sample.origin = "hookMaker".into();
        registry.upsert_managed(sample);
    }
    save_install_registry(root, &registry).unwrap();
    let baseline = read_install_registry(root);
    let reset = || {
        journal::READS.set(0);
        journal::CHECKS.set(0);
        journal::WRITES.set(0);
    };
    reset();
    save_install_registry(root, &baseline).unwrap();
    assert_eq!(journal::READS.get(), 11);
    assert_eq!(journal::CHECKS.get(), 11);
    assert_eq!(journal::WRITES.get(), 0);
    assert_eq!(journal::DELTAS.get(), 0);
    let mut changed = baseline.clone();
    let RegistryRecord::Managed(first) = &mut changed.installs[0] else {
        panic!("managed")
    };
    first.last_reason = "repair".into();
    reset();
    journal::INTERRUPT.set(true);
    let error = save_install_registry(root, &changed).unwrap_err();
    assert!(error.contains("Simulated interruption"), "{error}");
    assert_eq!(journal::CHECKS.get(), 11);
    assert_eq!(journal::DELTAS.get(), 1);
    assert_eq!(journal::WRITES.get(), 2, "one journal, one changed file");
    assert_eq!(read_install_registry(root).installs, baseline.installs);
    assert!(restore_registry_journal(root).unwrap());
    assert_eq!(read_install_registry(root).installs, baseline.installs);
    save_install_registry(root, &changed).unwrap();
    assert_eq!(read_install_registry(root).installs, changed.installs);
}

#[test]
fn registry_rejects_stale_and_incomplete_legacy_migration_rows() {
    let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let root = temp.path();
    let mut old = sample_managed("legacy", root);
    old.origin = "hookMaker".into();
    assert!(update_install_registry(root, old).ok);
    let prior = get_install_record_by_id(root, "legacy").unwrap();
    let mut replacement = prior.clone();
    replacement.id = "new".into();
    let mut incomplete = replacement.clone();
    incomplete.clients.clear();
    let result = replace_legacy_binding(root, &prior, incomplete);
    assert!(!result.ok && result.warning.contains("partial"));
    let mut changed = prior.clone();
    changed.last_reason = "unreviewed".into();
    assert!(
        replace_legacy_binding(root, &changed, replacement.clone())
            .warning
            .contains("changed")
    );
    let mut missing = prior.clone();
    missing.id = "missing".into();
    assert!(
        replace_legacy_binding(root, &missing, replacement.clone())
            .warning
            .contains("disappeared")
    );
    assert!(get_install_record_by_id(root, "new").is_none());
    assert_eq!(get_install_record_by_id(root, "legacy").unwrap(), prior);
    assert!(replace_legacy_binding(root, &prior, replacement).ok);
    assert!(get_install_record_by_id(root, "legacy").is_none());
    assert!(get_install_record_by_id(root, "new").is_some());
}

#[test]
fn registry_rejects_duplicate_legacy_identity_and_quarantine_during_transaction() {
    let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    let root = temp.path();
    let path = get_install_registry_path(root);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    let record = sample_managed("legacy", root);
    let mut duplicate = record.clone();
    duplicate.id = "LEGACY".into();
    for installs in [
        json!([record, duplicate]),
        json!([{"id":"legacy","friendlyName":""}]),
        json!([{"id":"legacy","friendlyName":"Name","clients":42}]),
    ] {
        let text = json!({"version":"1","installs":installs}).to_string();
        fs::write(&path, &text).unwrap();
        assert_eq!(
            read_install_registry_state(root).state,
            RegistryStateKind::Corrupt
        );
        assert!(!update_install_registry(root, sample_managed("new", root)).ok);
        assert_eq!(fs::read_to_string(&path).unwrap(), text);
    }
    assert!(complete_registry_generation(root).is_err());
    fs::write(
        get_install_state_dir(root).join(REGISTRY_TX_NAME),
        "bad marker",
    )
    .unwrap();
    assert!(
        move_corrupt_record(root, "legacy")
            .unwrap_err()
            .contains("Recover")
    );
    assert!(move_corrupt_registry(root).unwrap_err().contains("Recover"));
    assert!(path.is_file());
}
