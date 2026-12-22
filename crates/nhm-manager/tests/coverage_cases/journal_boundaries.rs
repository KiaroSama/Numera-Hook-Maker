use super::*;

fn fixture() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("journal-boundary-")
        .tempdir_in(env!("CARGO_MANIFEST_DIR"))
        .unwrap()
}

fn marker(root: &Path, value: Value) {
    let path = marker_path(root);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, value.to_string()).unwrap();
}

fn empty_meta() -> String {
    json!({"version": INSTALL_REGISTRY_SCHEMA_VERSION}).to_string()
}

#[test]
fn journal_rejects_malformed_and_conflicting_generations() {
    let temp = fixture();
    let root = temp.path();
    let path = marker_path(root);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, "{invalid").unwrap();
    assert!(read_transaction(root).err().unwrap().contains("Malformed"));
    marker(root, json!({"schema":2,"generation":"bad"}));
    assert!(read_transaction(root).err().unwrap().contains("corrupt"));
    let generation = "0123456789abcdef0123456789abcdef";
    marker(root, json!({"schema":17,"generation":generation}));
    assert!(read_transaction(root).err().unwrap().contains("schema"));
    let old = String::from("old bytes");
    let new = String::from("new bytes");
    let mut delta = Delta {
        schema: 2,
        generation: generation.to_owned(),
        had_directory: true,
        before_files: manifest(&Files::from([("a.json".into(), old.clone())])),
        intended_files: manifest(&Files::from([("A.json".into(), new.clone())])),
        changes: vec![],
    };
    assert!(verify_delta(&delta).unwrap_err().contains("casing"));
    delta.intended_files = manifest(&Files::from([("a.json".into(), new)]));
    delta.had_directory = false;
    assert!(verify_delta(&delta).unwrap_err().contains("origin"));
    delta.had_directory = true;
    assert!(verify_delta(&delta).unwrap_err().contains("preimages"));
    delta.changes.push(Change {
        name: "a.json".into(),
        before: Some(old),
    });
    assert!(verify_delta(&delta).is_ok());
    delta.before_files.push(JournalFileEntry {
        name: "a.JSON".into(),
        sha256: "a".repeat(64),
    });
    assert!(verify_delta(&delta).unwrap_err().contains("identity"));
    let too_many: Vec<_> = (0..=MAX_FILES)
        .map(|i| JournalFileEntry {
            name: format!("row-{i}.json"),
            sha256: "a".repeat(64),
        })
        .collect();
    assert!(
        verify_manifest(&too_many)
            .unwrap_err()
            .contains("collection")
    );
    assert!(
        read_text(&root.join("missing"), 5)
            .unwrap_err()
            .contains("Missing")
    );
    assert!(read_text(&path, 1).unwrap_err().contains("Oversized"));
    assert_eq!(meta_version(r#"{"version":"1"}"#).unwrap(), 1);
}

#[test]
fn journal_legacy_activation_and_missing_backup_are_distinct() {
    let temp = fixture();
    let root = temp.path();
    let dir = get_install_registry_dir(root);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(REGISTRY_META_NAME), empty_meta()).unwrap();
    let generation = "0123456789abcdef0123456789abcdef";
    let mut legacy = json!({"schema":1,"generation":generation,"hadDirectory":true,"beforeFiles":[],"expectedFiles":[],"expectedRecords":[]});
    marker(root, legacy.clone());
    assert!(previous(root).unwrap_err().contains("missing"));
    assert!(restore(root).unwrap_err().contains("missing"));
    assert!(marker_path(root).is_file());
    legacy["expectedFiles"] = json!(["_meta.json"]);
    legacy["expectedRecords"] = json!([{"name":"_meta.json","sha256":"a".repeat(64)}]);
    marker(root, legacy.clone());
    assert!(read_transaction(root).err().unwrap().contains("manifest"));
    legacy["hadDirectory"] = json!(false);
    legacy["expectedFiles"] = json!([]);
    legacy["expectedRecords"] = json!([]);
    marker(root, legacy.clone());
    assert_eq!(previous(root).unwrap().state, RegistryStateKind::Missing);
    fs::remove_file(dir.join(REGISTRY_META_NAME)).unwrap();
    assert!(activate(root).unwrap_err().contains("metadata"));
    fs::write(dir.join(REGISTRY_META_NAME), empty_meta()).unwrap();
    assert!(activate(root).is_ok());
    assert!(!marker_path(root).exists());
}

#[test]
fn journal_refuses_unexpected_live_files_and_preserves_marker() {
    let temp = fixture();
    let root = temp.path();
    let dir = get_install_registry_dir(root);
    fs::create_dir_all(&dir).unwrap();
    let meta = empty_meta();
    let intended = Files::from([(REGISTRY_META_NAME.to_owned(), meta.clone())]);
    let delta = Delta {
        schema: 2,
        generation: "0123456789abcdef0123456789abcdef".into(),
        had_directory: false,
        before_files: vec![],
        intended_files: manifest(&intended),
        changes: vec![Change {
            name: REGISTRY_META_NAME.to_owned(),
            before: None,
        }],
    };
    marker(root, serde_json::to_value(&delta).unwrap());
    fs::write(dir.join(REGISTRY_META_NAME), meta).unwrap();
    fs::write(dir.join("unrelated.json"), "unrelated user bytes").unwrap();
    assert!(
        previous(root)
            .unwrap_err()
            .contains("Unexpected registry file")
    );
    assert!(restore(root).is_err());
    assert_eq!(
        fs::read_to_string(dir.join("unrelated.json")).unwrap(),
        "unrelated user bytes"
    );
    assert!(marker_path(root).is_file());
    fs::remove_file(dir.join("unrelated.json")).unwrap();
    let single = get_install_registry_path(root);
    fs::write(&single, "{invalid").unwrap();
    assert!(previous(root).is_err());
    assert!(restore(root).unwrap_err().contains("previous legacy"));
    assert_eq!(fs::read_to_string(single).unwrap(), "{invalid");
    assert!(marker_path(root).is_file());
}
