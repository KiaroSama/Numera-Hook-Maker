use super::*;
use serde_json::json;

#[test]
fn read_small_json_handles_missing_dir_empty_bom_and_invalid() {
    let dir = tempfile::tempdir().expect("tempdir");
    assert_eq!(read_small_json(&dir.path().join("missing.json")), None);
    assert_eq!(read_small_json(dir.path()), None);

    let empty = dir.path().join("empty.json");
    std::fs::write(&empty, "").expect("write empty");
    assert_eq!(read_small_json(&empty), None);

    let invalid = dir.path().join("invalid.json");
    std::fs::write(&invalid, "{broken").expect("write invalid");
    assert_eq!(read_small_json(&invalid), None);

    let bom = dir.path().join("bom.json");
    std::fs::write(&bom, "\u{feff}{\"ok\":true}").expect("write bom");
    assert_eq!(read_small_json(&bom), Some(json!({"ok": true})));
}

#[test]
fn same_normalized_root_respects_platform_case_rules() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().to_string_lossy().into_owned();
    assert!(same_normalized_root(&root, &root));
    assert!(!same_normalized_root(
        &root,
        &dir.path().join("other").to_string_lossy()
    ));

    if cfg!(windows) {
        assert!(same_normalized_root(
            &root.to_lowercase(),
            &root.to_uppercase()
        ));
    } else {
        let lower = root.to_lowercase();
        let upper = root.to_uppercase();
        if lower != upper {
            assert!(!same_normalized_root(&lower, &upper));
        }
    }
}

#[test]
fn extract_cbm_entry_respects_scope_case_and_disabled_flags() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path().to_string_lossy().into_owned();

    assert_eq!(
        extract_cbm_entry_from_json(&json!(["not-an-object"]), ConfigScope::Any, &root),
        Ok(None)
    );

    let mut projects = serde_json::Map::new();
    projects.insert(
        "relative/path".to_owned(),
        json!({
            "mcpServers": {
                "codebase-memory-mcp": { "command": "relative-ignored" }
            }
        }),
    );
    projects.insert(
        root.clone(),
        json!({
            "mcpServers": {
                "Codebase-Memory-mcp": { "command": "local-cbm" }
            }
        }),
    );
    let mut doc_map = serde_json::Map::new();
    doc_map.insert(
        "mcpServers".to_owned(),
        json!({ "codebase-memory-mcp": { "command": "global-cbm" } }),
    );
    doc_map.insert("projects".to_owned(), Value::Object(projects));
    let doc = Value::Object(doc_map);

    assert_eq!(
        extract_cbm_entry_from_json(&doc, ConfigScope::Local, &root),
        Ok(Some(json!({ "command": "local-cbm" })))
    );
    assert_eq!(
        extract_cbm_entry_from_json(&doc, ConfigScope::Server, &root),
        Ok(Some(json!({ "command": "global-cbm" })))
    );
    assert_eq!(
        extract_cbm_entry_from_json(&doc, ConfigScope::Any, &root),
        Ok(Some(json!({ "command": "local-cbm" })))
    );

    let mut disabled_projects = serde_json::Map::new();
    disabled_projects.insert(
        root.clone(),
        json!({
            "mcpServers": {
                "Codebase-Memory-mcp": { "command": "local-cbm", "enabled": false }
            }
        }),
    );
    let mut disabled_map = serde_json::Map::new();
    disabled_map.insert("projects".to_owned(), Value::Object(disabled_projects));
    let disabled_doc = Value::Object(disabled_map);
    assert_eq!(
        extract_cbm_entry_from_json(&disabled_doc, ConfigScope::Local, &root),
        Err(())
    );
    assert_eq!(
        extract_cbm_entry_from_json(&disabled_doc, ConfigScope::Server, &root),
        Ok(None)
    );
}
