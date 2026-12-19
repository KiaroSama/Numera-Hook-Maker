use super::*;
use crate::registry::model::{InstallRegistry, RegistryRecord};
use crate::registry::storage::save_install_registry;
use serde_json::json;
use std::fs;

#[test]
fn text_boundary_matching_and_sync_root_filtering_work_without_false_positives() {
    assert!(!test_text_names_root("", "/tmp/numera"));
    assert!(!test_text_names_root("abc", "   "));
    assert!(test_text_names_root(
        r#"{"root":"C:\\Numera"}"#,
        r"C:\Numera"
    ));
    assert!(test_text_names_root("path=/tmp/numera/sub", "/tmp/numera"));
    assert!(!test_text_names_root(
        "path=/tmp/numera-browser/sub",
        "/tmp/numera"
    ));

    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("sync-hooks.json");
    assert!(get_sync_config_roots(&cfg).is_empty());

    fs::write(
        &cfg,
        serde_json::to_vec(&json!({
            "profiles": [
                {
                    "id": "disabled",
                    "enabled": false,
                    "routes": [
                        { "enabled": true, "source": { "root": "/nope/a" }, "destination": { "root": "/nope/b" } }
                    ]
                },
                {
                    "id": "active",
                    "enabled": true,
                    "routes": [
                        { "enabled": false, "source": { "root": "/skip/a" }, "destination": { "root": "/skip/b" } },
                        { "enabled": true, "source": { "root": "/keep/a/" }, "destination": { "root": "/keep/b" } },
                        { "enabled": true, "source": { "root": "/keep/a" }, "destination": { "root": "/keep/c" } }
                    ]
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();
    let roots = get_sync_config_roots(&cfg);
    let expected: Vec<String> = ["/keep/a", "/keep/b", "/keep/c"]
        .into_iter()
        .map(trim_trailing_dir_sep)
        .collect();
    assert_eq!(roots, expected);
}

#[test]
fn relocation_candidates_discovery_config_update_and_sync_only_relocate() {
    let tmp = tempfile::tempdir().unwrap();
    let tool = tmp.path().join("tool");
    let live = tmp.path().join("live");
    let parent_new = tmp.path().join("moved");
    let found_dir = parent_new.join("missing-proj");
    let old_dir = tmp.path().join("missing-proj");
    fs::create_dir_all(&tool).unwrap();
    fs::create_dir_all(&live).unwrap();
    fs::create_dir_all(&found_dir).unwrap();

    let cfg = tool.join("sync-hooks.json");
    let old_str = old_dir.to_string_lossy().into_owned();
    let found_str = found_dir.to_string_lossy().into_owned();
    fs::write(
        &cfg,
        serde_json::to_vec(&json!({
            "profiles": [
                {
                    "id": "p1",
                    "enabled": true,
                    "routes": [
                        {
                            "id": "r1",
                            "enabled": true,
                            "source": { "root": old_str, "name": "missing-proj" },
                            "destination": { "root": live.to_string_lossy().into_owned(), "name": "live" }
                        }
                    ]
                }
            ]
        }))
        .unwrap(),
    )
    .unwrap();

    // Missing root from sync config is discovered as a relocation candidate
    let cands = get_relocation_candidates(&tool, &cfg);
    assert_eq!(cands.len(), 1);
    assert!(cands[0].has_sync_routes);
    assert!(!cands[0].is_alias);
    assert!(cands[0].records.is_empty());

    // Auto-discovery locates leaf folder under search_roots
    let matches = find_relocated_project_root(&old_str, &[parent_new]);
    assert_eq!(matches.len(), 1);
    assert!(paths_equal_platform(&matches[0], &found_str));

    // Missing config returns default update outcome
    let missing_cfg = tool.join("absent.json");
    assert_eq!(
        update_sync_config_root(&missing_cfg, &old_str, &found_str, false).unwrap(),
        SyncConfigUpdateOutcome::default()
    );

    // Sync-routes-only relocation updates root and records alias
    let outcome = invoke_project_relocation(&old_str, &found_str, &[], &tool, &cfg, true);
    assert_eq!(outcome.config_change.roots, 1);
    assert_eq!(outcome.config_change.profiles, 1);
    let updated: Value = serde_json::from_slice(&fs::read(&cfg).unwrap()).unwrap();
    let aliases = updated["profiles"][0]["routes"][0]["source"]["aliases"]
        .as_array()
        .unwrap();
    assert_eq!(aliases.len(), 1);

    // Failing hook reinstall refuses to repoint sync routes
    let bad_rec = InstallRecord {
        id: "bad1".to_owned(),
        schema: 2,
        friendly_name: "Unknown-Hook-That-Fails".to_owned(),
        scope: "project".to_owned(),
        target_project_root: old_str.clone(),
        ..InstallRecord::default()
    };
    let mut reg = InstallRegistry::default();
    reg.installs.push(RegistryRecord::Managed(bad_rec.clone()));
    save_install_registry(&tool, &reg).unwrap();
    let refused = invoke_project_relocation(&found_str, &old_str, &[bad_rec], &tool, &cfg, false);
    assert_eq!(refused.config_change.roots, 0);
    assert!(!refused.failures.is_empty());
}
