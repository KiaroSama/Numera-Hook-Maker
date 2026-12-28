use super::*;
use serde_json::json;

fn write_skill(folder: &Path, name: &str) {
    fs::create_dir_all(folder).unwrap();
    fs::write(
        folder.join("SKILL.md"),
        format!("---\nname: {name}\ndescription: Drawing reference\n---\n"),
    )
    .unwrap();
}

#[test]
fn skills_catalog_inventory_roundtrips_isolated_sources_and_rebuilds_after_definition_edit() {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("codex");
    let config_file = home.join("config.toml");
    let cached = home.join("plugins/cache/studio/palette/1.0/skills/paint");
    let standalone = home.join("skills/local");
    let shared = root.path().join("shared/template");
    let library = root.path().join("library/archive");
    for (folder, name) in [
        (&cached, "palette"),
        (&standalone, "local"),
        (&shared, "template"),
        (&library, "reference"),
    ] {
        write_skill(folder, name);
    }
    fs::write(
        &config_file,
        format!(
            "[plugins.\"palette@studio\"]\nenabled = true\n\n[[skills.config]]\npath = {:?}\nenabled = false\n",
            standalone.join("SKILL.md").display().to_string()
        ),
    )
    .unwrap();
    let config = SkillDiscoveryConfig {
        client: "codex".into(),
        codex_home: home.display().to_string(),
        codex_config: config_file.display().to_string(),
        codex_shared_dir: shared.parent().unwrap().display().to_string(),
        ..SkillDiscoveryConfig::default()
    };
    let state = root.path().join("state");
    let path = state.join("index.txt");
    let library_path = library.parent().unwrap().display().to_string();
    let inputs = IndexBuildInputs {
        index_path: &path,
        index_config_hash: "catalog-fixture",
        index_ttl_minutes: 60,
        plugin_root: "",
        has_plugin_root: false,
        library_dir: &library_path,
        has_library: true,
        state_dir: &state,
        discovery: &config,
        cwd: root.path().to_str().unwrap(),
    };

    assert!(read_skill_index(&inputs).is_none());
    let built = build_skill_index(&inputs);
    let loaded = read_skill_index(&inputs).unwrap();
    for index in [&built, &loaded] {
        assert!(index.install_known);
        assert!(index.partial.is_empty(), "{:?}", index.partial);
        assert_eq!(index.install_keys, ["palette@studio"]);
        assert_eq!(index.library.len(), 1);
        assert_eq!(index.library[0].name, "reference");
        assert_eq!(index.plugin.len(), 3);
        let installed = index.plugin.iter().find(|x| x.name == "palette").unwrap();
        assert_eq!(installed.version, "1.0");
        assert_eq!(installed.invocation, "palette");
        assert_eq!(installed.installation_key, "palette@studio");
        assert_eq!(installed.status, "enabled");
        assert!(!installed.definition_hash.is_empty());
        assert!(
            index
                .plugin
                .iter()
                .any(|s| s.source == "codex-shared" && s.name == "template")
        );
        assert!(
            index
                .plugin
                .iter()
                .any(|s| s.source == "codex-skills" && s.name == "local" && s.status == "disabled")
        );
    }

    assert!(
        read_skill_index(&IndexBuildInputs {
            index_config_hash: "changed",
            ..inputs
        })
        .is_none()
    );
    write_skill(&cached, "palette-revised");
    assert!(
        read_skill_index(&inputs).is_none(),
        "definition edit invalidates cached state"
    );
    assert!(
        build_skill_index(&inputs)
            .plugin
            .iter()
            .any(|s| s.name == "palette-revised")
    );
}

#[test]
fn skills_catalog_contract_matches_a_usable_source_and_detects_stale_bytes() {
    let root = tempfile::tempdir().unwrap();
    let folder = root.path().join("palette");
    write_skill(&folder, "palette");
    let installed = DiscoveredSkill {
        name: "palette".into(),
        path: folder.display().to_string(),
        source: "codex-plugin".into(),
        installation_key: "palette@studio;palette@preview".into(),
        invocation: "palette".into(),
        version: "1.0".into(),
        ..DiscoveredSkill::default()
    };
    let path = folder.join("SKILL.md").display().to_string();
    let digest = get_discovery_skill_hash_within(&folder, None).to_ascii_uppercase();
    let valid = json!({
        "name":"palette","provider":"palette@studio","sha256":digest,
        "sources":[
            {"client":"claude","path":path,"package":"palette@studio"},
            {"client":"codex","path":"another-document","package":"palette@studio"},
            {"client":"codex","path":path,"package":"palette@preview"},
            {"client":"codex","path":path,"package":"palette@studio","invocation":"unrelated"},
            {"client":"codex","path":path,"package":"palette@studio","version":"2.0"},
            {"client":"codex","path":path,"package":"palette@studio","version":"byte-match checked 2026-12-19"}
        ]
    });
    assert!(test_skill_catalogue_contract(&installed, &valid, "codex"));
    let mut invalid = valid.clone();
    invalid["sha256"] = json!("not-a-digest");
    assert!(!test_skill_catalogue_contract(
        &installed, &invalid, "codex"
    ));
    write_skill(&folder, "different-content");
    assert!(!test_skill_catalogue_contract(&installed, &valid, "codex"));
}

#[test]
fn skills_catalog_reports_malformed_rows_and_retains_readable_neighbors() {
    let root = tempfile::tempdir().unwrap();
    let catalog = root.path().join("catalogue");
    fs::create_dir(&catalog).unwrap();
    fs::write(
        catalog.join("Skills-current.jsonl"),
        concat!(
            "\n{\n",
            "{\"category\":\"plugin\",\"name\":\"separate inventory\"}\n",
            "{\"name\":\"missing sources\"}\n",
            "{\"category\":\"skill\",\"name\":\"retained\",\"sources\":[]}\n",
        ),
    )
    .unwrap();
    fs::write(catalog.join("skills-old.jsonl"), [0xff]).unwrap();
    fs::write(catalog.join("notes.txt"), "not catalogue data").unwrap();
    let (records, partial) = read_skill_catalogue_contracts(root.path());
    assert_eq!(records.len(), 1);
    assert_eq!(records[0]["name"], "retained");
    assert_eq!(
        partial,
        [
            "catalogue file unreadable",
            "catalogue id missing",
            "catalogue record unreadable"
        ]
    );
}

#[test]
fn skills_catalog_drift_only_marks_removed_packages_when_inventory_is_known() {
    let root = tempfile::tempdir().unwrap();
    let catalog = root.path().join("catalogue");
    fs::create_dir(&catalog).unwrap();
    fs::write(
        root.path().join("global-skills-catalogue.md"),
        "Listed skill: `Known-Name`",
    )
    .unwrap();
    fs::write(
        catalog.join("plugins-current.jsonl"),
        concat!(
            "{\"client\":\"codex\",\"key\":\"still@studio\"}\n",
            "{\"client\":\"codex\",\"key\":\"gone@studio\"}\n",
            "{\"client\":\"claude\",\"key\":\"different-client@studio\"}\n",
        ),
    )
    .unwrap();
    let found = [" known-name ".to_owned(), "uncatalogued".to_owned()];
    let mut index = SkillIndex {
        install_keys: vec!["STILL@STUDIO".into()],
        ..SkillIndex::default()
    };
    let first = get_skill_catalogue_drift(root.path(), &found, &index, &[], "codex").unwrap();
    assert_eq!(first.missing, ["uncatalogued"]);
    assert!(first.removed.is_empty());

    index.install_known = true;
    let known = get_skill_catalogue_drift(root.path(), &found, &index, &[], "codex").unwrap();
    assert_eq!(known.missing, ["uncatalogued"]);
    assert_eq!(known.removed, ["gone@studio"]);
    assert_ne!(first.fingerprint, known.fingerprint);
    let findings = get_skill_drift_lines(Some(&known), root.path());
    assert_eq!(findings.len(), 2);
    assert!(findings[1].contains("gone@studio"));
    assert!(!findings.join("\n").contains("different-client"));
}
