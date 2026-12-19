use super::*;

#[test]
fn config_helpers_and_git_tag_creation_flags_behave_as_specified() {
    let mut cfg = HashMap::new();
    assert!(get_bool_config(&cfg, "FLAG", true));
    assert!(!get_bool_config(&cfg, "FLAG", false));
    assert_eq!(get_int_config(&cfg, "NUM", 7), 7);

    cfg.insert("FLAG".into(), "true".into());
    cfg.insert("NUM".into(), " 42 ".into());
    assert!(get_bool_config(&cfg, "FLAG", false));
    assert_eq!(get_int_config(&cfg, "NUM", 7), 42);
    cfg.insert("FLAG".into(), "false".into());
    cfg.insert("NUM".into(), "bad".into());
    assert!(!get_bool_config(&cfg, "FLAG", true));
    assert_eq!(get_int_config(&cfg, "NUM", 9), 9);

    let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
    assert!(test_git_tag_creation(&s(&["-am", "release", "v1.0.0"])));
    assert!(test_git_tag_creation(&s(&["-m", "msg", "--", "-weird"])));
    assert!(!test_git_tag_creation(&s(&["-m", "only-message"])));
    assert!(!test_git_tag_creation(&s(&["--list"])));
    assert!(!test_git_tag_creation(&s(&["-d", "v1.0.0"])));
    assert!(!test_git_tag_creation(&s(&["--verify", "v1.0.0"])));
    assert!(test_git_tag_creation(&s(&["-s", "v2.0.0"])));
}

#[test]
fn manifest_checks_workspace_cargo_optional_json_and_invalid_yaml() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    // skills/ dir with no SKILL.md child returns None.
    fs::create_dir_all(root.join("skills/empty")).unwrap();
    assert!(get_skill_manifest_details(root).is_none());

    // Add valid SKILL.md + all 14 manifests + workspace-only Cargo.toml (no [package] version required).
    fs::create_dir_all(root.join("skills/demo")).unwrap();
    fs::write(root.join("skills/demo/SKILL.md"), "# Demo").unwrap();
    let pjson = r#"{"name":"demo","version":"2.0.0"}"#;
    let mjson = r#"{"name":"demo","metadata":{"version":"2.0.0"},"plugins":[{"name":"demo","version":"2.0.0"}]}"#;
    for rel in [
        ".claude-plugin/plugin.json",
        ".codex-plugin/plugin.json",
        ".cursor-plugin/plugin.json",
        ".antigravity-plugin/plugin.json",
        ".copilot-plugin/plugin.json",
        ".devin-plugin/plugin.json",
        ".kimi-plugin/plugin.json",
        ".muse-plugin/plugin.json",
        "plugin.json",
        "gemini-extension.json",
        "package.json",
        ".opencode/plugin.json",
        ".pi/extensions/package.json",
    ] {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, pjson).unwrap();
    }
    for rel in [
        ".claude-plugin/marketplace.json",
        ".agents/plugins/marketplace.json",
        ".muse-plugin/marketplace.json",
    ] {
        let p = root.join(rel);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, mjson).unwrap();
    }
    fs::create_dir_all(root.join(".hermes-plugin")).unwrap();
    fs::write(
        root.join(".hermes-plugin/plugin.yaml"),
        "# header\n  version: \"0.0.0\"\nname: demo\nversion: 2.0.0 # inline comment\n",
    )
    .unwrap();
    fs::write(root.join("Cargo.toml"), "[workspace]\nmembers = []\n").unwrap();
    assert!(get_skill_manifest_details(root).unwrap().is_empty());

    // [workspace.package] version mismatch and invalid YAML/JSON bytes.
    fs::write(
        root.join("Cargo.toml"),
        "[workspace.package]\nversion = '9.9.9'\n",
    )
    .unwrap();
    fs::write(root.join(".hermes-plugin/plugin.yaml"), [0xff, 0xfe]).unwrap();
    fs::write(root.join("package.json"), "{broken").unwrap();
    let probs = get_skill_manifest_details(root).unwrap().join("\n");
    assert!(probs.contains("invalid UTF-8 YAML"), "{probs}");
    assert!(probs.contains("package.json invalid JSON"), "{probs}");
    assert!(
        probs.contains("Cargo.toml:[package].version=9.9.9"),
        "{probs}"
    );

    // [package] missing version & YAML missing version.
    fs::write(root.join("Cargo.toml"), "[package]\nname = \"demo\"\n").unwrap();
    fs::write(root.join(".hermes-plugin/plugin.yaml"), "name: demo\n").unwrap();
    let probs2 = get_skill_manifest_details(root).unwrap().join("\n");
    assert!(
        probs2.contains("Cargo.toml missing [package] version"),
        "{probs2}"
    );
    assert!(
        probs2.contains(".hermes-plugin/plugin.yaml missing version"),
        "{probs2}"
    );

    // Missing hermes file.
    fs::remove_file(root.join(".hermes-plugin/plugin.yaml")).unwrap();
    let probs3 = get_skill_manifest_details(root).unwrap().join("\n");
    assert!(
        probs3.contains(".hermes-plugin/plugin.yaml missing"),
        "{probs3}"
    );
}
