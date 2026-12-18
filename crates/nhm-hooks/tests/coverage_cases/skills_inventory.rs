use std::{fs, path::Path};

use serde_json::json;
use tempfile::tempdir;

use super::{
    SkillDiscoveryConfig, SkillIndex,
    index_drift::{
        IndexBuildInputs, build_skill_index, get_skill_catalogue_drift, get_skill_drift_lines,
        read_skill_index, test_skill_candidate,
    },
};

fn write(path: &Path, body: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
}

fn manifest(path: &Path, name: &str) {
    write(
        &path.join("SKILL.md"),
        &format!("---\nname: {name}\ndescription: Report | summarize\n---\nFixture"),
    );
}

#[test]
fn observed_installations_round_trip_and_changed_plugin_content_invalidates_index() {
    let dir = tempdir().unwrap();
    let codex = dir.path().join("codex");
    let cache = codex.join("plugins").join("cache");
    let primary = cache
        .join("official")
        .join("reporting")
        .join("1.2")
        .join("skills")
        .join("report");
    let inactive = cache
        .join("official")
        .join("paused")
        .join("1.2")
        .join("skills")
        .join("paused");
    let manual = codex.join("skills").join("local");
    let shared = dir.path().join("shared");
    let library = dir.path().join("library");
    let state = dir.path().join("state");
    let index_path = state.join("index.txt");
    let config_file = codex.join("config.toml");
    manifest(&primary, "report");
    manifest(&inactive, "paused");
    manifest(&manual, "local");
    write(
        &manual.join("agents").join("openai.yaml"),
        "allow_implicit_invocation: false\n",
    );
    manifest(&shared.join("reference"), "reference");
    manifest(&library.join("templates").join("archive"), "archive");
    write(
        &config_file,
        "[plugins.\"reporting@official\"]\nenabled=true\n[plugins.\"paused@official\"]\nenabled=false\n",
    );
    let discovery = SkillDiscoveryConfig {
        client: "codex".into(),
        codex_home: codex.to_string_lossy().into_owned(),
        codex_config: config_file.to_string_lossy().into_owned(),
        codex_shared_dir: shared.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let mut inputs = IndexBuildInputs {
        index_path: &index_path,
        index_config_hash: "original",
        index_ttl_minutes: 20,
        plugin_root: cache.to_str().unwrap(),
        has_plugin_root: true,
        library_dir: library.to_str().unwrap(),
        has_library: true,
        state_dir: &state,
        discovery: &discovery,
        cwd: dir.path().to_str().unwrap(),
    };
    assert!(read_skill_index(&inputs).is_none());
    let first = build_skill_index(&inputs);
    assert!(first.install_known);
    assert_eq!(
        first.install_keys,
        ["paused@official", "reporting@official"]
    );
    assert_eq!(first.library.len(), 1);
    assert_eq!(first.library[0].name, "archive");
    assert_eq!(first.library[0].description, "Report summarize");
    let mut names: Vec<_> = first
        .plugin
        .iter()
        .map(|skill| skill.name.as_str())
        .collect();
    names.sort_unstable();
    assert_eq!(
        names,
        ["local", "paused", "reference", "report"],
        "unexpected inventory rows: {:?}",
        first
            .plugin
            .iter()
            .map(|skill| (&skill.name, &skill.source, &skill.status, &skill.path))
            .collect::<Vec<_>>(),
    );
    let skill = |name| first.plugin.iter().find(|s| s.name == name).unwrap();
    assert_eq!(skill("report").source, "codex-plugin");
    assert_eq!(skill("report").definition_hash.len(), 64);
    assert!(test_skill_candidate(skill("report")));
    assert_eq!(skill("paused").status, "disabled");
    assert!(!test_skill_candidate(skill("paused")));
    assert_eq!(skill("local").explicit, "1");
    assert!(!test_skill_candidate(skill("local")));
    assert_eq!(skill("reference").source, "codex-shared");

    let cached = read_skill_index(&inputs).unwrap();
    assert_eq!(cached.install_keys, first.install_keys);
    assert_eq!(cached.plugin.len(), first.plugin.len());
    assert_eq!(cached.library[0].path, first.library[0].path);
    inputs.index_config_hash = "new configuration";
    assert!(read_skill_index(&inputs).is_none());
    inputs.index_config_hash = "original";
    write(
        &primary.join("SKILL.md"),
        "---\nname: report\n---\nChanged text",
    );
    assert!(read_skill_index(&inputs).is_none());
}

#[test]
fn catalogue_changes_distinguish_missing_contracts_removed_installs_and_partial_reads() {
    let dir = tempdir().unwrap();
    let root = dir.path().join("rules");
    let skill_dir = dir.path().join("report");
    let skill_file = skill_dir.join("SKILL.md");
    manifest(&skill_dir, "report");
    let definition = super::discovery_core::new_discovered_skill(
        "package",
        &skill_dir,
        "codex-plugin",
        "1.2",
        true,
        "codex",
        false,
    );
    let mut index = SkillIndex {
        plugin: vec![super::DiscoveredSkill {
            installation_key: "package@official".into(),
            ..definition
        }],
        install_keys: vec!["package@official".into()],
        install_known: true,
        ..Default::default()
    };
    assert!(get_skill_catalogue_drift(&root, &[], &index, &[], "codex").is_none());
    assert!(get_skill_drift_lines(None, &root)[0].contains("NOT CHECKED"));
    write(
        &root.join("global-skills-catalogue.md"),
        "Use `Catalogued` for normal work.",
    );
    let catalog = root.join("catalogue/skills-current.jsonl");
    let record = json!({
        "name":"report","provider":"package@official","category":"skill",
        "sources":[{"client":"codex","path":skill_file,"package":"package@official",
                    "invocation":"report","version":"1.2",
                    "sha256":super::discovery_core::get_discovery_skill_hash(&skill_dir)}]
    });
    write(
        &catalog,
        &format!("{record}\n{{ broken }}\n{{\"name\":\"incomplete\"}}\n"),
    );
    write(
        &root.join("catalogue/plugins-current.jsonl"),
        concat!(
            "{\"client\":\"codex\",\"key\":\"PACKAGE@OFFICIAL\"}\n",
            "{\"client\":\"codex\",\"key\":\"removed@official\"}\n",
            "{\"client\":\"claude\",\"key\":\"somewhere-else\"}\n",
        ),
    );
    let names = ["CatalogueD".to_owned(), "New local".to_owned()];
    let first = get_skill_catalogue_drift(&root, &names, &index, &[], "codex").unwrap();
    assert_eq!(first.missing, ["New local"]);
    assert_eq!(first.removed, ["removed@official"]);
    assert_eq!(first.partial.len(), 2);
    let lines = get_skill_drift_lines(Some(&first), &root).join("\n");
    assert!(lines.contains("PARTIAL"));
    assert!(lines.contains("New local"));
    assert!(lines.contains("removed@official"));

    write(&skill_file, "---\nname: report\n---\nA new definition");
    index.install_known = false;
    let updated = get_skill_catalogue_drift(&root, &names, &index, &[], "codex").unwrap();
    assert_eq!(updated.missing, ["New local", "report"]);
    assert!(
        updated.removed.is_empty(),
        "unknown installation state is not a removal"
    );
    assert_ne!(updated.fingerprint, first.fingerprint);
}

#[test]
fn session_inventory_shows_disabled_and_unknown_sources_without_claiming_completeness() {
    use std::collections::{BTreeMap, HashMap};

    use nhm_protocol::client::{ClientId, HookInput, HookResultKind};

    use super::{
        DiscoveredSkill, LibrarySkill,
        events::{SessionStartCtx, handle_session_start},
    };

    let dir = tempdir().unwrap();
    let input = HookInput::from_value(json!({
        "cwd":dir.path(),"session_id":"fixture","hook_event_name":"SessionStart"
    }))
    .unwrap();
    let discovery = SkillDiscoveryConfig {
        client: "codex".into(),
        ..Default::default()
    };
    let index = SkillIndex {
        plugin: ["enabled", "disabled", "unknown"]
            .map(|status| DiscoveredSkill {
                name: format!("fixture-{status}"),
                status: status.into(),
                explicit: (if status == "enabled" { "1" } else { "0" }).into(),
                ..Default::default()
            })
            .into(),
        library: vec![LibrarySkill {
            name: "reference".into(),
            ..Default::default()
        }],
        partial: vec![
            "inventory unavailable".into(),
            "inventory unavailable".into(),
        ],
        ..Default::default()
    };
    let config = HashMap::from([(
        "SKILL_RULES_DIR".to_owned(),
        dir.path().join("rules").to_string_lossy().into_owned(),
    )]);
    let counts = BTreeMap::from([("fixture-package".to_owned(), 3)]);
    let inventory = handle_session_start(&SessionStartCtx {
        input: &input,
        client: Some(ClientId::Codex),
        client_str: "codex",
        policy_file: "skill-policy-codex-optimized.md",
        state_dir: dir.path(),
        project_key: "fixture",
        skill_lines: &["project reports".into()],
        conflict_lines: &["review the conflicting local names".into()],
        project_skills_str: ".agents/skills",
        index: &index,
        plugins_by_plugin: &counts,
        plugin_root: "",
        has_plugin_root: false,
        plugin_override_advisory: "project override present",
        has_record: true,
        has_library: true,
        library_dir: "fixture-library",
        by_name: &BTreeMap::new(),
        skill_folders: &[],
        discovery: &discovery,
        config: &config,
    });
    assert_eq!(inventory.kind, HookResultKind::Context);
    assert_eq!(inventory.event_name, "SessionStart");
    assert!(
        inventory
            .message
            .contains("1 enabled, 1 disabled; 1 user-explicit-only")
    );
    assert!(inventory.message.contains("Unknown availability: 1"));
    assert!(
        inventory
            .message
            .contains("review the conflicting local names")
    );
    assert!(inventory.message.contains("project override present"));
    assert!(inventory.message.contains("Library: fixture-library (1)"));
    assert!(inventory.message.contains(".ai/SKILLS.md"));
    assert_eq!(
        inventory.message.matches("inventory unavailable").count(),
        1
    );
}

#[test]
fn desktop_inventory_verifies_manifest_flags_and_keeps_ambiguous_owners_unknown() {
    use super::desktop_skills::get_desktop_discovery;

    let dir = tempdir().unwrap();
    let root = dir.path().join("synthetic-desktop");
    let one = root.join("first-owner").join("local-session");
    let two = root.join("second-owner").join("local-session");
    for (session, skill_name) in [(&one, "report"), (&one, "paused"), (&two, "draft")] {
        manifest(&session.join("skills").join(skill_name), skill_name);
    }
    write(
        &one.join("manifest.json"),
        r#"{"skills":[{"name":"report","enabled":true,"source":"fixture","skillId":"one"},{"name":"paused","enabled":false}]}"#,
    );
    write(
        &two.join("manifest.json"),
        r#"{"skills":[{"name":"draft","enabled":true},{"name":"draft","enabled":false}]}"#,
    );
    let cfg = SkillDiscoveryConfig {
        desktop_roots: vec![
            root.display().to_string(),
            root.display().to_string(),
            String::new(),
        ],
        ..Default::default()
    };
    let mut index = SkillIndex::default();
    get_desktop_discovery(&cfg, &mut index);
    assert_eq!(index.plugin.len(), 2);
    let status = |name| index.plugin.iter().find(|row| row.name == name).unwrap();
    assert_eq!(status("report").status, "enabled", "{:?}", index.partial);
    assert!(!status("report").source_identity.is_empty());
    assert_eq!(status("paused").status, "disabled");
    assert_eq!(index.partial, ["Desktop source ambiguous"]);
}

#[test]
fn desktop_inventory_flags_cross_owner_skill_collisions_as_unknown() {
    use super::desktop_skills::get_desktop_discovery;

    let dir = tempdir().unwrap();
    for owner in ["one", "two"] {
        let session = dir.path().join(owner).join("fixture");
        manifest(&session.join("skills").join("report"), "report");
        write(
            &session.join("manifest.json"),
            r#"{"skills":[{"name":"report","enabled":true}]}"#,
        );
    }
    let cfg = SkillDiscoveryConfig {
        desktop_root: dir.path().display().to_string(),
        ..Default::default()
    };
    let mut index = SkillIndex::default();
    get_desktop_discovery(&cfg, &mut index);
    assert_eq!(index.plugin.len(), 2);
    assert!(index.plugin.iter().all(|row| row.status == "unknown"));
    assert!(
        index
            .partial
            .iter()
            .any(|note| note == "Desktop owner collision: report")
    );
}

#[test]
fn claude_inventory_respects_project_scope_revision_and_explicit_enablement() {
    use super::claude_discovery::get_claude_discovery;

    let dir = tempdir().unwrap();
    let project = dir.path().join("project");
    let other = dir.path().join("another-project");
    let old = dir.path().join("prior-version");
    let chosen = dir.path().join("current-version");
    let newer_wrong_project = dir.path().join("other-version");
    for folder in [&old, &chosen, &newer_wrong_project] {
        manifest(&folder.join("skills").join("report"), "report");
    }
    write(
        &chosen.join(".claude-plugin/plugin.json"),
        r#"{"name":"report-tools","defaultEnabled":false,"skills":["extras"]}"#,
    );
    manifest(&chosen.join("extras").join("summary"), "summary");
    let registry = dir.path().join("installed_plugins.json");
    write(
        &registry,
        &json!({"plugins": {
          "reports@catalogue": [
            {"scope":"user","installPath":old,"version":"1.0","lastUpdated":"2026-01-01T00:00:00Z"},
            {"scope":"project","projectPath":project,"installPath":chosen,"version":"2.0","lastUpdated":"2026-02-01T00:00:00Z"},
            {"scope":"project","projectPath":other,"installPath":newer_wrong_project,"version":"3.0","lastUpdated":"2026-03-01T00:00:00Z"}
          ]
        }})
        .to_string(),
    );
    let settings = dir.path().join("settings.local.json");
    write(
        &settings,
        r#"{"enabledPlugins":{"reports@catalogue":true}}"#,
    );
    let cfg = SkillDiscoveryConfig {
        client: "claude".into(),
        plugins_file: registry.display().to_string(),
        settings_files: vec![settings.display().to_string()],
        relevant_names: vec!["summary".into()],
        ..Default::default()
    };
    let mut index = SkillIndex::default();
    get_claude_discovery(&cfg, project.to_str().unwrap(), &mut index);
    assert!(index.install_known);
    assert_eq!(index.install_keys, ["reports@catalogue"]);
    assert_eq!(index.plugin.len(), 2);
    assert_eq!(index.plugin[0].invocation, "report-tools:summary");
    assert_eq!(index.plugin[1].invocation, "report-tools:report");
    assert!(
        index
            .plugin
            .iter()
            .all(|row| row.version == "2.0" && row.status == "enabled")
    );
    assert!(index.partial.is_empty(), "{:?}", index.partial);

    write(&settings, "{}");
    let mut defaults = SkillIndex::default();
    get_claude_discovery(&cfg, project.to_str().unwrap(), &mut defaults);
    assert_eq!(defaults.plugin.len(), 2);
    assert!(defaults.plugin.iter().all(|row| row.status == "disabled"));
}

#[test]
fn claude_manifest_exclusive_scope_and_unknown_namespace_are_reported() {
    use super::claude_discovery::get_claude_discovery;

    let dir = tempdir().unwrap();
    let plugin = dir.path().join("plugin");
    manifest(&plugin.join("skills/ordinary"), "ordinary");
    manifest(&plugin.join("chosen/published"), "published");
    let manifest_file = plugin.join(".claude-plugin/plugin.json");
    write(&manifest_file, r#"{"name":"namespace","skills":"skills"}"#);
    write(
        &plugin.join(".claude-plugin/marketplace.json"),
        r#"{"name":"local","plugins":[{"name":"name","source":"./","skills":"chosen"}]}"#,
    );
    let registry = dir.path().join("installed_plugins.json");
    write(
        &registry,
        &json!({"plugins":{"name@local":{"scope":"user","installPath":plugin,"version":"1","lastUpdated":"2026-01-01T00:00:00Z"}}}).to_string(),
    );
    let cfg = SkillDiscoveryConfig {
        client: "claude".into(),
        plugins_file: registry.display().to_string(),
        ..Default::default()
    };
    let mut selected = SkillIndex::default();
    get_claude_discovery(&cfg, dir.path().to_str().unwrap(), &mut selected);
    assert_eq!(selected.plugin.len(), 1);
    assert_eq!(selected.plugin[0].invocation, "namespace:published");
    assert_eq!(selected.plugin[0].status, "enabled");

    write(
        &manifest_file,
        r#"{"name":"invalid namespace","defaultEnabled":"yes"}"#,
    );
    let mut uncertain = SkillIndex::default();
    get_claude_discovery(&cfg, dir.path().to_str().unwrap(), &mut uncertain);
    assert_eq!(uncertain.plugin.len(), 1);
    assert_eq!(uncertain.plugin[0].name, "published");
    assert_eq!(uncertain.plugin[0].status, "unknown");
    assert!(uncertain.plugin[0].invocation.is_empty());
    assert!(
        uncertain
            .partial
            .iter()
            .any(|line| line.ends_with("namespace unknown"))
    );
    assert!(
        uncertain
            .partial
            .iter()
            .any(|line| line.ends_with("defaultEnabled bad"))
    );
}

#[test]
fn claude_inventory_uses_ordered_skill_overrides_without_treating_plugin_keys_as_names() {
    use super::claude_discovery::get_claude_skill_override_settings;

    let dir = tempdir().unwrap();
    let base = dir.path().join("settings.json");
    let local = dir.path().join("settings.local.json");
    write(
        &base,
        r#"{"disableBundledSkills":true,"skillOverrides":{" Report ":"enabled","market:default":"blocked"}}"#,
    );
    write(
        &local,
        r#"{"disableBundledSkills":false,"skillOverrides":{"REPORT":" Disabled ","market:local":"enabled"," ":"ignored"}}"#,
    );
    let mut cfg = SkillDiscoveryConfig {
        client: "claude".into(),
        settings_files: vec![base.display().to_string(), local.display().to_string()],
        ..Default::default()
    };
    let mut partial = Vec::new();
    let resolved = get_claude_skill_override_settings(&cfg, &mut partial);
    assert!(!resolved.disable_bundled_skills);
    assert_eq!(resolved.skill_overrides.len(), 1);
    assert_eq!(resolved.skill_overrides["report"], "disabled");
    assert_eq!(resolved.local_plugin_override_keys, ["market:local"]);
    assert!(partial.is_empty());
    cfg.client = "codex".into();
    let unrelated = get_claude_skill_override_settings(&cfg, &mut partial);
    assert!(
        unrelated.skill_overrides.is_empty() && unrelated.local_plugin_override_keys.is_empty()
    );
}
