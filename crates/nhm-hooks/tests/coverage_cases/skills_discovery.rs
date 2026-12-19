use std::{collections::HashMap, fs, path::Path};

use serde_json::json;
use tempfile::tempdir;

use super::super::{
    claude_discovery::{
        get_claude_discovery, get_claude_plugin_surface, get_claude_skill_override_settings,
    },
    codex_discovery::invoke_skill_discovery,
    desktop_skills::get_desktop_discovery,
    discovery_clients::{
        get_discovery_relevant_names, get_manifest_skills_field, get_plugin_skill_folders,
        get_skill_source_stamp, new_skill_discovery_config,
    },
    discovery_core::{
        DISCOVERY_MAX_JSON_BYTES, DISCOVERY_MAX_SKILLS, MAX_SKILL_HASH_BYTES, SkillDiscoveryConfig,
        SkillIndex, add_discovered_skill, convert_to_discovery_ticks, convert_to_skill_index_field,
        dir_mtime_ticks, file_mtime_ticks, get_discovery_reference_state, get_discovery_skill_hash,
        get_skill_identity, new_discovered_skill, push_unique_partial, read_discovery_json,
        test_discovery_contained_path,
    },
    index_drift::{
        IndexBuildInputs, build_skill_index, get_skill_catalogue_drift, get_skill_drift_lines,
        get_skill_rules_directory, read_skill_index,
    },
};

fn put(path: &Path, content: impl AsRef<[u8]>) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

fn write_skill(dir: &Path, name: &str, body: &str) {
    put(
        &dir.join("SKILL.md"),
        format!("---\nname: \"{name}\"\ndescription: 'Line1 | Line2'\n---\n{body}"),
    );
}

#[test]
fn discovery_core_sanitizes_fields_parses_frontmatter_and_validates_references() {
    let dir = tempdir().unwrap();
    let root = dir.path();

    assert_eq!(convert_to_skill_index_field("   ", 10), "");
    assert_eq!(
        convert_to_skill_index_field("one\t|\ntwo   three", 9),
        "one two t"
    );

    let mut partial = Vec::new();
    push_unique_partial(&mut partial, "note");
    push_unique_partial(&mut partial, "note");
    assert_eq!(partial, ["note"]);

    assert_eq!(convert_to_discovery_ticks(None), 0);
    assert_eq!(convert_to_discovery_ticks(Some(&json!("not-a-date"))), 0);
    assert!(convert_to_discovery_ticks(Some(&json!("2026-01-01T00:00:00Z"))) > 0);

    // Skill identity edge cases: missing, empty, explicit frontmatter.
    assert!(
        get_skill_identity(&root.join("missing.md"), 1024)
            .name
            .is_empty()
    );
    let empty_md = root.join("empty/SKILL.md");
    put(&empty_md, "");
    assert!(get_skill_identity(&empty_md, 1024).name.is_empty());
    let exp_dir = root.join("explicit");
    put(
        &exp_dir.join("SKILL.md"),
        "---\nname: ExpSkill\ndescription: Helper\ndisable-model-invocation: true\n---\nbody",
    );
    let id = get_skill_identity(&exp_dir.join("SKILL.md"), 1024);
    assert_eq!(id.name, "ExpSkill");
    assert!(id.explicit);
    let sk = new_discovered_skill(
        "my pkg",
        &exp_dir,
        "claude-plugin",
        "1.0",
        true,
        "claude",
        false,
    );
    assert_eq!(sk.explicit, "1");
    assert_eq!(sk.invocation, "my pkg:ExpSkill");
    let spaced = root.join("spaced");
    write_skill(&spaced, "Two Words", "ok");
    let sk2 = new_discovered_skill(
        "ns",
        &spaced,
        "claude-plugin",
        "1.0",
        false,
        "claude",
        false,
    );
    assert_eq!(sk2.invocation, "ns:Two-Words");
    assert_eq!(sk2.status, "disabled");

    // read_discovery_json: absent, BOM, bad JSON, invalid UTF-8, oversized.
    let mut jp = Vec::new();
    assert!(read_discovery_json(&root.join("absent.json"), &mut jp, "reg").is_none());
    assert!(jp.is_empty());
    let bom = root.join("bom.json");
    put(&bom, "\u{feff}{\"ok\":true}");
    assert_eq!(
        read_discovery_json(&bom, &mut jp, "bom").unwrap()["ok"],
        true
    );
    let bad = root.join("bad.json");
    put(&bad, "{oops");
    assert!(read_discovery_json(&bad, &mut jp, "bad").is_none());
    let utf8 = root.join("utf8.json");
    put(&utf8, [0xff, 0xfe]);
    assert!(read_discovery_json(&utf8, &mut jp, "utf8").is_none());
    let big = root.join("big.json");
    put(&big, vec![b' '; DISCOVERY_MAX_JSON_BYTES as usize + 1]);
    assert!(read_discovery_json(&big, &mut jp, "big").is_none());
    assert!(jp.iter().any(|s| s == "big oversized"));

    // get_discovery_skill_hash: missing, invalid UTF-8, oversized.
    assert!(get_discovery_skill_hash(&root.join("missing")).is_empty());
    let bad_sk = root.join("bad-sk");
    put(&bad_sk.join("SKILL.md"), [0xff]);
    assert!(get_discovery_skill_hash(&bad_sk).is_empty());
    let big_sk = root.join("big-sk");
    put(
        &big_sk.join("SKILL.md"),
        vec![b'a'; MAX_SKILL_HASH_BYTES as usize + 1],
    );
    assert!(get_discovery_skill_hash(&big_sk).is_empty());

    // Reference state: missing, complete with scheme & anchor, incomplete, partial (>64 links).
    assert_eq!(
        get_discovery_reference_state(&root.join("missing")),
        "unknown"
    );
    let ref_ok = root.join("ref-ok");
    put(&ref_ok.join("guide.md"), "ok");
    put(
        &ref_ok.join("SKILL.md"),
        "[ext](https://example.invalid) [sec](#head) [local](guide.md#top)",
    );
    assert_eq!(get_discovery_reference_state(&ref_ok), "complete");
    let ref_bad = root.join("ref-bad");
    put(&ref_bad.join("SKILL.md"), "[escape](../outside.md)");
    assert_eq!(get_discovery_reference_state(&ref_bad), "incomplete");
    let ref_many = root.join("ref-many");
    let links = "[x](#a) ".repeat(70);
    put(&ref_many.join("SKILL.md"), links);
    assert_eq!(get_discovery_reference_state(&ref_many), "partial");
    assert!(!test_discovery_contained_path(root, &ref_ok));
    assert!(file_mtime_ticks(&ref_ok.join("SKILL.md")).is_some());
    assert!(dir_mtime_ticks(&ref_ok).is_some());

    // add_discovered_skill respects ceiling.
    let mut idx = SkillIndex::default();
    for _ in 0..=DISCOVERY_MAX_SKILLS {
        add_discovered_skill(&mut idx, sk.clone());
    }
    assert_eq!(idx.plugin.len(), DISCOVERY_MAX_SKILLS);
    assert!(idx.partial.iter().any(|s| s == "skill ceiling reached"));
}

#[test]
fn discovery_clients_handles_relevant_names_stamps_policy_paths_and_manifests() {
    let dir = tempdir().unwrap();
    let root = dir.path();

    assert!(get_discovery_relevant_names("   ").is_empty());
    let names = get_discovery_relevant_names("plugin:my-tool alpha_beta plainword anotherword");
    assert!(names.contains(&"my-tool".to_owned()));
    assert!(names.contains(&"alpha_beta".to_owned()));

    let many_hyphens: String = (0..20)
        .map(|i| format!("pkg-item{i}"))
        .collect::<Vec<_>>()
        .join(" ");
    assert_eq!(get_discovery_relevant_names(&many_hyphens).len(), 16);

    let cfg_map = HashMap::from([
        (
            "CODEX_HOME_DIR".to_owned(),
            root.join("codex").to_string_lossy().into_owned(),
        ),
        (
            "CLAUDE_DESKTOP_SKILLS_ROOT".to_owned(),
            root.join("desktop").to_string_lossy().into_owned(),
        ),
        (
            "CLAUDE_PLUGINS_FILE".to_owned(),
            root.join("installed.json").to_string_lossy().into_owned(),
        ),
        (
            "CLAUDE_SETTINGS_FILES".to_owned(),
            root.join("settings.json").to_string_lossy().into_owned(),
        ),
        (
            "CODEX_SHARED_SKILLS_DIR".to_owned(),
            root.join("shared").to_string_lossy().into_owned(),
        ),
    ]);
    let cfg = new_skill_discovery_config(
        &cfg_map,
        "claude",
        root.to_str().unwrap(),
        root.to_str().unwrap(),
        "my-tool",
    );
    assert_eq!(cfg.desktop_roots.len(), 1);
    assert!(cfg.to_stamp_json()["Client"] == "claude");

    let plug = root.join("plugin");
    write_skill(&plug.join("skills/alpha"), "alpha", "ok");
    put(
        &plug.join(".claude-plugin/plugin.json"),
        r#"{"skills":["skills","../escape"]}"#,
    );
    put(&root.join("shared/dummy"), "ok");
    put(
        &root.join("installed.json"),
        json!({"plugins":{"a@b":[{"installPath": plug}]}}).to_string(),
    );
    let stamp = get_skill_source_stamp(&cfg);
    assert!(stamp.contains("plugin.json"), "{stamp}");

    let mut partial = Vec::new();
    let declared = get_manifest_skills_field(
        &plug,
        &["missing.json", ".claude-plugin/plugin.json"],
        &mut partial,
        "a@b",
    );
    assert_eq!(declared, ["skills", "../escape"]);
    let folders = get_plugin_skill_folders(
        &plug,
        &declared,
        &mut partial,
        "a@b",
        false,
        &["alpha".into()],
    );
    assert!(folders.iter().any(|p| p.ends_with("alpha")));
    assert!(partial.iter().any(|s| s.contains("outside the plugin")));

    // Root SKILL.md, missing dir, .disabled-by-policy, and string manifest field.
    let single = root.join("single");
    write_skill(&single, "single", "ok");
    put(&single.join("plugin.json"), r#"{"skills":"missing-dir"}"#);
    fs::create_dir_all(single.join(".disabled-by-policy/paused")).unwrap();
    let mut p2 = Vec::new();
    assert_eq!(
        get_manifest_skills_field(&single, &["plugin.json"], &mut p2, "s@m"),
        ["missing-dir"]
    );
    let single_folders = get_plugin_skill_folders(
        &single,
        &[
            "missing-dir".into(),
            ".disabled-by-policy/paused".into(),
            "paused".into(),
        ],
        &mut p2,
        "s@m",
        false,
        &[],
    );
    assert!(single_folders.contains(&single));
    assert!(p2.iter().any(|s| s.contains("dir missing")));
    assert!(
        get_plugin_skill_folders(
            &single.join(".disabled-by-policy"),
            &[],
            &mut p2,
            "x",
            false,
            &[]
        )
        .is_empty()
    );

    // Non-array/non-string skills field and absent skills field.
    put(&single.join("other.json"), r#"{"skills":123}"#);
    assert!(get_manifest_skills_field(&single, &["other.json"], &mut p2, "s").is_empty());
    put(&single.join("none.json"), r#"{}"#);
    assert!(get_manifest_skills_field(&single, &["none.json"], &mut p2, "s").is_empty());
}

#[test]
fn claude_codex_and_desktop_discovery_report_conflicts_bad_manifests_and_missing_paths() {
    let dir = tempdir().unwrap();
    let root = dir.path();

    // Claude plugin surface edge cases: bad skills entries, strict:false conflict, bad marketplace defaultEnabled.
    let plug = root.join("p");
    write_skill(&plug.join("skills/a"), "a", "body");
    put(
        &plug.join(".claude-plugin/plugin.json"),
        r#"{"name":"demo","skills":[123,"valid"],"defaultEnabled":true}"#,
    );
    put(
        &plug.join(".claude-plugin/marketplace.json"),
        r#"{"name":"mkt","plugins":[{"name":"demo","source":"./","skills":42,"strict":false,"defaultEnabled":"no"}]}"#,
    );
    let mut partial = Vec::new();
    let surf = get_claude_plugin_surface(&plug, "demo@mkt", &mut partial);
    assert!(!surf.known);
    for needle in [
        "declaration bad",
        "conflicting manifests",
        "marketplace defaultEnabled bad",
    ] {
        assert!(
            partial.iter().any(|p| p.contains(needle)),
            "{needle}: {partial:?}"
        );
    }

    // Claude discovery: duplicate identical provider merged vs conflicting hashes marked unknown + missing installPath.
    let p1 = root.join("p1");
    let p2 = root.join("p2");
    let p3 = root.join("p3");
    write_skill(&p1.join("skills/tool"), "tool", "v1");
    write_skill(&p2.join("skills/tool"), "tool", "v1");
    write_skill(&p3.join("skills/tool"), "tool", "different");
    let reg = root.join("installed_plugins.json");
    put(
        &reg,
        json!({"plugins": {
            "tool@mkt": {"scope": "user", "installPath": p1, "version": "1.0", "lastUpdated": "2026-01-01T00:00:00Z"},
            "tool-alias@mkt": {"scope": "user", "installPath": p2, "version": "1.0", "lastUpdated": "2026-01-01T00:00:00Z"},
            "tool@other": {"scope": "user", "installPath": p3, "version": "2.0", "lastUpdated": "2026-01-01T00:00:00Z"},
            "missing@mkt": {"scope": "user", "installPath": root.join("absent"), "version": "1.0", "lastUpdated": "2026-01-01T00:00:00Z"},
        }})
        .to_string(),
    );
    let cfg = SkillDiscoveryConfig {
        client: "claude".into(),
        plugins_file: reg.to_string_lossy().into_owned(),
        ..Default::default()
    };
    let mut idx = SkillIndex::default();
    get_claude_discovery(&cfg, root.to_str().unwrap(), &mut idx);
    assert!(
        idx.partial
            .iter()
            .any(|s| s.contains("install path missing"))
    );
    assert!(idx.partial.iter().any(|s| s.contains("Conflicting plugin")));

    // Missing plugins_file sets install_known = false; malformed plugins object returns early.
    let missing_cfg = SkillDiscoveryConfig {
        client: "claude".into(),
        plugins_file: root.join("nope.json").to_string_lossy().into_owned(),
        ..Default::default()
    };
    let mut m_idx = SkillIndex {
        install_known: true,
        ..Default::default()
    };
    get_claude_discovery(&missing_cfg, root.to_str().unwrap(), &mut m_idx);
    assert!(!m_idx.install_known);
    let _ = get_claude_skill_override_settings(&missing_cfg, &mut Vec::new());

    // Codex discovery: multiple cached versions pick newest & warn; key without '@' skipped.
    let codex_home = root.join("codex");
    write_skill(
        &codex_home.join("plugins/cache/mkt/pkg/1.0/skills/s1"),
        "s1",
        "ok",
    );
    write_skill(
        &codex_home.join("plugins/cache/mkt/pkg/2.0/skills/s1"),
        "s1",
        "ok",
    );
    put(
        &codex_home.join("config.toml"),
        "[plugins.\"pkg@mkt\"]\nenabled = true\n[plugins.\"invalidkey\"]\nenabled = true\n",
    );
    let codex_cfg = SkillDiscoveryConfig {
        client: "codex".into(),
        codex_home: codex_home.to_string_lossy().into_owned(),
        codex_config: codex_home
            .join("config.toml")
            .to_string_lossy()
            .into_owned(),
        ..Default::default()
    };
    let c_idx = invoke_skill_discovery(&codex_cfg, root.to_str().unwrap());
    assert!(
        c_idx
            .partial
            .iter()
            .any(|s| s.contains("cached versions; newest used")),
        "{:?}",
        c_idx.partial
    );

    // Desktop discovery: missing manifest & bad manifest & incomplete ref mark owner uncertain.
    let desk = root.join("desk");
    let bad_sess = desk.join("owner1/sess1");
    write_skill(&bad_sess.join("skills/a"), "a", "ok");
    put(&bad_sess.join("manifest.json"), r#"{"wrong":[]}"#);
    let ref_sess = desk.join("owner2/sess2");
    write_skill(&ref_sess.join("skills/b"), "b", "[missing](../nope.md)");
    put(
        &ref_sess.join("manifest.json"),
        r#"{"skills":[{"name":"b","enabled":true}]}"#,
    );
    let mut d_idx = SkillIndex::default();
    get_desktop_discovery(
        &SkillDiscoveryConfig {
            desktop_root: desk.to_string_lossy().into_owned(),
            ..Default::default()
        },
        &mut d_idx,
    );
    assert!(d_idx.partial.iter().any(|s| s == "Desktop manifest bad"));
    assert!(
        d_idx
            .partial
            .iter()
            .any(|s| s.contains("Desktop ref incomplete: b"))
    );
    assert!(
        d_idx
            .plugin
            .iter()
            .any(|s| s.name == "b" && s.status == "unknown")
    );
}

#[test]
fn index_drift_handles_expired_ttl_bad_headers_rules_dir_and_missing_cap() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let rules = root.join("rules");
    fs::create_dir(&rules).unwrap();

    assert_eq!(
        get_skill_rules_directory(&HashMap::new(), "codex", "/cx", "/hm"),
        Path::new("/cx/rules")
    );
    assert_eq!(
        get_skill_rules_directory(&HashMap::new(), "claude", "/cx", "/hm"),
        Path::new("/hm/.claude/rules")
    );
    assert_eq!(
        get_skill_rules_directory(
            &HashMap::from([("SKILL_RULES_DIR".into(), "/ovr".into())]),
            "claude",
            "/cx",
            "/hm"
        ),
        Path::new("/ovr")
    );

    let index_path = root.join("index.txt");
    let discovery = SkillDiscoveryConfig {
        client: "codex".into(),
        ..Default::default()
    };
    let inp = IndexBuildInputs {
        index_path: &index_path,
        index_config_hash: "h1",
        index_ttl_minutes: 5,
        plugin_root: "",
        has_plugin_root: false,
        library_dir: "",
        has_library: false,
        state_dir: root,
        discovery: &discovery,
        cwd: root.to_str().unwrap(),
    };
    put(&index_path, "BadHeader|1|h1|0\n");
    assert!(read_skill_index(&inp).is_none());
    // Expired timestamp (year 2000).
    let old_ticks = 630_822_816_000_000_000i64;
    put(
        &index_path,
        format!("HookMakerSkillsIndex|7|h1|{old_ticks}\n"),
    );
    assert!(read_skill_index(&inp).is_none());

    // Build real index with library dir + plugin_root.
    let lib = root.join("lib");
    write_skill(&lib.join("sample"), "sample", "ok");
    let built = build_skill_index(&IndexBuildInputs {
        library_dir: lib.to_str().unwrap(),
        has_library: true,
        ..inp
    });
    assert_eq!(built.library.len(), 1);

    // >10 missing skills triggers (+N) truncation in drift lines.
    put(&rules.join("global-skills-catalogue.md"), "# Empty");
    let many: Vec<String> = (0..13).map(|i| format!("uncat-{i:02}")).collect();
    let drift =
        get_skill_catalogue_drift(&rules, &many, &SkillIndex::default(), &[], "codex").unwrap();
    let lines = get_skill_drift_lines(Some(&drift), &rules).join("\n");
    assert!(lines.contains("(+3)"), "{lines}");
}
