use super::*;
use crate::skills_check::discovery_core::LibrarySkill;

fn local(name: &str, source: &str, status: &str, explicit: &str) -> LocalSkillEntry {
    LocalSkillEntry {
        name: name.into(),
        sources: vec![source.into()],
        hashes: vec!["fixture".into()],
        status: status.into(),
        explicit: explicit.into(),
    }
}

fn plugin(name: &str, status: &str, explicit: &str) -> DiscoveredSkill {
    DiscoveredSkill {
        name: name.into(),
        leaf: name.into(),
        source: "plugin".into(),
        invocation: format!("studio:{name}"),
        status: status.into(),
        explicit: explicit.into(),
        ..DiscoveredSkill::default()
    }
}

fn library(name: &str, path: &str) -> LibrarySkill {
    LibrarySkill {
        name: name.into(),
        leaf: name.into(),
        path: path.into(),
        ..LibrarySkill::default()
    }
}

#[test]
fn skills_matching_ranks_available_sources_and_ignores_duplicate_library_copy() {
    let locals = BTreeMap::from([
        (
            "project".into(),
            local("watercolor-project", "project", "enabled", "0"),
        ),
        (
            "global".into(),
            local("watercolor-global", "global", "enabled", "0"),
        ),
        (
            "disabled".into(),
            local("watercolor-disabled", "project", "disabled", "0"),
        ),
        (
            "explicit".into(),
            local("watercolor-explicit", "global", "enabled", "1"),
        ),
    ]);
    let index = SkillIndex {
        plugin: vec![
            plugin("watercolor-palette", "enabled", "0"),
            plugin("watercolor-unknown", "unknown", "0"),
            plugin("watercolor-disabled", "disabled", "0"),
        ],
        library: vec![
            library("watercolor-project", "already-installed"),
            library("watercolor-pigments", "library-only"),
        ],
        ..SkillIndex::default()
    };
    let installed_names = HashSet::from(["watercolor-project".into()]);
    let (installed, offered) =
        match_prompt_skills("Please watercolor", &locals, &index, &installed_names);
    assert_eq!(
        installed
            .iter()
            .map(|m| m.name.as_str())
            .collect::<Vec<_>>(),
        [
            "watercolor-project",
            "watercolor-global",
            "studio:watercolor-palette"
        ]
    );
    assert_eq!(offered.len(), 1);
    assert_eq!(offered[0].path, "library-only");
    let (explicit, _) =
        match_prompt_skills("/watercolor-explicit", &locals, &index, &installed_names);
    assert_eq!(explicit.first().unwrap().name, "watercolor-explicit");
}

#[test]
fn skills_matching_distinguishes_full_rust_rewrite_from_hotspot_work() {
    let locals = [
        "rust-anything",
        "fast-anything",
        "translate-programming-language",
    ]
    .into_iter()
    .map(|name| (name.into(), local(name, "project", "enabled", "0")))
    .collect();
    let cases = [
        ("Rewrite the entire project to Rust", "rust-anything"),
        ("Optimize hot-path functions in Rust", "fast-anything"),
        (
            "Translate the module to Kotlin",
            "translate-programming-language",
        ),
        ("بازنویسی برنامه به راست", "rust-anything"),
    ];
    for (prompt, expected) in cases {
        let (installed, _) =
            match_prompt_skills(prompt, &locals, &SkillIndex::default(), &HashSet::new());
        assert_eq!(
            installed
                .iter()
                .map(|m| m.name.as_str())
                .collect::<Vec<_>>(),
            [expected],
            "{prompt}"
        );
    }
}

#[test]
fn skills_matching_caps_shortlists_and_ignores_accounting_lines() {
    let locals = (0..8)
        .map(|i| {
            let name = format!("watercolor-{i:02}");
            (name.clone(), local(&name, "project", "enabled", "0"))
        })
        .collect();
    let index = SkillIndex {
        library: (0..7)
            .rev()
            .map(|i| library(&format!("watercolor-library-{i:02}"), "fixture"))
            .collect(),
        ..SkillIndex::default()
    };
    let (installed, library) = match_prompt_skills(
        "Watercolor\nSkills used: unrelated",
        &locals,
        &index,
        &HashSet::new(),
    );
    assert_eq!(
        installed.iter().map(|m| m.name.clone()).collect::<Vec<_>>(),
        (0..6)
            .map(|i| format!("watercolor-{i:02}"))
            .collect::<Vec<_>>()
    );
    assert_eq!(
        library.iter().map(|m| m.name.clone()).collect::<Vec<_>>(),
        (0..5)
            .map(|i| format!("watercolor-library-{i:02}"))
            .collect::<Vec<_>>()
    );
    let (installed, library) = match_prompt_skills(
        "Please\nSkills used: Watercolor",
        &locals,
        &index,
        &HashSet::new(),
    );
    assert!(installed.is_empty() && library.is_empty());
}

#[test]
fn skills_session_advisory_distinguishes_plugin_availability_and_library() {
    let sandbox = tempfile::tempdir().unwrap();
    let destination = sandbox.path().join("not-created");
    let destination_str = destination.to_str().unwrap();
    let index = SkillIndex {
        plugin: vec![
            plugin("watercolor-palette", "enabled", "0"),
            plugin("watercolor-brushes", "enabled", "1"),
            plugin("watercolor-disabled", "disabled", "0"),
            plugin("watercolor-unknown", "unknown", "0"),
        ],
        library: vec![library("watercolor-pigments", "inert-library")],
        partial: vec!["fixture inventory incomplete".into(); 2],
        ..SkillIndex::default()
    };
    let config = HashMap::from([(
        "SKILL_RULES_DIR".into(),
        sandbox.path().display().to_string(),
    )]);
    let input = HookInput::default();
    let ctx = SessionStartCtx {
        input: &input,
        client: Some(ClientId::Codex),
        client_str: "codex",
        policy_file: "skill-policy-codex-optimized.md",
        state_dir: sandbox.path(),
        project_key: "advice-fixture",
        skill_lines: &["- watercolor-project [project]".into()],
        conflict_lines: &["fixture conflict".into()],
        project_skills_str: destination_str,
        index: &index,
        plugins_by_plugin: &BTreeMap::from([("studio".into(), 4)]),
        plugin_root: "inert-plugin",
        has_plugin_root: true,
        plugin_override_advisory: "fixture override advisory",
        has_record: true,
        has_library: true,
        library_dir: "inert-library",
        by_name: &BTreeMap::new(),
        skill_folders: &[],
        discovery: &SkillDiscoveryConfig::default(),
        config: &config,
    };
    let advice = handle_session_start(&ctx);
    assert_eq!(advice.kind, HookResultKind::Context);
    assert_eq!(
        advice
            .message
            .matches("fixture inventory incomplete")
            .count(),
        1
    );
    assert!(advice.message.contains("fixture override advisory"));
    assert!(advice.message.contains("fixture conflict"));
    assert!(advice.message.contains("studio (4)"));
    assert!(
        advice
            .message
            .contains("2 enabled, 1 disabled; 1 user-explicit-only")
    );
    assert!(advice.message.contains("Unknown availability: 1"));
    assert!(advice.message.contains("Library: inert-library (1)"));
    assert!(advice.message.contains("native agents"));

    let empty = handle_session_start(&SessionStartCtx {
        index: &SkillIndex::default(),
        skill_lines: &[],
        conflict_lines: &[],
        has_record: false,
        has_library: false,
        ..ctx
    });
    assert!(
        empty
            .message
            .contains("Plugin skills: none found under inert-plugin")
    );
    assert!(
        empty
            .message
            .contains(&format!("Project ({destination_str}): none."))
    );
    assert!(!empty.message.contains("Library:"));
    assert!(!destination.exists());
}
