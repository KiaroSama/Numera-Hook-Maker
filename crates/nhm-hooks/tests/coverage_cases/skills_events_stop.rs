use std::{
    collections::{BTreeMap, HashMap, HashSet},
    fs,
};

use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use serde_json::json;
use tempfile::tempdir;

use super::{
    ClosingCtx, LocalSkillEntry, PromptSubmitCtx, SessionStartCtx, handle_closing,
    handle_prompt_submit, handle_session_start,
};
use crate::skills_check::{
    discovery_core::{DiscoveredSkill, LibrarySkill, SkillDiscoveryConfig, SkillIndex},
    matching_and_stop::{
        get_prompt_match_score, get_skill_match_score, is_oxlint_prompt, is_product_review_prompt,
        is_sofa_prompt, match_prompt_skills,
    },
    stop_gate::{
        SkillClosingDecision, get_apk_re_pair_decision, get_skill_shortlist_path,
        has_apk_re_session_marker, is_apk_re_pair_disabled, mark_apk_re_session,
        save_skill_shortlist, test_apk_re_substantive_work, test_substantive_work,
    },
};

fn local_entry(name: &str, src: &str) -> LocalSkillEntry {
    LocalSkillEntry {
        name: name.into(),
        sources: vec![src.into()],
        hashes: vec!["h".into()],
        status: "enabled".into(),
        explicit: "0".into(),
    }
}

fn plugin_entry(pkg: &str, leaf: &str, desc: &str) -> DiscoveredSkill {
    DiscoveredSkill {
        plugin: pkg.into(),
        leaf: leaf.into(),
        name: leaf.into(),
        description: desc.into(),
        path: format!("/fake/{leaf}"),
        source: "claude-plugin".into(),
        invocation: format!("{pkg}:{leaf}"),
        status: "enabled".into(),
        explicit: "0".into(),
        installation_key: format!("{pkg}@mkt"),
        ..DiscoveredSkill::default()
    }
}

#[test]
fn matching_helpers_score_prefixes_descriptions_and_special_plugin_rules() {
    assert_eq!(get_prompt_match_score("!!!", &["alpha".into()]), 0);
    assert_eq!(get_prompt_match_score("alphabeta", &["alpha".into()]), 1);
    assert_eq!(
        get_skill_match_score(
            "leaf",
            "title",
            "widget helper tool",
            &["widget".into(), "helper".into()]
        ),
        2
    );
    assert!(is_sofa_prompt("I am stuck on a cryptic error"));
    assert!(!is_sofa_prompt("hello world"));
    assert!(is_oxlint_prompt("configure oxlint rules"));
    assert!(is_product_review_prompt("ux review for checkout flow"));
    assert!(
        match_prompt_skills(
            "to be or in",
            &BTreeMap::new(),
            &SkillIndex::default(),
            &HashSet::new()
        )
        .0
        .is_empty()
    );

    let locals = BTreeMap::from([
        ("sofa".into(), local_entry("sofa", "project")),
        ("ox".into(), local_entry("migrate-oxlint-config", "project")),
        ("apk".into(), local_entry("apk-reverse", "project")),
        ("mob".into(), local_entry("mobile-reverse", "project")),
    ]);
    let index = SkillIndex {
        plugin: vec![
            plugin_entry("persian-writing", "persian-writing", "Persian prose"),
            plugin_entry(
                "numera-comic-builder",
                "numera-comic-builder",
                "Comic adaptation",
            ),
            plugin_entry(
                "numera-comic-colorizer",
                "numera-comic-colorizer",
                "Comic colorizer",
            ),
            plugin_entry(
                "numera-video-sub-finder",
                "numera-video-sub-finder",
                "Hardcoded subtitles",
            ),
        ],
        ..SkillIndex::default()
    };
    for (prompt, expected) in [
        ("stuck on a weird bug", "sofa"),
        ("setup oxlint config", "migrate-oxlint-config"),
        ("decompile app.apk with mobile reverse", "apk-reverse"),
        (
            "write natural Persian text copy",
            "persian-writing:persian-writing",
        ),
        (
            "adapt novel into an English comic",
            "numera-comic-builder:numera-comic-builder",
        ),
        (
            "colorize manga chapter",
            "numera-comic-colorizer:numera-comic-colorizer",
        ),
        (
            "extract burned-in subtitles via nvsf",
            "numera-video-sub-finder:numera-video-sub-finder",
        ),
    ] {
        let (hits, _) = match_prompt_skills(prompt, &locals, &index, &HashSet::new());
        assert!(
            hits.iter().any(|m| m.name == expected),
            "{prompt}: {hits:?}"
        );
    }
}

#[test]
fn handle_prompt_submit_covers_research_deep_debug_installed_library_and_dedupe() {
    let dir = tempdir().unwrap();
    let state = dir.path();
    let base_in = HookInput::from_value(json!({"session_id": "ps-1", "cwd": state})).unwrap();
    let partial_idx = SkillIndex {
        library: vec![LibrarySkill {
            name: "widget-lib".into(),
            leaf: "widget-lib".into(),
            description: "widget".into(),
            path: "/lib/widget-lib".into(),
        }],
        plugin: vec![plugin_entry("studio", "widget-tool", "widget")],
        partial: (0..8).map(|i| format!("partial-{i}")).collect(),
        ..SkillIndex::default()
    };

    // 1) Explicit research prompt with partial discovery, then dedupe.
    let research_ctx = PromptSubmitCtx {
        input: &base_in,
        client: Some(ClientId::Claude),
        client_str: "claude",
        policy_file: "skill-policy.md",
        state_dir: state,
        project_key: "proj",
        session_id: "ps-1",
        prompt: "::deep-research investigate Rust async patterns on official docs",
        by_name: &BTreeMap::new(),
        index: &partial_idx,
        plugin_names: &HashSet::new(),
        installed_names: &HashSet::new(),
        plugin_override_advisory: "",
        has_library: true,
        library_dir: "/lib",
        has_record: true,
        project_skills_str: ".claude/skills",
    };
    let r1 = handle_prompt_submit(&research_ctx);
    assert_eq!(r1.kind, HookResultKind::Context);
    assert!(r1.message.contains("Discovery PARTIAL"), "{}", r1.message);
    assert_eq!(
        handle_prompt_submit(&research_ctx).kind,
        HookResultKind::Silent
    );

    // 2) ::deep-debug reports NOT VISIBLE skills and switches wording for Codex, then dedupes.
    let dd_ctx = PromptSubmitCtx {
        client: Some(ClientId::Codex),
        client_str: "codex",
        prompt: "::deep-debug investigate timeout",
        ..research_ctx
    };
    let d1 = handle_prompt_submit(&dd_ctx);
    assert!(d1.message.contains("NOT VISIBLE"), "{}", d1.message);
    assert!(d1.message.contains("ponytail-audit"), "{}", d1.message);
    assert_eq!(handle_prompt_submit(&dd_ctx).kind, HookResultKind::Silent);

    // 3) Installed + library matches emit package key, Copy-Item, partial cap (6), and override advisory.
    let by_name = BTreeMap::from([(
        "widget-local".into(),
        local_entry("widget-local", "project"),
    )]);
    let match_ctx = PromptSubmitCtx {
        prompt: "build widget feature",
        by_name: &by_name,
        plugin_override_advisory: "plugin:skill ignored",
        ..research_ctx
    };
    let m1 = handle_prompt_submit(&match_ctx);
    for needle in [
        "INSTALLED matches",
        "package=studio@mkt",
        "Copy-Item -LiteralPath",
        "plugin:skill ignored",
        "partial-5",
    ] {
        assert!(m1.message.contains(needle), "{needle}: {}", m1.message);
    }
    assert!(!m1.message.contains("partial-6"), "{}", m1.message);
    assert_eq!(
        handle_prompt_submit(&match_ctx).kind,
        HookResultKind::Silent
    );

    // 4) No match with library dir mentions library path.
    let none_ctx = PromptSubmitCtx {
        prompt: "zzzzqqqq unmatched",
        ..research_ctx
    };
    let n1 = handle_prompt_submit(&none_ctx);
    assert!(
        n1.message.contains("no name match != irrelevant"),
        "{}",
        n1.message
    );
    assert!(n1.message.contains("Library: /lib"), "{}", n1.message);
}

#[test]
fn handle_closing_and_session_start_cap_plugins_and_enforce_apk_pair() {
    let dir = tempdir().unwrap();
    let state = dir.path();

    // Closing: off -> silent.
    let tx = state.join("tx.jsonl");
    fs::write(
        &tx,
        r#"{"name":"Write","input":{"command":"apktool d a.apk"}}"#,
    )
    .unwrap();
    let stop_in = HookInput::from_value(json!({
        "session_id": "cl-1",
        "cwd": state,
        "hook_event_name": "Stop",
        "transcript_path": tx,
        "last_assistant_message": "Done"
    }))
    .unwrap();
    let off_cfg = HashMap::from([("SKILLS_SUMMARY_ENFORCEMENT".into(), "off".into())]);
    assert_eq!(
        handle_closing(&ClosingCtx {
            input: &stop_in,
            event_name: "Stop",
            client: Some(ClientId::Claude),
            client_str: "claude",
            config: &off_cfg,
            state_dir: state,
            project_key: "pk",
            session_id: "cl-1",
        })
        .kind,
        HookResultKind::Silent
    );

    // Mark APK RE session and shortlist -> block enforcement combines findings.
    mark_apk_re_session(state, "pk", "cl-1");
    assert!(has_apk_re_session_marker(state, "pk", "cl-1"));
    assert!(test_substantive_work(r#"{"name":"Write"}"#));
    assert!(test_apk_re_substantive_work("unzip foo.apk"));
    let sl = get_skill_shortlist_path(state, "pk", "cl-1");
    save_skill_shortlist(&sl, &["lint".to_owned()]);
    let block_cfg = HashMap::from([
        ("SKILLS_SUMMARY_ENFORCEMENT".into(), "block".into()),
        (
            "CLAUDE_SETTINGS_FILES".into(),
            state.join("absent.json").to_string_lossy().into_owned(),
        ),
    ]);
    assert!(!is_apk_re_pair_disabled(
        state.to_str().unwrap(),
        &block_cfg
    ));
    let combined = get_apk_re_pair_decision(
        SkillClosingDecision {
            kind: "block",
            token: "missing-after-work|lint".into(),
            text: "base block".into(),
            answered: Vec::new(),
        },
        "Done",
        r#"{"name":"Bash","input":{"command":"jadx a.apk"}}"#,
        true,
        false,
    );
    assert!(combined.token.contains("apk-pair:"));
    assert!(combined.text.contains("base block"));

    let out = handle_closing(&ClosingCtx {
        input: &stop_in,
        event_name: "Stop",
        client: Some(ClientId::Claude),
        client_str: "claude",
        config: &block_cfg,
        state_dir: state,
        project_key: "pk",
        session_id: "cl-1",
    });
    assert_eq!(out.kind, HookResultKind::Block, "{}", out.message);
    assert!(out.message.contains("ANDROID APK RE pair missing"));

    // SessionStart with >24 plugins reports "+N more plugins".
    let many_plugins: BTreeMap<String, usize> =
        (0..26).map(|i| (format!("pkg-{i:02}"), 1)).collect();
    let idx = SkillIndex {
        plugin: (0..26)
            .map(|i| plugin_entry(&format!("pkg-{i:02}"), "s", ""))
            .collect(),
        ..SkillIndex::default()
    };
    let s_out = handle_session_start(&SessionStartCtx {
        input: &HookInput::default(),
        client: Some(ClientId::Claude),
        client_str: "claude",
        policy_file: "skill-policy.md",
        state_dir: state,
        project_key: "pk2",
        skill_lines: &[],
        conflict_lines: &[],
        project_skills_str: ".claude/skills",
        index: &idx,
        plugins_by_plugin: &many_plugins,
        plugin_root: "",
        has_plugin_root: false,
        plugin_override_advisory: "",
        has_record: false,
        has_library: false,
        library_dir: "",
        by_name: &BTreeMap::new(),
        skill_folders: &[],
        discovery: &SkillDiscoveryConfig::default(),
        config: &HashMap::new(),
    });
    assert!(
        s_out.message.contains("+2 more plugins"),
        "{}",
        s_out.message
    );
    assert!(
        s_out.message.contains(".claude/agents"),
        "{}",
        s_out.message
    );
}
