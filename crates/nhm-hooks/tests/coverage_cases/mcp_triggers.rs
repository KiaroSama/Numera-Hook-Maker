use super::*;
use serde_json::json;

#[test]
fn trigger_line_caps_at_two_and_respects_disabled_connectors_and_required_files() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(get_connector_trigger_line("   ", &[], ""), "");
    assert_eq!(get_connector_trigger_keys("   ", &[], ""), "");

    // Trigger matching covers V107 entries including slint, cloudflare, omniroute, context-mode, hackerone, dep, media-gen.
    let slint_prompt = "update my .slint UI file";
    assert!(
        get_connector_trigger_keys(slint_prompt, &[], dir.path().to_str().unwrap())
            .split(',')
            .any(|k| k == "slint")
    );
    let gated = ConnectorTrigger {
        key: "fixture-gated",
        connector: "",
        route: "fixture",
        pattern: "fixture",
        requires_file: Some("marker.txt"),
    };
    assert!(!trigger_applicable(&gated, &[], ""));
    assert!(!trigger_applicable(
        &gated,
        &[],
        dir.path().to_str().unwrap()
    ));
    std::fs::write(dir.path().join("marker.txt"), "ok").unwrap();
    assert!(trigger_applicable(
        &gated,
        &[],
        dir.path().to_str().unwrap()
    ));

    for (prompt, expected) in [
        ("deploy cloudflare workers", "cloudflare"),
        ("check omniroute pricing", "omniroute"),
        ("run ctx_execute on huge log", "context-mode"),
        ("check hackerone program scope", "hackerone"),
        ("upgrade dependency package crate", "dep"),
        ("generate an image with numera-gen", "media-gen"),
        ("review the video clip.mp4", "video"),
        ("search reddit forum thread", "web"),
        ("remember what do i prefer", "memory"),
        ("control desktop app click the button", "desktop"),
        ("who calls render_frame", "code"),
        ("check console errors in devtools", "page"),
        ("use playwright automation", "playwright"),
    ] {
        let keys = get_connector_trigger_keys(prompt, &[], "");
        assert!(keys.split(',').any(|k| k == expected), "{prompt}: {keys}");
    }

    // Multiple triggers cap the summary line at 2 routes.
    let multi =
        "I'm stuck on this error while scraping reddit and inspecting blender scene and api docs";
    let line = get_connector_trigger_line(multi, &[], "");
    assert!(line.starts_with("CONNECTORS first: "));
    assert_eq!(line.matches("; ").count(), 1, "{line}");

    // Disabled advisory dedupes and sorts connector names.
    let adv = get_disabled_connector_prompt_advisory(
        "Use Blender and blender and Context7 please",
        &[
            "Context7".into(),
            "blender".into(),
            "".into(),
            "unused".into(),
        ],
    );
    assert!(adv.contains("Context7, blender"), "{adv}");
    assert!(!adv.contains("unused"), "{adv}");
    assert_eq!(get_disabled_connector_prompt_advisory("hello", &[]), "");
    assert_eq!(
        get_disabled_connector_prompt_advisory("   ", &["blender".into()]),
        ""
    );
}

#[test]
fn desktop_pretool_note_detects_headed_flag_in_bool_args_and_command() {
    let headless =
        desktop_pretool_note("mcp__agent-desktop__click", Some(&json!({"target": "ok"})));
    assert!(headless.starts_with("DESKTOP HEADLESS:"), "{headless}");

    for payload in [
        json!({"headed": true}),
        json!({"args": ["--mode", "--headed"]}),
        json!({"command": "agent-desktop run --headed --json"}),
    ] {
        let note = desktop_pretool_note("mcp__agent-desktop__run", Some(&payload));
        assert!(note.starts_with("DESKTOP HEADED:"), "{payload}: {note}");
    }
}

#[test]
fn connector_pretool_notes_cover_skill_pairings_voice_and_suppressions() {
    assert!(connector_pretool_notes("   ", None, "", &[]).is_empty());

    let cases: &[(&str, &str, &str)] = &[
        ("mcp__Scrapling-Server__fetch", "", "SCRAPLING:"),
        (
            "mcp__plugin_playwright_playwright__click",
            "",
            "PLAYWRIGHT:",
        ),
        ("mcp__plugin_fa_fast-anything__scan", "", "FAST-ANYTHING:"),
        ("mcp__plugin_ra_rust-anything__gate", "", "RUST-ANYTHING:"),
        ("mcp__cloudflare__deploy", "", "CLOUDFLARE:"),
        (
            "mcp__Vercel-Labs-Agent-Desktop__snapshot",
            "",
            "DESKTOP HEADLESS:",
        ),
        ("computer", "", "DESKTOP ROUTE:"),
        ("mcp__plugin_slint_slint-docs__search", "", "SLINT:"),
        ("mcp__plugin_slint_slint-preview__check_slint", "", "SLINT:"),
        ("mcp__Numera-Gen-mcp__generate_image", "", "NUMERA GEN:"),
    ];
    for (tool, raw, needle) in cases {
        let notes = connector_pretool_notes(tool, None, raw, &[]);
        assert!(
            notes.iter().any(|n| n.contains(needle)),
            "{tool}: {notes:?}"
        );
    }

    // Pairing satisfied suppresses advisory.
    assert!(
        connector_pretool_notes(
            "mcp__Scrapling-Server__fetch",
            None,
            r#"{"skill":"anthropic-skills:scrapling-official"}"#,
            &[],
        )
        .is_empty()
    );
    assert!(
        connector_pretool_notes(
            "mcp__plugin_playwright_playwright__click",
            None,
            r#"{"name":"mcp__chrome-devtools__navigate"}"#,
            &[],
        )
        .is_empty()
    );
    assert!(
        connector_pretool_notes(
            "mcp__Numera-Gen-mcp__generate_image",
            None,
            "numera-gen:numera-gen",
            &[],
        )
        .is_empty()
    );
    // Disabled connector skips pairing note.
    assert!(
        connector_pretool_notes(
            "mcp__Numera-Gen-mcp__generate_image",
            None,
            "",
            &["Numera-Gen-mcp".into()],
        )
        .is_empty()
    );

    // Edit/Write voice reminder triggers for public docs, skips .ai/ and code and already-loaded voice skill.
    let doc_edit = json!({"file_path": "docs/guide.md"});
    let voice = connector_pretool_notes("Edit", Some(&doc_edit), "", &[]);
    assert!(voice.iter().any(|n| n.contains("VOICE:")), "{voice:?}");
    assert!(
        connector_pretool_notes(
            "Edit",
            Some(&doc_edit),
            r#"{"skill":"humanizer:humanizer"}"#,
            &[],
        )
        .is_empty()
    );
    assert!(
        connector_pretool_notes(
            "Edit",
            Some(&json!({"file_path": ".ai/memory.md"})),
            "",
            &[]
        )
        .is_empty()
    );
    assert!(
        connector_pretool_notes("Write", Some(&json!({"file_path": "src/main.rs"})), "", &[])
            .is_empty()
    );
}
