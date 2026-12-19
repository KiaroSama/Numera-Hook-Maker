use nhm_core::cbm_transcript::{
    cbm_project_name, get_cbm_project_db_path, parse_claude_transcript, read_claude_transcript,
    test_cbm_installed, test_codebase_structure_prompt,
};
use serde_json::json;
use std::fs;
use std::path::Path;

#[test]
fn transcript_preserves_readable_turn_order_with_bom_crlf_and_unrecognized_rows() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("transcript.jsonl");
    let turns = [
        format!(
            "\u{feff}{}",
            json!({"message":{"role":"user","content":"Outline the drawing workflow."}})
        ),
        String::new(),
        "{unfinished".to_owned(),
        json!({"message":null}).to_string(),
        json!({"message":{"role":"system","content":"not a conversation turn"}}).to_string(),
        json!({"message":{"role":"assistant","content":[
            {"type":"text","text":"Start with a sketch."},
            {"type":"image","source":{"name":"thumbnail"}},
            {"type":"text","text":"Then choose a palette."}
        ]}})
        .to_string(),
        json!({"message":{"role":"user","content":"Thanks."}}).to_string(),
    ];
    let raw = turns.join("\r\n");
    fs::write(&path, raw.as_bytes()).unwrap();
    let parsed = parse_claude_transcript(&path, 4_096);
    assert!(parsed.ok && !parsed.partial);
    assert_eq!(
        parsed
            .entries
            .iter()
            .map(|e| (e.role.as_str(), e.text.as_str()))
            .collect::<Vec<_>>(),
        [
            ("user", "Outline the drawing workflow."),
            ("assistant", "Start with a sketch.\nThen choose a palette."),
            ("user", "Thanks."),
        ]
    );
    assert!(parsed.entries.iter().all(|e| e.skill_calls.is_empty()));
}

#[test]
fn transcript_preserves_inert_skill_metadata_separately_from_conversation_text() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("transcript.jsonl");
    let turns = [
        json!({"message":{"role":"user","content":[
            {"type":"text","text":"<system-reminder>Fixture attachment: drawing.</system-reminder>"},
            {"type":"text","text":"Please sort the color swatches."},
            {"type":"text","text":"<command-name>palette-note</command-name>"}
        ]}}),
        json!({"message":{"role":"assistant","content":[
            {"type":"tool_use","name":"Skill","input":{"skill":"studio:color-palette"}},
            {"type":"tool_use","name":"Skill","input":{"skill":" "}},
            {"type":"tool_use","name":"Skill","input":{}},
            {"type":"tool_result"},
            {"type":"text","text":"The swatches are sorted."}
        ]}}),
    ];
    let raw = turns
        .iter()
        .map(|t| t.to_string())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    fs::write(&path, raw).unwrap();
    let result = read_claude_transcript(path.display().to_string(), 4_096).unwrap();
    assert_eq!(
        result,
        json!({
            "Entries":[
                {"Role":"user","Text":"Please sort the color swatches.","SkillCalls":[]},
                {"Role":"assistant","Text":"The swatches are sorted.","SkillCalls":["studio:color-palette"]}
            ],
            "Partial":false,"Ok":true
        })
    );
}

#[test]
fn transcript_size_and_availability_are_reported_separately() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("transcript.jsonl");
    assert!(!parse_claude_transcript(&path, 1024).ok);
    assert!(!parse_claude_transcript(dir.path(), 1024).ok);
    assert_eq!(
        read_claude_transcript(" ".into(), 1024).unwrap(),
        json!({"Entries":[],"Partial":false,"Ok":false})
    );
    let line = json!({"message":{"role":"user","content":"پالت رنگ"}}).to_string() + "\n";
    fs::write(&path, line.as_bytes()).unwrap();
    let exact = parse_claude_transcript(&path, line.len() as i64);
    assert!(exact.ok && !exact.partial);
    assert_eq!(exact.entries[0].text, "پالت رنگ");
    for limit in [-1, line.len() as i64 - 1] {
        let over = parse_claude_transcript(&path, limit);
        assert!(over.ok && over.partial && over.entries.is_empty());
    }
}

#[test]
fn cbm_inventory_and_structure_advice_accept_benign_local_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let cache = dir.path().display().to_string();
    assert_eq!(test_cbm_installed(String::new()).unwrap(), json!(false));
    assert_eq!(test_cbm_installed(cache.clone()).unwrap(), json!(false));
    fs::write(dir.path().join("_config.db"), b"fixture").unwrap();
    assert_eq!(test_cbm_installed(cache.clone()).unwrap(), json!(true));
    assert_eq!(cbm_project_name(".../---"), "root");
    assert_eq!(cbm_project_name("draw//water..color"), "draw-water.color");
    assert_eq!(cbm_project_name("visual/é"), "visual-c3a9");
    let long = cbm_project_name(&"paint".repeat(55));
    assert_eq!(long.len(), 200);
    assert_ne!(long, cbm_project_name(&("paint".repeat(55) + "other")));
    assert_eq!(
        get_cbm_project_db_path("draw//water..color".into(), cache).unwrap(),
        json!(
            Path::new(dir.path())
                .join("draw-water.color.db")
                .display()
                .to_string()
        )
    );
    for (prompt, expected) in [
        ("Explain the module structure", true),
        ("معماری این پروژه چیست؟", true),
        ("What color is chartreuse?", false),
        (" ", false),
    ] {
        assert_eq!(
            test_codebase_structure_prompt(prompt.into()).unwrap(),
            json!(expected)
        );
    }
}
