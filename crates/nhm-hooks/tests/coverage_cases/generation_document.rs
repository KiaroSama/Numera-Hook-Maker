use std::fs;

use serde_json::{Value, json};

use super::{
    generation::{test_generation_retired, test_generation_summary_text},
    generation_schema::{
        DocState, GenerationScope, MAX_GENERATION_BYTES, get_generation_document_state,
        get_generation_readiness, new_generation_document,
    },
};

#[test]
fn saved_generation_preserves_current_and_retired_tasks_across_document_reads() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("generation.json");
    let scope = GenerationScope {
        session: "s1".into(),
        client: "claude".into(),
        root: dir.path().to_str().unwrap().into(),
        actor: "main".into(),
        path: path.clone(),
    };
    let time = "2026-03-01T10:00:00Z";
    let mut document = new_generation_document(&scope);
    document["generations"] = json!([{
        "taskId":"current","actor":"main","state":"ready","evidence":"verified-current",
        "verdicts":[{"gate":"Completion","affirmative":true,"at":time}],
        "publication":null,"endedAt":null,
    }]);
    document["tombstones"] = json!([{"taskId":"previous","actor":"main","endedAt":time}]);
    assert!(matches!(
        get_generation_document_state(&path),
        DocState::Absent
    ));
    let read = |value: &Value| {
        fs::write(&path, format!("\u{feff}{value}")).unwrap();
        get_generation_document_state(&path)
    };
    let DocState::Valid(saved) = read(&document) else {
        panic!("valid BOM-prefixed document was not loaded");
    };
    assert_eq!(saved, document);
    assert!(test_generation_retired(&saved, "previous", "main"));
    assert!(!test_generation_retired(&saved, "previous", "worker"));
    assert!(!test_generation_retired(&saved, "current", "main"));
    let mut newer = saved.clone();
    newer["schema"] = json!(2);
    assert!(matches!(read(&newer), DocState::Unsupported));
    for (field, invalid) in [
        ("/generations/0/endedAt", json!(time)),
        ("/generations/0/verdicts/0/affirmative", json!("yes")),
        ("/generations/0/verdicts/0/at", json!("yesterday")),
        (
            "/generations/0/publication",
            json!({"at":time,"ready":true,"failure":"pending","reported":false}),
        ),
        ("/tombstones/0/taskId", json!("current")),
        ("/sessionId", json!("")),
    ] {
        let mut bad = saved.clone();
        *bad.pointer_mut(field).unwrap() = invalid;
        assert!(matches!(read(&bad), DocState::Corrupt), "{field}");
    }
    fs::write(&path, vec![b' '; (MAX_GENERATION_BYTES + 1) as usize]).unwrap();
    assert!(matches!(
        get_generation_document_state(&path),
        DocState::Corrupt
    ));
}

#[test]
fn current_evidence_and_unresolved_gates_control_readiness() {
    let mut record = json!({
        "state":"ready","evidence":"current",
        "verdicts":[{"gate":"Completion","affirmative":true}],
    });
    let ready = get_generation_readiness(Some(&record), &[], "current");
    assert!(ready.ready && ready.missing.is_empty());
    assert_eq!(ready.evidence, "current");
    record["state"] = json!("finalized");
    record["verdicts"][0]["affirmative"] = json!(false);
    let status = get_generation_readiness(
        Some(&record),
        &[
            "handoff".into(),
            "not a named gate".into(),
            "handoff".into(),
        ],
        "new",
    );
    assert!(!status.ready);
    assert_eq!(
        status.missing,
        [
            "Completion",
            "evidence-moved",
            "handoff",
            "publication-unverified",
            "unverified-objection",
        ]
    );
}

#[test]
fn closing_summary_requires_two_actual_sections_not_examples_or_placeholders() {
    for accepted in [
        "**DONE: tests passed**\n\n\n**REMAINING: none**",
        "**انجام شده: تست شد**\n\n\n**باقی مانده: بازبینی**",
        "\u{200f}**DONE: tests passed**\n\n\n**REMAINING: none**",
    ] {
        assert!(test_generation_summary_text(accepted), "{accepted}");
    }
    for rejected in [
        "",
        "## DONE\n- tests passed\n## REMAINING\n- review",
        "**DONE: tests passed**\n\n\n**REMAINING: TODO**",
        "**REMAINING: review**\n\n\n**DONE: tests passed**",
        "> **DONE: tests passed**\n\n\n> **REMAINING: review**",
        "~~~example\n**DONE: tests passed**\n\n\n**REMAINING: review**\n~~~",
        "**DONE: <notes>**\n\n\n**REMAINING: review**",
    ] {
        assert!(!test_generation_summary_text(rejected), "{rejected}");
    }
}
