use super::*;

#[test]
fn summary_recognizes_visible_bilingual_sections_and_multiline_bodies() {
    for text in [
        "### **DONE**:\n- Updated the guide.\n### REMAINING:\n- Review examples.",
        "\u{200f}انجام‌شده: به‌روزرسانی راهنما\nباقی‌مانده: بررسی نمونه‌ها",
        "DONE: Edited the notes.\nREMAINING — Review the draft.",
    ] {
        assert!(test_generation_summary_text(text), "{text}");
    }
}

#[test]
fn summary_checks_order_and_requires_substantive_visible_bodies() {
    for text in [
        "",
        "REMAINING: One sample.\nDONE: Edited the guide.",
        "DONE: TODO\nREMAINING: Review the draft.",
        "DONE: Edited the guide.\nREMAINING: <placeholder>",
        "> DONE: Quoted work.\n> REMAINING: Quoted plans.",
        "    DONE: Indented example.\n    REMAINING: Indented example.",
    ] {
        assert!(!test_generation_summary_text(text), "{text}");
    }
    assert!(!test_generation_summary_text(&"x".repeat(1_048_577)));
}

#[test]
fn summary_fences_only_close_with_matching_marker_and_length() {
    let hidden = "~~~~text\nDONE: Example work.\n~~~\nREMAINING: Example plan.\n```\n~~~~";
    assert!(!test_generation_summary_text(hidden));
    assert!(test_generation_summary_text(&format!(
        "{hidden}\nDONE: Updated a fixture.\nREMAINING: Review results."
    )));
}

#[test]
fn generation_prunes_only_ready_finalized_entries_and_preserves_known_tasks() {
    let mut doc = json!({
        "generations": [
            {"taskId": "published", "actor": "main", "state":"finalized",
             "publication":{"ready":true}, "verdicts":[{"affirmative":true}], "endedAt":"stamp"},
            {"taskId":"negative","actor":"main","state":"finalized",
             "publication":{"ready":true},"verdicts":[{"affirmative":false}]},
            {"taskId":"working","actor":"main","state":"working","publication":null},
            {"taskId":"unready","actor":"main","state":"finalized","publication":{"ready":false}}
        ],
        "tombstones": []
    });
    assert_eq!(remove_terminal_generations(&mut doc), 1);
    assert_eq!(doc["generations"].as_array().unwrap().len(), 3);
    assert!(test_generation_retired(&doc, "published", "main"));
    assert!(!test_generation_retired(&doc, "published", "other"));
    assert_eq!(doc["tombstones"][0]["endedAt"], "stamp");
    assert_eq!(remove_terminal_generations(&mut doc), 0);
}
