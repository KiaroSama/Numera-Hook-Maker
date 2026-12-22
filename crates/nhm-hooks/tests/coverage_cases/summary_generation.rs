use super::*;

#[test]
fn summary_recognizes_visible_localized_paragraphs() {
    for text in [
        "**DONE: Updated the guide.**\n\n\n**REMAINING: Review examples.**",
        "\u{200f}**انجام‌شده: به‌روزرسانی راهنما**\n\n\n**باقی‌مانده: بررسی نمونه‌ها**",
        "**DONE: Edited the notes.**\n\n\n**REMAINING — Review the draft.**",
    ] {
        assert!(test_generation_summary_text(text), "{text}");
    }
}

#[test]
fn summary_checks_order_and_requires_substantive_visible_bodies() {
    for text in [
        "",
        "**REMAINING: One sample.**\n\n\n**DONE: Edited the guide.**",
        "**DONE: TODO**\n\n\n**REMAINING: Review the draft.**",
        "**DONE: Edited the guide.**\n\n\n**REMAINING: <placeholder>**",
        "> **DONE: Quoted work.**\n\n\n> **REMAINING: Quoted plans.**",
        "    **DONE: Indented example.**\n\n\n    **REMAINING: Indented example.**",
    ] {
        assert!(!test_generation_summary_text(text), "{text}");
    }
    assert!(!test_generation_summary_text(&"x".repeat(1_048_577)));
}

#[test]
fn summary_fences_only_close_with_matching_marker_and_length() {
    let hidden =
        "~~~~text\n**DONE: Example work.**\n\n\n~~~\n**REMAINING: Example plan.**\n```\n~~~~";
    assert!(!test_generation_summary_text(hidden));
    assert!(test_generation_summary_text(&format!(
        "{hidden}\n\n**DONE: Updated a fixture.**\n\n\n**REMAINING: Review results.**"
    )));
}

#[test]
fn hidden_multiline_comments_do_not_supply_summary() {
    let hidden = "<!-- example\r\n```\r\n\r\n**DONE: Example work.**\r\n\r\n**REMAINING: Example plan.**\r\n-->";
    assert!(!test_generation_summary_text(hidden));
    assert!(test_generation_summary_text(&format!(
        "{hidden}\n\n**DONE: Updated a fixture.**\n\n**REMAINING: Review results.**"
    )));
    assert!(!test_generation_summary_text(
        "<!--\n\n**DONE: Example work.**\n\n**REMAINING: Example plan.**"
    ));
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

#[test]
fn ensure_generation_entry_handles_retired_existing_capacity_and_missing_array() {
    let scope = GenerationScope {
        session: "s-cap".to_owned(),
        client: "claude".to_owned(),
        root: "/tmp".to_owned(),
        actor: "main".to_owned(),
        path: PathBuf::from("/tmp/gen-cap.json"),
    };
    let id_ret = GenerationIdentity {
        scope: scope.clone(),
        task_id: "ret-1".to_owned(),
        actor: "main".to_owned(),
    };
    let mut doc = json!({
        "generations": [],
        "tombstones": [{"taskId": "ret-1", "actor": "main", "endedAt": "t"}]
    });
    assert_eq!(
        ensure_generation_entry(&mut doc, &id_ret, "ev"),
        Err("retired")
    );

    let id_new = GenerationIdentity {
        scope: scope.clone(),
        task_id: "t-1".to_owned(),
        actor: "main".to_owned(),
    };
    assert_eq!(ensure_generation_entry(&mut doc, &id_new, "ev"), Ok(0));
    assert_eq!(ensure_generation_entry(&mut doc, &id_new, "ev2"), Ok(0));

    // Fill to GENERATION_MAX_ENTRIES with one ready finalized entry -> prunes and inserts.
    let mut gens = vec![json!({
        "taskId": "old-done", "actor": "main", "state": "finalized",
        "publication": {"ready": true}, "verdicts": [{"affirmative": true}], "endedAt": "t0"
    })];
    for i in 1..GENERATION_MAX_ENTRIES {
        gens.push(json!({
            "taskId": format!("live-{i}"), "actor": "main", "state": "working",
            "publication": null, "verdicts": [], "endedAt": null
        }));
    }
    let mut full = json!({"generations": gens, "tombstones": []});
    let id_more = GenerationIdentity {
        scope: scope.clone(),
        task_id: "extra-1".to_owned(),
        actor: "main".to_owned(),
    };
    assert!(ensure_generation_entry(&mut full, &id_more, "ev").is_ok());
    // Now all entries are working -> capacity error.
    let id_overflow = GenerationIdentity {
        scope,
        task_id: "extra-2".to_owned(),
        actor: "main".to_owned(),
    };
    assert_eq!(
        ensure_generation_entry(&mut full, &id_overflow, "ev"),
        Err("capacity")
    );
    let mut bad = json!({"generations": "not-array", "tombstones": []});
    assert_eq!(
        ensure_generation_entry(&mut bad, &id_new, "ev"),
        Err("persistence-failed")
    );
}

#[test]
fn publish_read_failure_once_and_get_record_cover_identity_missing_and_valid_paths() {
    let empty = json!({});
    assert!(get_generation_record(&empty).is_none());
    assert_eq!(read_generation_failure_once(&empty), "");
    let pub_err = publish_generation_summary(&empty, true, &[]);
    assert!(!pub_err.published);
    assert_eq!(pub_err.failure, "identity-unavailable");
}
