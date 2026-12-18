use std::fs;

use nhm_hooks::skills_check::stop_gate::{
    get_skill_accounted, get_skill_closing_decision, get_skill_shortlist, get_skill_shortlist_path,
    get_skills_used_line, get_unused_shortlisted_skills, save_skill_accounted,
    save_skill_shortlist, test_library_skill_read,
};
use nhm_hooks::test_completion_check::ledger::CompletionLedger;
use serde_json::json;
use tempfile::tempdir;

fn names(items: &[&str]) -> Vec<String> {
    items.iter().map(|name| (*name).into()).collect()
}

#[test]
fn shortlists_persist_offered_and_accounted_skills_for_one_session() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    let path = get_skill_shortlist_path(&state, "project", "session-a");
    let sibling = get_skill_shortlist_path(&state, "project", "session-b");
    assert_ne!(path, sibling);
    save_skill_shortlist(&path, &[]);
    save_skill_accounted(&path, &[]);
    assert!(!path.exists());
    save_skill_shortlist(
        &path,
        &names(&["  alpha ", "", "two|three", "alpha", "beta"]),
    );
    save_skill_accounted(&path, &names(&["alpha", " alpha "]));
    save_skill_shortlist(&path, &names(&["beta", "gamma"]));
    save_skill_accounted(&path, &names(&["gamma"]));
    assert_eq!(get_skill_shortlist(&path), ["alpha", "beta", "gamma"]);
    assert_eq!(get_skill_accounted(&path), ["alpha", "gamma"]);
    assert!(get_skill_accounted(&sibling).is_empty());
    assert!(get_skill_shortlist(&sibling).is_empty());

    for incompatible in ["", "HookMakerSkillsShortlist|1\nalpha\n|beta"] {
        fs::write(&path, incompatible).unwrap();
        assert!(get_skill_shortlist(&path).is_empty());
        assert!(get_skill_accounted(&path).is_empty());
    }
}

#[test]
fn skill_close_only_credits_exact_names_and_unambiguous_skips() {
    let shortlist = names(&["one:review", "two:review", "one:format", "lint", "done"]);
    let transcript = r#"{"file_path":"/tmp/skills/lint/SKILL.md"}"#;
    let used = "none - review: skipped, format: unnecessary";
    let r = get_unused_shortlisted_skills(
        &shortlist,
        &names(&["done"]),
        transcript,
        Some(used),
        "codex",
    );
    assert_eq!(r.names, ["one:review", "two:review"]);
    assert_eq!(r.answered, ["one:format", "lint"]);
    let raw = r#"{"skill":"one:review"}"#;
    let r = get_unused_shortlisted_skills(
        &r.names,
        &[],
        raw,
        Some("prefix-two:review two:review-extra two:review:other"),
        "codex",
    );
    assert_eq!(r.answered, ["one:review"]);
    assert_eq!(r.all, ["two:review"]);
    assert_eq!(r.total, 1);
    assert!(!test_library_skill_read(
        r#"{"file_path":"/tmp/lint-extra/SKILL.md"}"#,
        "lint"
    ));
}

#[test]
fn skill_close_distinguishes_advisory_missing_and_accounted_outcomes() {
    let skills = names(&["lint"]);
    let empty = get_skill_closing_decision("", "", &skills, &[], false, "codex");
    assert_eq!(
        (empty.kind, empty.token.as_str()),
        ("advisory", "none-invoked")
    );
    let invoked = get_skill_closing_decision("Done", "", &skills, &[], true, "codex");
    assert_eq!(
        (invoked.kind, invoked.token.as_str()),
        ("block", "missing-after-invoke")
    );
    let work =
        get_skill_closing_decision("Done", r#"{"name":"Edit"}"#, &skills, &[], false, "codex");
    assert!(work.token.starts_with("missing-after-work"));
    assert!(work.text.contains("lint"));
    let incomplete =
        get_skill_closing_decision("Skills used: other", "", &skills, &[], false, "codex");
    assert_eq!(incomplete.token, "shortlisted-unused|lint");
    let done = get_skill_closing_decision("Skills used: lint", "", &skills, &[], false, "codex");
    assert_eq!(done.kind, "silent");
    assert_eq!(done.answered, ["lint"]);
    assert_eq!(
        get_skills_used_line(r#"Done\n**Skills used: lint\nrest"#)
            .as_deref()
            .map(str::trim),
        Some("lint")
    );
}

#[test]
fn skill_close_shows_full_outstanding_list_when_summary_is_capped() {
    let skills: Vec<_> = (0..8).map(|i| format!("skill-{i}")).collect();
    let r = get_unused_shortlisted_skills(&skills, &[], "", None, "codex");
    assert_eq!(r.names, skills[..6]);
    assert_eq!(r.all, skills);
    assert_eq!(r.total, 8);
    let closing = get_skill_closing_decision("Skills used: none", "", &skills, &[], false, "codex");
    assert!(closing.text.contains("8 outstanding"));
    assert!(closing.text.contains("skill-7"));
}

#[test]
fn ledger_preserves_unknown_notes_but_diagnoses_them_once_per_change() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    fs::create_dir(&state).unwrap();
    let cwd = dir.path().to_str().unwrap();
    let path = state.join("TestCompletionCheck-proj.json");
    fs::write(&path, r#"{"resolvedIncident":"legacy-resolved","pendingNoteKey":"legacy-open","pendingNoteBaseline":42,"pendingNoteReason":"needs context","custom":"kept"}"#).unwrap();
    let mut ledger = CompletionLedger::load(&state, cwd, "proj", 1);
    assert!(ledger.test_incident_resolved("legacy-resolved"));
    assert_eq!(ledger.pending_notes["legacy-open"]["baseline"], 42);
    assert!(!ledger.test_pending_note_satisfied("legacy-open"));
    let diag = ledger.get_unknown_note_diagnostic();
    assert_eq!(diag.len(), 1);
    assert!(diag[0].contains("legacy-open"));
    assert!(ledger.get_unknown_note_diagnostic().is_empty());

    let backup = ledger.backup_completion_ledger().unwrap();
    assert_eq!(fs::read(&backup).unwrap(), fs::read(&path).unwrap());
    assert_eq!(ledger.backup_completion_ledger().unwrap(), backup);
    assert_eq!(
        ledger.pending_notes["legacy-open"]["reason"],
        "needs context"
    );
}

#[test]
fn ledger_removes_resolved_pending_obligations_without_touching_other_notes() {
    let dir = tempdir().unwrap();
    let state = fs::canonicalize(dir.path()).unwrap();
    let cwd = state.to_str().unwrap();
    let mut first = CompletionLedger::load(&state, cwd, "proj", 1);
    let receipt = state.join("TestRunGuard-result-proj-1.json");
    fs::write(&receipt, json!({"workingDirectory":cwd,"runId":"fixture-1","commandFingerprint":"cargo-test","overall":"failed"}).to_string()).unwrap();
    let origin = first
        .new_note_origin("result", receipt.to_str().unwrap())
        .unwrap();
    first.register_pending_note("one", "first receipt", Some(origin.clone()));
    first.register_pending_note("two", "second note", Some(origin));
    first.add_expired_marker("marker", "one");
    first.add_expired_marker("marker", "duplicate marker");
    first.add_resolved_incident("one");
    assert!(first.test_incident_resolved("one"));
    assert!(!first.pending_notes.contains_key("one"));
    assert_eq!(first.pending_notes["two"]["reason"], "second note");
    assert_eq!(first.expired_markers.len(), 1);
}
