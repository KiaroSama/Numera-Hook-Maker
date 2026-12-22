use nhm_core::clock::{Duration, Utc};
use std::fs;

use super::check_monthly_refresh;

#[test]
fn feature_metadata_requires_a_direct_physical_child() {
    let temp = tempfile::tempdir().unwrap();
    let specs = temp.path().join("specs");
    let active = specs.join("001-feature");
    let other = temp.path().join("different").join("001-feature");
    fs::create_dir_all(&active).unwrap();
    fs::create_dir_all(&other).unwrap();
    assert!(super::verified_feature(&active, &specs));
    assert!(!super::verified_feature(&other, &specs));
    #[cfg(not(windows))]
    {
        let sibling = temp.path().join("Specs").join("001-feature");
        fs::create_dir_all(&sibling).unwrap();
        assert!(!super::verified_feature(&sibling, &specs));
        let link = specs.join("redirect");
        std::os::unix::fs::symlink(&other, &link).unwrap();
        assert!(!super::verified_feature(&link, &specs));
    }
}

#[test]
fn speckit_refresh_uses_latest_relevant_date_and_deduplicates_an_old_record() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    let docs = project.join(".ai");
    let state = dir.path().join("state");
    fs::create_dir_all(&docs).unwrap();
    let commands = docs.join("COMMANDS.md");
    let old = (Utc::now() - Duration::from_hours(1440))
        .format("%Y-%m-%d")
        .to_string();
    let recent = (Utc::now() - Duration::from_hours(48))
        .format("%Y-%m-%d")
        .to_string();
    let cwd = project.to_str().unwrap();

    fs::write(
        &commands,
        format!("Spec Kit refresh: {old}\nUnrelated date: {recent}"),
    )
    .unwrap();
    let first = check_monthly_refresh(cwd, "fixture", Some(&state)).unwrap();
    assert!(first.contains(&format!("last: {old}")));
    assert!(check_monthly_refresh(cwd, "fixture", Some(&state)).is_none());
    fs::write(
        &commands,
        format!("Spec Kit refresh: {old}\nSpecify integration upgrade: {recent}\nSpec Kit refresh: 3026-99-99"),
    ).unwrap();
    assert!(check_monthly_refresh(cwd, "fixture", Some(&state)).is_none());
}

#[test]
fn speckit_execute_handles_non_relevant_events_missing_cwd_and_basic_paths() {
    use nhm_protocol::client::{ClientId, HookInput, HookResultKind};

    let empty = HookInput::default();
    assert_eq!(
        super::execute(&empty, Some(ClientId::Claude)).kind,
        HookResultKind::Silent
    );

    let dir = tempfile::tempdir().unwrap();
    let cwd = dir.path().to_string_lossy().into_owned();
    let stop_no_spec = HookInput {
        hook_event_name: Some("Stop".to_owned()),
        cwd: Some(cwd.clone()),
        session_id: Some("sk-cov-1".to_owned()),
        ..Default::default()
    };
    let _ = super::execute(&stop_no_spec, Some(ClientId::Claude));

    // Feature spec + plan + incomplete tasks exercises run_stop.
    let feat_dir = dir.path().join("specs/001-cov");
    fs::create_dir_all(&feat_dir).unwrap();
    fs::create_dir_all(dir.path().join(".specify")).unwrap();
    fs::write(
        dir.path().join(".specify/feature.json"),
        r#"{"feature":"001-cov"}"#,
    )
    .unwrap();
    fs::write(feat_dir.join("spec.md"), "# Spec\n").unwrap();
    fs::write(feat_dir.join("plan.md"), "# Plan\n").unwrap();
    fs::write(
        feat_dir.join("tasks.md"),
        "- [x] T001 done\n- [ ] T002 pending\n",
    )
    .unwrap();
    let _ = super::execute(&stop_no_spec, Some(ClientId::Claude));
    let pre = HookInput {
        hook_event_name: Some("PreToolUse".to_owned()),
        cwd: Some(cwd),
        session_id: Some("sk-cov-2".to_owned()),
        tool_name: Some("Edit".to_owned()),
        tool_input: Some(serde_json::json!({"file_path": feat_dir.join("spec.md")})),
        ..Default::default()
    };
    let _ = super::execute(&pre, Some(ClientId::Codex));

    // Transcript with 3 edits, change request, and no speckit step hits run_stop block path.
    let tx = dir.path().join("sk-stop.jsonl");
    let lines = [
        serde_json::json!({"type": "user", "message": {"role": "user", "content": "implement a new feature that spans three separate files in the codebase"}}).to_string(),
        serde_json::json!({"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Edit", "input": {"file_path": "src/a.rs"}}]}}).to_string(),
        serde_json::json!({"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Write", "input": {"file_path": "src/b.rs"}}]}}).to_string(),
        serde_json::json!({"type": "assistant", "message": {"content": [{"type": "tool_use", "name": "Edit", "input": {"file_path": "src/c.rs"}}]}}).to_string(),
    ];
    fs::write(&tx, lines.join("\n") + "\n").unwrap();
    let stop_blk = HookInput {
        hook_event_name: Some("Stop".to_owned()),
        cwd: Some(dir.path().to_string_lossy().into_owned()),
        session_id: Some("sk-cov-blk".to_owned()),
        transcript_path: Some(tx.to_string_lossy().into_owned()),
        ..Default::default()
    };
    let _b1 = super::execute(&stop_blk, Some(ClientId::Claude));
    let _b2 = super::execute(&stop_blk, Some(ClientId::Claude));
}
