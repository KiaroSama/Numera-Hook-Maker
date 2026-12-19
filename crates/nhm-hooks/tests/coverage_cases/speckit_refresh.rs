use chrono::{Duration, Utc};
use std::fs;

use super::check_monthly_refresh;

#[test]
fn speckit_refresh_uses_latest_relevant_date_and_deduplicates_an_old_record() {
    let dir = tempfile::tempdir().unwrap();
    let project = dir.path().join("project");
    let docs = project.join(".ai");
    let state = dir.path().join("state");
    fs::create_dir_all(&docs).unwrap();
    let commands = docs.join("COMMANDS.md");
    let old = Utc::now().date_naive() - Duration::days(60);
    let recent = Utc::now().date_naive() - Duration::days(2);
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
