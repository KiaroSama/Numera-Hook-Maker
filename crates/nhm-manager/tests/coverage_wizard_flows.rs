use std::io::Cursor;

use nhm_manager::catalog::HOOK_CATALOG;
use nhm_manager::wizard::create_hook::prompt_project_roots;
use nhm_manager::wizard::flows::{run_custom_hook_menu, run_uninstall_flow};
use tempfile::tempdir;

#[test]
fn config_install_dry_run_collects_a_target_without_writing_settings() {
    let tools = tempdir().unwrap();
    let project = tempdir().unwrap();
    let config = tools.path().join("sync-hooks.json");
    let mut input = Cursor::new(format!("3\n1\n{}\ndone\n", project.path().display()));
    let mut transcript = Vec::new();

    run_custom_hook_menu(
        &mut input,
        &mut transcript,
        tools.path(),
        &config,
        true,
        "fixture",
    )
    .unwrap();

    let transcript = String::from_utf8(transcript).unwrap();
    assert!(transcript.contains("Select hook number"));
    assert!(transcript.contains("Project #1 path"));
    assert!(!config.exists());
    assert_eq!(tools.path().read_dir().unwrap().count(), 0);
    assert_eq!(project.path().read_dir().unwrap().count(), 0);
}

#[test]
fn mixed_management_selection_reprompts_before_dry_run_install() {
    let tools = tempdir().unwrap();
    let project = tempdir().unwrap();
    let config = tools.path().join("sync-hooks.json");
    let update = HOOK_CATALOG
        .iter()
        .filter(|entry| !entry.is_sync_engine)
        .count()
        + 3;
    let mut input = Cursor::new(format!(
        "1\n3,{update}\n3-4\n6\n3,5\n{}\ndone\n",
        project.path().display()
    ));
    let mut transcript = Vec::new();

    run_custom_hook_menu(
        &mut input,
        &mut transcript,
        tools.path(),
        &config,
        true,
        "fixture",
    )
    .unwrap();

    let transcript = String::from_utf8(transcript).unwrap();
    assert_eq!(transcript.matches("Select a hook").count(), 2);
    assert_eq!(transcript.matches("Select client(s)").count(), 2);
    assert!(transcript.contains("Project #1 path"));
    assert_eq!(tools.path().read_dir().unwrap().count(), 0);
    assert_eq!(project.path().read_dir().unwrap().count(), 0);
}

#[test]
fn target_prompt_validates_deduplicates_and_can_undo_project_roots() {
    let folder = tempdir().unwrap();
    let first = folder.path().join("project one");
    let second = folder.path().join("project two");
    std::fs::create_dir(&first).unwrap();
    std::fs::create_dir(&second).unwrap();
    let missing = folder.path().join("missing");
    let mut input = Cursor::new(format!(
        "undo\ndone\n\n{}\n{}\n{}\n{}\nundo\ndone\n",
        missing.display(),
        first.display(),
        first.join(".").display(),
        second.display()
    ));
    let mut transcript = Vec::new();

    let projects = prompt_project_roots(&mut input, &mut transcript, 1)
        .unwrap()
        .unwrap();
    assert_eq!(projects.len(), 1);
    assert_eq!(
        std::fs::canonicalize(&projects[0]).unwrap(),
        std::fs::canonicalize(&first).unwrap()
    );
    let mut cancelled = Cursor::new("0\n");
    assert_eq!(
        prompt_project_roots(&mut cancelled, &mut Vec::new(), 2),
        Ok(None)
    );
}

#[test]
fn uninstall_menu_with_no_registry_returns_without_requesting_a_selection() {
    let tools = tempdir().unwrap();
    let mut input = Cursor::new("\n");
    let mut transcript = Vec::new();

    run_uninstall_flow(&mut input, &mut transcript, tools.path(), "fixture").unwrap();

    let transcript = String::from_utf8(transcript).unwrap();
    assert!(transcript.contains("Project root path"));
    assert!(!transcript.contains("Select hook(s) to remove"));
    assert_eq!(tools.path().read_dir().unwrap().count(), 0);
}
