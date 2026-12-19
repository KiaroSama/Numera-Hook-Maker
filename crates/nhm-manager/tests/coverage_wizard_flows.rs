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

#[test]
fn sync_group_wizard_registers_two_projects_and_removes_only_the_selected_project() {
    use nhm_manager::registry::storage::read_install_registry;

    let tools = tempdir().unwrap();
    let projects = tempdir().unwrap();
    let first = projects.path().join("project one");
    let second = projects.path().join("project two");
    std::fs::create_dir(&first).unwrap();
    std::fs::create_dir(&second).unwrap();
    let config = tools.path().join("sync-hooks.json");
    let input = format!(
        "1\n2\nFixture Group\n{}\n{}\ndone\n3\n",
        first.display(),
        second.display()
    );
    let mut transcript = Vec::new();
    run_custom_hook_menu(
        &mut Cursor::new(input.as_bytes()),
        &mut transcript,
        tools.path(),
        &config,
        true,
        "fixture",
    )
    .unwrap();
    assert!(!config.exists());
    assert_eq!(first.read_dir().unwrap().count(), 0);
    assert_eq!(second.read_dir().unwrap().count(), 0);

    run_custom_hook_menu(
        &mut Cursor::new(input.as_bytes()),
        &mut Vec::new(),
        tools.path(),
        &config,
        false,
        "fixture",
    )
    .unwrap();
    let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(&config).unwrap()).unwrap();
    let profile = &doc["profiles"][0];
    assert_eq!(profile["id"], "fixture-group");
    assert_eq!(profile["name"], "Fixture Group");
    let routes = profile["routes"].as_array().unwrap();
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0]["source"]["name"], "project one");
    assert_eq!(routes[0]["destination"]["name"], "project two");
    assert_eq!(routes[1]["source"]["name"], "project two");
    assert_eq!(routes[1]["destination"]["name"], "project one");
    assert_eq!(read_install_registry(tools.path()).installs.len(), 2);
    let sibling = second.join(".codex/hooks.json");
    let prior = std::fs::read(&sibling).unwrap();

    let mut out = Vec::new();
    run_uninstall_flow(
        &mut Cursor::new(format!("{}\n99\n0\n", first.display())),
        &mut out,
        tools.path(),
        "fixture",
    )
    .unwrap();
    let out = String::from_utf8(out).unwrap();
    assert_eq!(out.matches("Select hook(s) to remove").count(), 2);
    assert_eq!(read_install_registry(tools.path()).installs.len(), 2);

    run_uninstall_flow(
        &mut Cursor::new(format!("{}\n1\n", first.display())),
        &mut Vec::new(),
        tools.path(),
        "fixture",
    )
    .unwrap();
    let remaining = read_install_registry(tools.path());
    assert_eq!(remaining.installs.len(), 1);
    let managed = remaining.installs[0].as_managed().unwrap();
    assert_eq!(
        std::fs::canonicalize(&managed.target_project_root).unwrap(),
        std::fs::canonicalize(&second).unwrap()
    );
    assert_eq!(std::fs::read(&sibling).unwrap(), prior);
}

#[test]
fn wizard_sync_reset_preserves_configuration_on_cancel_and_clears_after_confirmation() {
    let tools = tempdir().unwrap();
    let config = tools.path().join("sync-hooks.json");
    let original = br#"{"profiles":[{"id":"fixture","name":"Fixture","routes":[]}]}"#;
    std::fs::write(&config, original).unwrap();
    let reset = HOOK_CATALOG
        .iter()
        .filter(|entry| !entry.is_sync_engine)
        .count()
        + 6;
    for answer in ["n", "y"] {
        let mut out = Vec::new();
        run_custom_hook_menu(
            &mut Cursor::new(format!("1\n{reset}\n{answer}\n")),
            &mut out,
            tools.path(),
            &config,
            false,
            "fixture",
        )
        .unwrap();
        let out = String::from_utf8(out).unwrap();
        assert!(out.contains("Clear wizard-created sync profiles"));
        let saved = std::fs::read(&config).unwrap();
        if answer == "n" {
            assert_eq!(saved, original);
        } else {
            assert_eq!(
                serde_json::from_slice::<serde_json::Value>(&saved).unwrap(),
                serde_json::json!({"profiles":[]})
            );
        }
    }
}
