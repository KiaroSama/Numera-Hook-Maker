use std::io::Cursor;

use nhm_manager::catalog::HOOK_CATALOG;
use nhm_manager::wizard::create_hook::{prompt_project_roots, run_create_custom_hook};
use nhm_manager::wizard::flows::{StepOutcome, run_custom_hook_menu, run_uninstall_flow};
use tempfile::tempdir;

#[test]
fn config_install_dry_run_reads_env_without_writing_settings() {
    let tools = tempdir().unwrap();
    let project = tempdir().unwrap();
    let config = tools.path().join("sync-hooks.json");
    let mut hooks: Vec<_> = HOOK_CATALOG.iter().filter(|e| !e.is_sync_engine).collect();
    hooks.sort_by_key(|e| e.order);
    let env_dir = tools.path().join("hooks").join(hooks[0].internal_name);
    std::fs::create_dir_all(&env_dir).unwrap();
    std::fs::write(
        env_dir.join(".env"),
        format!(
            "CLIENTS=claude\nEVENTS=SessionStart\nTARGET_PROJECTS={}\n",
            project.path().display()
        ),
    )
    .unwrap();
    let mut input = Cursor::new("3\n1\n");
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
    assert!(!transcript.contains("Install these configured registrations"));
    assert!(!config.exists());
    assert_eq!(project.path().read_dir().unwrap().count(), 0);

    // Non-dry-run prompts for confirmation and leaves files untouched when declined.
    let mut confirm_in = Cursor::new("3\n1\n0\n1\nn\n");
    let mut confirm_tx = Vec::new();
    run_custom_hook_menu(
        &mut confirm_in,
        &mut confirm_tx,
        tools.path(),
        &config,
        false,
        "fixture",
    )
    .unwrap();
    let confirm_tx = String::from_utf8(confirm_tx).unwrap();
    assert_eq!(
        confirm_tx
            .matches("Install these configured registrations now?")
            .count(),
        2
    );
    assert!(!config.exists());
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
        "1\n3,{update}\n3-4\n1\n6\n3,5\n{}\ndone\n",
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
        "1\n2\nFixture Group\n{}\n{}\ndone\n3\n0\n\ny\n",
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

    let mut confirmation = Vec::new();
    run_custom_hook_menu(
        &mut Cursor::new(input.as_bytes()),
        &mut confirmation,
        tools.path(),
        &config,
        false,
        "fixture",
    )
    .unwrap();
    assert_eq!(
        String::from_utf8(confirmation)
            .unwrap()
            .matches("Save this sync profile and install hooks?")
            .count(),
        2
    );
    let doc: serde_json::Value = serde_json::from_slice(&std::fs::read(&config).unwrap()).unwrap();
    let profile = &doc["profiles"][0];
    assert!(
        profile["id"]
            .as_str()
            .is_some_and(|s| s.starts_with("sync-group-")),
        "unexpected profile id: {}",
        profile["id"]
    );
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
    let outcome = run_uninstall_flow(
        &mut Cursor::new(format!("{}\n99\n0\n0\n", first.display())),
        &mut out,
        tools.path(),
        "fixture",
    )
    .unwrap();
    assert_eq!(outcome, StepOutcome::Back);
    let out = String::from_utf8(out).unwrap();
    assert_eq!(out.matches("Select hook(s) to remove").count(), 2);
    assert_eq!(out.matches("Project root path").count(), 2);
    assert_eq!(read_install_registry(tools.path()).installs.len(), 2);

    for answer in ["n", ""] {
        let mut confirmation = Vec::new();
        run_uninstall_flow(
            &mut Cursor::new(format!(
                "{}\n1\n{answer}\n",
                std::fs::canonicalize(first.parent().unwrap())
                    .unwrap()
                    .display()
            )),
            &mut confirmation,
            tools.path(),
            "fixture",
        )
        .unwrap();
        assert!(
            String::from_utf8(confirmation)
                .unwrap()
                .contains("Remove 1 selected hook")
        );
        assert_eq!(read_install_registry(tools.path()).installs.len(), 2);
    }
    run_uninstall_flow(
        &mut Cursor::new(format!("{}\n1\n0\n1\ny\n", first.display())),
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
    let mut profile = serde_json::json!({"id":"fixture","name":"Fixture","routes":[]});
    profile["numeraWizardFingerprint"] =
        serde_json::json!(nhm_core::hash::sha256_hex(profile.to_string().as_bytes()));
    let manual = serde_json::json!({"id":"manual","name":"Manual","routes":[]});
    let original = serde_json::to_vec(&serde_json::json!({"profiles":[profile,manual]})).unwrap();
    std::fs::write(&config, &original).unwrap();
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
                serde_json::json!({"profiles":[manual]})
            );
        }
    }
}

#[test]
fn single_step_back_traverses_one_level_across_wizard_flows() {
    let tools = tempdir().unwrap();
    let config = tools.path().join("sync-hooks.json");
    // Main(1)->Existing(3)->Events(1)->Clients(1)->Projects(0)->Clients(0)->Events(0)->Hook(0)->Menu(0)->Back
    let mut transcript = Vec::new();
    let outcome = run_custom_hook_menu(
        &mut Cursor::new("1\n3\n1\n1\n0\n0\n0\n0\n0\n"),
        &mut transcript,
        tools.path(),
        &config,
        true,
        "fixture",
    )
    .unwrap();
    assert_eq!(outcome, StepOutcome::Back);
    let out = String::from_utf8(transcript).unwrap();
    assert_eq!(out.matches("Select an option").count(), 2);
    assert_eq!(out.matches("Select a hook").count(), 2);
    assert_eq!(out.matches("Select events").count(), 2);
    assert_eq!(out.matches("Select client(s)").count(), 2);
    assert_eq!(out.matches("Project #1 path").count(), 1);

    // Custom hook create: Template(1)->Name("Demo")->Note(0)->Name(0)->Template(0)->None
    let mut create_out = Vec::new();
    let created = run_create_custom_hook(
        &mut Cursor::new("1\nDemo Hook\n0\n0\n0\n"),
        &mut create_out,
        tools.path(),
    )
    .unwrap();
    assert_eq!(created, None);
    let create_text = String::from_utf8(create_out).unwrap();
    assert_eq!(create_text.matches("Select template").count(), 2);
    assert_eq!(create_text.matches("Custom hook name").count(), 2);
    assert_eq!(create_text.matches("Note or pattern text").count(), 1);
}

#[test]
fn regression_wizard_navigation() {
    let tools = tempdir().unwrap();
    let target = tempdir().unwrap();
    let cfg = tools.path().join("sync-hooks.json");
    let root = target.path().display();
    let mut shared = Vec::new();
    assert_eq!(
        run_custom_hook_menu(
            &mut Cursor::new(format!("1\n3-31\n1\n2\n{root}\ndone\n")),
            &mut shared,
            tools.path(),
            &cfg,
            true,
            "fixture"
        )
        .unwrap(),
        StepOutcome::Done
    );
    let shared = String::from_utf8(shared).unwrap();
    assert_eq!(shared.matches("How should they be configured?").count(), 1);
    assert_eq!(shared.matches("Select client(s)").count(), 1);

    // Invalid batch answer, back from the first event, then back from the second hook into the first roots.
    let mut input = format!("1\n3-31\ninvalid\n2\n0\n2\n1\n2\n{root}\ndone\n0\ndone\n");
    for _ in 1..29 {
        input.push_str(&format!("1\n2\n{root}\ndone\n"));
    }
    // Confirmation Back returns to the last roots, then clients, then events; previously entered answers remain.
    input.push_str("0\n0\n0\n\n\ndone\nn\n");
    let mut transcript = Vec::new();
    assert_eq!(
        run_custom_hook_menu(
            &mut Cursor::new(input),
            &mut transcript,
            tools.path(),
            &cfg,
            false,
            "fixture"
        )
        .unwrap(),
        StepOutcome::Done
    );
    let transcript = String::from_utf8(transcript).unwrap();
    assert_eq!(
        transcript.matches("How should they be configured?").count(),
        3
    );
    assert_eq!(transcript.matches("Start now?").count(), 2);
    assert!(transcript.matches("Select events").count() > 29);
    assert!(!cfg.exists());
    assert_eq!(target.path().read_dir().unwrap().count(), 0);

    let mut exit = Vec::new();
    assert_eq!(
        run_custom_hook_menu(
            &mut Cursor::new("1\n3-31\n2\n1\nExIt\n"),
            &mut exit,
            tools.path(),
            &cfg,
            false,
            "fixture"
        ),
        Err("WIZ:EXIT")
    );
    assert_eq!(target.path().read_dir().unwrap().count(), 0);
}

#[test]
fn relocate_flow_supports_empty_single_step_back_skip_and_sync_update() {
    use nhm_manager::wizard::relocate_flow::run_fix_relocated_projects;

    let tools = tempdir().unwrap();
    let cfg = tools.path().join("sync-hooks.json");

    // No candidates -> Done
    let done =
        run_fix_relocated_projects(&mut Cursor::new(""), &mut Vec::new(), tools.path(), &cfg)
            .unwrap();
    assert_eq!(done, StepOutcome::Done);

    // Two missing roots from sync config
    let missing_a = tools.path().join("missing-a");
    let missing_b = tools.path().join("missing-b");
    let live_a = tools.path().join("live-a");
    std::fs::create_dir(&live_a).unwrap();
    std::fs::write(
        &cfg,
        serde_json::to_vec(&serde_json::json!({
            "profiles": [{
                "id": "p1",
                "enabled": true,
                "routes": [{
                    "id": "r1",
                    "enabled": true,
                    "source": { "root": missing_a.to_string_lossy(), "name": "missing-a" },
                    "destination": { "root": missing_b.to_string_lossy(), "name": "missing-b" }
                }]
            }]
        }))
        .unwrap(),
    )
    .unwrap();

    // Enter all -> project #1 back(0) -> selection menu back(0) -> Back
    let mut back_out = Vec::new();
    let backed = run_fix_relocated_projects(
        &mut Cursor::new("1-2\n0\n0\n"),
        &mut back_out,
        tools.path(),
        &cfg,
    )
    .unwrap();
    assert_eq!(backed, StepOutcome::Back);
    let back_text = String::from_utf8(back_out).unwrap();
    assert_eq!(back_text.matches("Select project(s)").count(), 2);

    // Enter all -> bad path reprompt -> valid live_a for #1 -> back(0) on #2 -> live_a for #1 -> skip for #2 -> Done
    let bad_path = tools.path().join("nope");
    let input = format!(
        "\n{}\n{}\n0\n{}\nskip\n",
        bad_path.display(),
        live_a.display(),
        live_a.display()
    );
    let outcome = run_fix_relocated_projects(
        &mut Cursor::new(input.as_bytes()),
        &mut Vec::new(),
        tools.path(),
        &cfg,
    )
    .unwrap();
    assert_eq!(outcome, StepOutcome::Done);
    let updated: serde_json::Value = serde_json::from_slice(&std::fs::read(&cfg).unwrap()).unwrap();
    assert!(
        updated["profiles"][0]["routes"][0]["source"]["root"]
            .as_str()
            .unwrap()
            .contains("live-a")
    );
}

#[test]
fn create_custom_hook_and_config_helpers_validate_and_persist() {
    use nhm_manager::wizard::create_hook::{
        ensure_sync_config_seeded, run_reset_sync_groups, run_validate_config_flow,
        show_configured_profiles, slugify,
    };

    assert_eq!(slugify("  Hello, World!! 2026 "), "hello-world-2026");
    assert_eq!(slugify("!!!"), "");

    let tools = tempdir().unwrap();
    let cfg = tools.path().join("sync-hooks.json");

    // Seed from example only when missing
    std::fs::write(
        tools.path().join("sync-hooks.example.json"),
        r#"{"profiles":[]}"#,
    )
    .unwrap();
    ensure_sync_config_seeded(tools.path(), &cfg);
    assert!(cfg.is_file());
    std::fs::write(
        &cfg,
        r#"{"profiles":[{"id":"p1","name":"Team","routes":[]}]}"#,
    )
    .unwrap();
    ensure_sync_config_seeded(tools.path(), &cfg);
    assert!(std::fs::read_to_string(&cfg).unwrap().contains("Team"));

    show_configured_profiles(&cfg);
    run_validate_config_flow(&cfg);
    show_configured_profiles(&tools.path().join("missing.json"));
    run_validate_config_flow(&tools.path().join("missing.json"));
    run_reset_sync_groups(
        &mut Cursor::new(""),
        &mut Vec::new(),
        &tools.path().join("missing.json"),
    )
    .unwrap();

    // Template 1 (Context note) with invalid reprompts creates descriptor
    let note_slug = run_create_custom_hook(
        &mut Cursor::new("99\n1\n\n!!!\nDemo Note\n   \nKeep tests green\n"),
        &mut Vec::new(),
        tools.path(),
    )
    .unwrap();
    assert_eq!(note_slug.as_deref(), Some("custom-demo-note"));
    assert!(
        tools
            .path()
            .join("state/custom-hooks/demo-note.json")
            .is_file()
    );

    // Template 3 (Tool logger) skips note prompt
    let log_slug = run_create_custom_hook(
        &mut Cursor::new("3\nTool Log\n"),
        &mut Vec::new(),
        tools.path(),
    )
    .unwrap();
    assert_eq!(log_slug.as_deref(), Some("custom-tool-log"));
    assert!(
        tools
            .path()
            .join("state/custom-hooks/tool-log.json")
            .is_file()
    );
}

#[test]
fn wizard_management_actions_cover_status_back_update_and_sync_group_back() {
    let tools = tempdir().unwrap();
    let projects = tempdir().unwrap();
    let p1 = projects.path().join("p1");
    let p2 = projects.path().join("p2");
    std::fs::create_dir(&p1).unwrap();
    std::fs::create_dir(&p2).unwrap();
    let cfg = tools.path().join("sync-hooks.json");

    let base = HOOK_CATALOG.iter().filter(|e| !e.is_sync_engine).count();
    let update = base + 3;
    let status = base + 4;

    // Status scan: invalid y/n reprompt, back(0) to folder, back(0) to menu, exit(0)
    let mut status_out = Vec::new();
    let outcome = run_custom_hook_menu(
        &mut Cursor::new(format!(
            "1\n{status}\n{}\nmaybe\n0\n0\n0\n0\n",
            p1.display()
        )),
        &mut status_out,
        tools.path(),
        &cfg,
        true,
        "fixture",
    )
    .unwrap();
    assert_eq!(outcome, StepOutcome::Back);
    let status_text = String::from_utf8(status_out).unwrap();
    assert_eq!(status_text.matches("Folder to scan").count(), 2);

    // Full status scan with n
    let done = run_custom_hook_menu(
        &mut Cursor::new(format!("1\n{status}\n{}\nn\n", p1.display())),
        &mut Vec::new(),
        tools.path(),
        &cfg,
        true,
        "fixture",
    )
    .unwrap();
    assert_eq!(done, StepOutcome::Done);

    // Update fleet action completes on empty registry
    let upd = run_custom_hook_menu(
        &mut Cursor::new(format!("1\n{update}\n")),
        &mut Vec::new(),
        tools.path(),
        &cfg,
        true,
        "fixture",
    )
    .unwrap();
    assert_eq!(upd, StepOutcome::Done);

    // Sync group single-step back: empty name reprompt -> name -> 2 projects -> clients(0) -> projects(0) -> name(0) -> available(0) -> menu(0)
    let sync_input = format!(
        "1\n2\n\nGroupA\n{}\n{}\ndone\n0\n0\n0\n0\n0\n",
        p1.display(),
        p2.display()
    );
    let mut sg_out = Vec::new();
    let sg_outcome = run_custom_hook_menu(
        &mut Cursor::new(sync_input.as_bytes()),
        &mut sg_out,
        tools.path(),
        &cfg,
        true,
        "fixture",
    )
    .unwrap();
    assert_eq!(sg_outcome, StepOutcome::Back);
    let sg_text = String::from_utf8(sg_out).unwrap();
    assert_eq!(sg_text.matches("Sync group name").count(), 3);
    assert_eq!(sg_text.matches("Select client(s)").count(), 1);
}
