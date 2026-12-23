use crate::common::{IsolatedEnv, init_git_repo};
use nhm_core::selection::{MenuSelection, parse_menu_selection};
use nhm_manager::fleet::run_fleet_update;
use nhm_manager::installer::evaluate::{RecordUpdateState, evaluate_record_update_state};
use nhm_manager::installer::install::{InstallRequest, install_hook};
use nhm_manager::registry::model::{ClientSubrecord, InstallRecord};
use nhm_manager::registry::storage::{read_install_registry, update_install_registry};
use nhm_manager::relocate::{invoke_project_relocation, rebase_legacy_paths};
use nhm_manager::results::OverallResult;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;

#[test]
fn menu_selection_supports_commas_ranges_all_default_and_zero_cancel() {
    assert_eq!(
        parse_menu_selection("", 5).expect("empty defaults All"),
        MenuSelection::All(vec![1, 2, 3, 4, 5])
    );
    assert_eq!(
        parse_menu_selection("All", 4).expect("All"),
        MenuSelection::All(vec![1, 2, 3, 4])
    );
    assert_eq!(
        parse_menu_selection("2,4", 5).expect("comma"),
        MenuSelection::Selected(vec![2, 4])
    );
    assert_eq!(
        parse_menu_selection("3-6", 8).expect("range"),
        MenuSelection::Selected(vec![3, 4, 5, 6])
    );
    assert_eq!(
        parse_menu_selection("1,3-5", 6).expect("mixed"),
        MenuSelection::Selected(vec![1, 3, 4, 5])
    );
    assert_eq!(
        parse_menu_selection("0", 5).expect("cancel"),
        MenuSelection::Cancel
    );
    assert!(parse_menu_selection("9", 5).is_err());
    assert!(parse_menu_selection("6-2", 8).is_err());
}

#[test]
fn relocate_rebases_legacy_hook_maker_paths_before_reinstall_and_refuses_sync_on_zero_success() {
    let env = IsolatedEnv::new();
    let old_proj = env.root.join("OldFolder");
    let new_proj = env.root.join("NewFolder");
    init_git_repo(&new_proj);

    let cfg_path = env.tool_root.join("sync-hooks.json");
    fs::write(
        &cfg_path,
        json!({
            "profiles": [{
                "id": "p1",
                "name": "Pair",
                "routes": [{
                    "id": "r1",
                    "source": { "root": old_proj.to_string_lossy(), "name": "OldFolder" },
                    "destination": { "root": new_proj.to_string_lossy(), "name": "NewFolder" }
                }]
            }]
        })
        .to_string(),
    )
    .expect("cfg");

    let mut clients = BTreeMap::new();
    clients.insert(
        "claude".to_owned(),
        Some(ClientSubrecord {
            installed: true,
            settings_path: old_proj.join(".claude").join("settings.local.json").to_string_lossy().into_owned(),
            runtime_root: old_proj.join(".claude").join("hooks").to_string_lossy().into_owned(),
            runtime_script: old_proj.join(".claude").join("hooks").join("Secrets-Check").join("Secrets-Check.ps1").to_string_lossy().into_owned(),
            events: vec!["SessionStart".to_owned()],
            command: "pwsh -File \"G:\\Program Files\\Portable\\Scripts\\Hook Maker\\hooks\\Secrets-Check\\Secrets-Check.ps1\"".to_owned(),
            ..Default::default()
        }),
    );

    let mut legacy_rec = InstallRecord {
        id: "deadbeef01".to_owned(),
        internal_name: "Secrets-Check".to_owned(),
        friendly_name: "Secrets-Check".to_owned(),
        hook_type: "CustomHook".to_owned(),
        source_script:
            r"G:\Program Files\Portable\Scripts\Hook Maker\hooks\Secrets-Check\Secrets-Check.ps1"
                .to_owned(),
        source_dir: r"G:\Program Files\Portable\Scripts\Hook Maker\hooks\Secrets-Check".to_owned(),
        tool_root: r"G:\Program Files\Portable\Scripts\Hook Maker".to_owned(),
        scope: "project".to_owned(),
        target_project_root: old_proj.to_string_lossy().into_owned(),
        config_path: r"G:\Program Files\Portable\Scripts\Hook Maker\sync-hooks.json".to_owned(),
        clients,
        ..Default::default()
    };

    rebase_legacy_paths(&mut legacy_rec, &env.tool_root, &cfg_path);
    assert!(legacy_rec.tool_root.contains("tool_root"));
    assert!(!legacy_rec.source_script.ends_with(".ps1"));

    // 1) If target dir is missing (`0` hook reinstalls succeed), sync-hooks.json routes MUST NOT be rewritten.
    let missing_new = env.root.join("DoesNotExistYet");
    let refused_out = invoke_project_relocation(
        &old_proj.to_string_lossy(),
        &missing_new.to_string_lossy(),
        std::slice::from_ref(&legacy_rec),
        &env.tool_root,
        &cfg_path,
        false,
    );
    assert_eq!(refused_out.installed, 0);
    assert_eq!(refused_out.config_change.roots, 0);
    let cfg_still_old = fs::read_to_string(&cfg_path).expect("cfg");
    assert!(cfg_still_old.contains("OldFolder"));

    // 2) Real relocation to existing `new_proj` rebases legacy paths, reinstalls hook, and updates routes.
    let real_out = invoke_project_relocation(
        &old_proj.to_string_lossy(),
        &new_proj.to_string_lossy(),
        &[legacy_rec],
        &env.tool_root,
        &cfg_path,
        false,
    );
    assert_eq!(
        real_out.installed, 1,
        "relocation failures: {:?}",
        real_out.failures
    );
    assert_eq!(real_out.install_failed, 0);
    assert!(
        new_proj
            .join(".claude")
            .join("settings.local.json")
            .is_file()
    );
    assert!(new_proj.join(".agents").join("hooks.json").is_file());
}

#[test]
fn parallel_fleet_update_and_upstream_bridges_execute_hooks_end_to_end() {
    let env = IsolatedEnv::new();
    let p1 = env.root.join("proj1");
    let p2 = env.root.join("proj2");
    fs::create_dir_all(&p1).expect("p1");
    fs::create_dir_all(&p2).expect("p2");

    let files = [
        ".claude/hooks/Hook-Maker/operator.ps1",
        ".claude/hooks/Hook-Maker/_hooklib.ps1",
        ".claude/hooks/Numera-Hook-Maker/operator.bak-keep",
        ".claude/hooks/Numera-Hook-Maker/Session-Summary-Check/nested/notes.cs",
    ];
    let legacy_env = ".claude/hooks/Hook-Maker/Session-Summary-Check/.env";
    let new_env = ".claude/hooks/Numera-Hook-Maker/Session-Summary-Check/.env";
    for proj in [&p1, &p2] {
        for file in files.iter().chain(std::iter::once(&legacy_env)) {
            let path = proj.join(file);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, file.as_bytes()).unwrap();
        }
    }
    fs::create_dir_all(p2.join(new_env).parent().unwrap()).unwrap();
    fs::write(p2.join(new_env), b"# prefer current config\n").unwrap();
    let assert_preserved = || {
        for proj in [&p1, &p2] {
            for file in files.iter().chain(std::iter::once(&legacy_env)) {
                assert_eq!(
                    fs::read(proj.join(file)).unwrap_or_else(|e| panic!("{file}: {e}")),
                    file.as_bytes(),
                );
            }
        }
        assert_eq!(fs::read(p1.join(new_env)).unwrap(), legacy_env.as_bytes());
        assert_eq!(
            fs::read(p2.join(new_env)).unwrap(),
            b"# prefer current config\n"
        );
    };
    // Install Session-Summary-Check on both projects.
    for proj in [&p1, &p2] {
        let rep = install_hook(&InstallRequest {
            tool_root: env.tool_root.clone(),
            hook_name: "Session-Summary-Check".to_owned(),
            scope: "project".to_owned(),
            target_project: proj.to_string_lossy().into_owned(),
            events: vec!["SessionStart".to_owned()],
            clients: vec!["claude".to_owned()],
            timeout: None,
            profile: String::new(),
            config_path: String::new(),
            result_path: None,
            batch_backup_stamp: String::new(),
            skip_registry_write: false,
        });
        assert_eq!(rep.overall, OverallResult::Ok);
    }

    assert_preserved();

    // Inject legacy command drift on proj1 record to force upgrade via parallel `rayon` fleet update.
    let reg = read_install_registry(&env.tool_root);
    let mut modified = reg.installs[0].as_managed().expect("managed").clone();
    if let Some(Some(sub)) = modified.clients.get_mut("claude") {
        sub.command = "pwsh -File \"C:\\Hook Maker\\hooks\\Session-Summary-Check\\Session-Summary-Check.ps1\"".to_owned();
    }
    let upd = update_install_registry(&env.tool_root, modified.clone());
    assert!(upd.ok);
    assert_ne!(
        evaluate_record_update_state(&modified, &env.tool_root).state,
        RecordUpdateState::Current
    );

    fn snapshot(root: &std::path::Path) -> BTreeMap<std::path::PathBuf, Option<Vec<u8>>> {
        fn walk(
            root: &std::path::Path,
            dir: &std::path::Path,
            out: &mut BTreeMap<std::path::PathBuf, Option<Vec<u8>>>,
        ) {
            for entry in fs::read_dir(dir).unwrap() {
                let entry = entry.unwrap();
                let path = entry.path();
                let key = path.strip_prefix(root).unwrap().to_path_buf();
                if entry.file_type().unwrap().is_dir() {
                    out.insert(key, None);
                    walk(root, &path, out);
                } else {
                    out.insert(key, Some(fs::read(path).unwrap()));
                }
            }
        }
        let mut contents = BTreeMap::new();
        walk(root, root, &mut contents);
        contents
    }

    let tool = env.tool_root.to_str().unwrap();
    let before = snapshot(&env.root);
    let preview = env.run(&["update-fleet", "--tool-root", tool], "", None);
    assert_eq!(preview.code, 0, "{}", preview.stderr);
    assert!(
        snapshot(&env.root) == before,
        "text preview changed project or tool-root files"
    );
    assert!(preview.stdout.contains("preview"));
    let preview = env.run(&["update-fleet", "--tool-root", tool, "--json"], "", None);
    assert_eq!(preview.code, 0, "{}", preview.stderr);
    assert!(
        snapshot(&env.root) == before,
        "JSON preview changed project or tool-root files"
    );
    let preview = preview.stdout_json().unwrap();
    assert_eq!(preview["mode"], "preview");
    assert_eq!(preview["totalManaged"], 2);
    assert_eq!(preview["stale"], 1);
    assert_eq!(preview["current"], 1);
    assert_eq!(preview["updated"], 0);
    assert_eq!(preview["bridgesSynced"], 0);

    let apply = env.run(
        &["update-fleet", "--tool-root", tool, "--json", "--apply"],
        "",
        None,
    );
    assert_eq!(apply.code, 0, "{}", apply.stderr);
    let summary = apply.stdout_json().unwrap();
    assert_eq!(summary["mode"], "apply");
    assert_eq!(summary["totalManaged"], 2);
    assert_eq!(summary["updated"], 1);
    assert_eq!(summary["current"], 1);
    assert_eq!(summary["failed"], 0);
    // C-08: bridges on both projects were already byte-for-byte current.
    assert_eq!(summary["bridgesSynced"], 0);
    assert!(snapshot(&env.root) != before);
    assert_preserved();
    let current = run_fleet_update(&env.tool_root, None);
    assert_eq!(current.updated, 0);
    assert_eq!(current.failed, 0);
    assert_eq!(current.bridges_synced, 0);
    assert_preserved();
    fs::remove_file(p1.join(".agents").join("hooks.json")).unwrap();
    let restored = run_fleet_update(&env.tool_root, None);
    assert_eq!(restored.failed, 0);
    assert_eq!(restored.bridges_synced, 1);

    // End-to-end Antigravity upstream bridge test against p1!
    let agy_payload = json!({
        "hookEventName": "SessionStart",
        "conversationId": "conv-1",
        "cwd": p1.to_string_lossy()
    })
    .to_string();
    let agy_out = env.run(&["bridge", "antigravity"], &agy_payload, Some(&p1));
    assert_eq!(agy_out.code, 0, "stderr: {}", agy_out.stderr);
    assert!(agy_out.stdout.contains("DONE:") || agy_out.stdout.contains("REMAINING:"));

    // End-to-end OpenCode upstream bridge test against p1!
    let oc_payload = json!({
        "hookEventName": "SessionStart",
        "directory": p1.to_string_lossy()
    })
    .to_string();
    let oc_out = env.run(&["bridge", "opencode"], &oc_payload, Some(&p1));
    assert_eq!(oc_out.code, 0, "stderr: {}", oc_out.stderr);
    assert!(oc_out.stdout.contains("mergedContext") || oc_out.stdout.contains("DONE:"));
}

fn assert_fleet_preserves_each_client(claude_events: &[&str], expected: &[&str], migration: bool) {
    let env = IsolatedEnv::new();
    let run = |apply| {
        let mut args = vec![
            "update-fleet",
            "--json",
            "--tool-root",
            env.tool_root.to_str().unwrap(),
        ];
        if apply {
            args.push("--apply");
        }
        let out = env.run(&args, "", None);
        assert_eq!(out.code, 0, "{}\n{}", out.stdout, out.stderr);
        out.stdout_json().expect("fleet JSON")
    };
    let install = |client: &str, events: &[&str], timeout| {
        let out = install_hook(&InstallRequest {
            tool_root: env.tool_root.clone(),
            hook_name: "Rules-Check".to_owned(),
            scope: "project".to_owned(),
            target_project: env.project.to_string_lossy().into_owned(),
            events: events.iter().map(|event| (*event).to_owned()).collect(),
            clients: vec![client.to_owned()],
            timeout: Some(timeout),
            profile: "fleet-fixture".to_owned(),
            config_path: String::new(),
            result_path: None,
            batch_backup_stamp: String::new(),
            skip_registry_write: false,
        });
        assert_eq!(out.overall, OverallResult::Ok, "{out:?}");
        out.record.unwrap()
    };
    install("claude", claude_events, 60);
    let id = install("codex", &["Stop"], 90).id;
    let read = || {
        let reg = read_install_registry(&env.tool_root);
        assert_eq!(reg.installs.len(), 1);
        reg.installs[0].as_managed().unwrap().clone()
    };
    let before = read();
    let claude_path = &before.clients["claude"].as_ref().unwrap().settings_path;
    let codex = before.clients["codex"].as_ref().unwrap();
    let codex_bytes = fs::read(&codex.settings_path).unwrap();
    if !migration {
        let mut claude_json: serde_json::Value =
            serde_json::from_slice(&fs::read(claude_path).unwrap()).unwrap();
        claude_json["hooks"]
            .as_object_mut()
            .unwrap()
            .remove("SessionStart");
        fs::write(claude_path, serde_json::to_vec(&claude_json).unwrap()).unwrap();
    }
    let claude_stale = fs::read(claude_path).unwrap();
    let preview = run(false);
    assert_eq!(
        preview[if migration {
            "pendingMigration"
        } else {
            "stale"
        }],
        1
    );
    assert_eq!(preview["updated"], 0);
    assert_eq!(fs::read(claude_path).unwrap(), claude_stale);
    assert_eq!(read(), before);

    let result = run(true);
    assert_eq!(result["updated"], 1, "{result}");
    assert_eq!(result["failed"], 0, "{result}");
    let after = read();
    assert_eq!(after.id, id);
    assert_eq!(after.scope, before.scope);
    assert_eq!(after.profile, "fleet-fixture");
    let claude = after.clients["claude"].as_ref().unwrap();
    assert_eq!(
        claude.events, expected,
        "preserve only this client's event selection"
    );
    assert_eq!(
        claude.timeout, 60,
        "preserve the repaired client's own timeout"
    );
    assert_eq!(&after.clients["codex"], &before.clients["codex"]);
    assert_eq!(fs::read(&codex.settings_path).unwrap(), codex_bytes);
    let doc: serde_json::Value = serde_json::from_slice(&fs::read(claude_path).unwrap()).unwrap();
    for event in expected {
        assert_eq!(
            doc["hooks"][*event][0]["hooks"][0]["timeout"], 60,
            "{event}"
        );
    }
    assert_eq!(run(false)["current"], 1);
    assert_eq!(run(true)["updated"], 0, "second apply must not reinstall");
}

#[test]
fn fleet_repairs_only_drifted_client_with_its_own_events_and_timeout() {
    assert_fleet_preserves_each_client(&["SessionStart"], &["SessionStart"], false);
}

#[test]
fn fleet_migrates_retired_default_only_for_the_matching_client() {
    assert_fleet_preserves_each_client(
        &["SessionStart", "UserPromptSubmit"],
        &["SessionStart", "UserPromptSubmit", "Stop", "SubagentStop"],
        true,
    );
}

#[test]
fn fleet_repairs_a_missing_bridge_without_reinstalling_clients() {
    let env = IsolatedEnv::new();
    let report = install_hook(&InstallRequest {
        tool_root: env.tool_root.clone(),
        hook_name: "Rules-Check".to_owned(),
        scope: "project".to_owned(),
        target_project: env.project.to_string_lossy().into_owned(),
        events: vec!["Stop".to_owned()],
        clients: vec!["claude".to_owned(), "codex".to_owned()],
        timeout: Some(60),
        profile: String::new(),
        config_path: String::new(),
        result_path: None,
        batch_backup_stamp: String::new(),
        skip_registry_write: false,
    });
    assert_eq!(report.overall, OverallResult::Ok, "{report:?}");
    let before = read_install_registry(&env.tool_root).installs;
    let bridge = env.project.join(".agents/hooks.json");
    fs::remove_file(&bridge).unwrap();
    let out = env.run(
        &[
            "update-fleet",
            "--json",
            "--apply",
            "--tool-root",
            env.tool_root.to_str().unwrap(),
        ],
        "",
        None,
    );
    assert_eq!(out.code, 0, "{}\n{}", out.stdout, out.stderr);
    let summary = out.stdout_json().unwrap();
    assert_eq!(summary["stale"], 1);
    assert_eq!(summary["bridgesSynced"], 1);
    assert_eq!(summary["updated"], 0, "no managed client needed reinstall");
    assert_eq!(summary["failed"], 0);
    assert!(bridge.is_file());
    assert_eq!(read_install_registry(&env.tool_root).installs, before);
}

#[test]
fn fleet_preserves_unreadable_registry_and_does_not_apply_partial_snapshot() {
    use nhm_manager::registry::storage::get_install_registry_dir;

    let env = IsolatedEnv::new();
    let report = install_hook(&InstallRequest {
        tool_root: env.tool_root.clone(),
        hook_name: "Rules-Check".to_owned(),
        scope: "project".to_owned(),
        target_project: env.project.to_string_lossy().into_owned(),
        events: vec!["Stop".to_owned()],
        clients: vec!["claude".to_owned()],
        timeout: Some(60),
        profile: String::new(),
        config_path: String::new(),
        result_path: None,
        batch_backup_stamp: String::new(),
        skip_registry_write: false,
    });
    assert_eq!(report.overall, OverallResult::Ok, "{report:?}");
    let settings = env.project.join(".claude/settings.local.json");
    let stale = b"{}";
    fs::write(&settings, stale).unwrap();
    let bad_record = get_install_registry_dir(&env.tool_root).join("unreadable-fixture.json");
    let bad_bytes = b"{";
    fs::write(&bad_record, bad_bytes).unwrap();

    let invoke = |opts: &[&str]| {
        let mut args = vec![
            "update-fleet",
            "--tool-root",
            env.tool_root.to_str().unwrap(),
        ];
        args.extend_from_slice(opts);
        env.run(&args, "", None)
    };
    let text_preview = invoke(&[]);
    assert_eq!(text_preview.code, 1, "{}", text_preview.stderr);
    assert!(
        text_preview
            .stderr
            .contains("Install registry needs attention")
    );

    for opts in [&["--json"][..], &["--json", "--apply"][..]] {
        let out = invoke(opts);
        assert_eq!(out.code, 1, "{}\n{}", out.stdout, out.stderr);
        let summary = out.stdout_json().unwrap();
        assert_eq!(summary["totalManaged"], 1);
        assert_eq!(summary["stale"], 1);
        assert_eq!(summary["updated"], 0);
        assert_eq!(summary["failed"], 1);
        assert!(
            summary["errors"][0]
                .as_str()
                .unwrap()
                .contains("Install registry needs attention")
        );
        assert_eq!(fs::read(&bad_record).unwrap(), bad_bytes);
        assert_eq!(fs::read(&settings).unwrap(), stale);
    }

    fs::remove_file(bad_record).unwrap();
    let metadata = get_install_registry_dir(&env.tool_root).join("_meta.json");
    let original_metadata = fs::read(&metadata).unwrap();
    let unsupported = br#"{"version":9999}"#;
    fs::write(&metadata, unsupported).unwrap();
    let blocked = invoke(&["--json", "--apply"]);
    assert_eq!(blocked.code, 1, "{}", blocked.stdout);
    let status = blocked.stdout_json().unwrap();
    assert_eq!(status["totalManaged"], 0);
    assert_eq!(status["updated"], 0);
    assert!(
        status["errors"][0]
            .as_str()
            .unwrap()
            .contains("Unsupported registry version")
    );
    assert_eq!(fs::read(&metadata).unwrap(), unsupported);
    assert_eq!(fs::read(&settings).unwrap(), stale);
    fs::write(metadata, original_metadata).unwrap();

    let clean = invoke(&["--json", "--apply"]);
    assert_eq!(clean.code, 0, "{}\n{}", clean.stdout, clean.stderr);
    assert_eq!(clean.stdout_json().unwrap()["updated"], 1);
    assert_ne!(fs::read(settings).unwrap(), stale);
}
