use nhm_manager::fleet::{evaluate_fleet, preview_fleet_update, run_fleet_update};
use nhm_manager::installer::bridges::{
    remove_antigravity_bridge_if_unused, remove_opencode_bridge_if_unused,
    write_antigravity_bridge, write_opencode_bridge,
};
use nhm_manager::installer::install::{InstallRequest, install_hook};
use nhm_manager::registry::storage::{get_install_record_by_id, read_install_registry};
use nhm_manager::relocate::invoke_project_relocation;
use nhm_manager::results::OverallResult;
use nhm_manager::status::{HookStatusScanRequest, run_hook_status_scan};
use serde_json::{Value, json};
use std::fs;
use std::path::Path;
use tempfile::TempDir;

fn fixture() -> (TempDir, std::path::PathBuf, std::path::PathBuf) {
    let temp = tempfile::Builder::new()
        .prefix("fleet-regression-")
        .tempdir_in(env!("CARGO_MANIFEST_DIR"))
        .expect("workspace fixture");
    let tool = temp.path().join("tool");
    let project = temp.path().join("project");
    fs::create_dir_all(&project).unwrap();
    fs::create_dir_all(tool.join("bin")).unwrap();
    let bin = if cfg!(windows) {
        "Numera Hook Maker.exe"
    } else {
        "Numera Hook Maker"
    };
    fs::write(tool.join("bin").join(bin), "synthetic path, never executed").unwrap();
    (temp, tool, project)
}

fn request(tool: &Path, project: &Path, clients: &[&str], timeout: Option<u64>) -> InstallRequest {
    InstallRequest {
        tool_root: tool.into(),
        hook_name: "Session-Summary-Check".into(),
        scope: "project".into(),
        target_project: project.to_string_lossy().into_owned(),
        events: vec!["Stop".into()],
        clients: clients.iter().map(|client| (*client).to_owned()).collect(),
        timeout,
        profile: String::new(),
        config_path: String::new(),
        result_path: None,
        batch_backup_stamp: "regression".into(),
        skip_registry_write: false,
    }
}

#[test]
fn regression_settings_shape_timeout_scan_and_same_root() {
    let (_temp, tool, project) = fixture();
    let codex = project.join(".codex/hooks.json");
    fs::create_dir_all(codex.parent().unwrap()).unwrap();
    for malformed in [json!({"hooks": false}), json!({"hooks": {"Stop": 7}})] {
        let bytes = malformed.to_string();
        fs::write(&codex, &bytes).unwrap();
        let failed = install_hook(&request(&tool, &project, &["codex"], Some(60)));
        assert_ne!(failed.overall, OverallResult::Ok);
        assert_eq!(fs::read_to_string(&codex).unwrap(), bytes);
    }
    fs::remove_file(&codex).unwrap();
    let a = install_hook(&request(&tool, &project, &["codex"], Some(60)));
    assert_eq!(a.overall, OverallResult::Ok, "{a:?}");
    let b = install_hook(&request(&tool, &project, &["claude"], Some(90)));
    assert_eq!(b.overall, OverallResult::Ok, "{b:?}");
    let both = install_hook(&request(&tool, &project, &["claude", "codex"], None));
    assert_eq!(both.overall, OverallResult::Ok, "{both:?}");
    let record = get_install_record_by_id(&tool, &both.record.unwrap().id).unwrap();
    assert_eq!(record.clients["codex"].as_ref().unwrap().timeout, 60);
    assert_eq!(record.clients["claude"].as_ref().unwrap().timeout, 90);
    for _ in 0..2 {
        let scan = run_hook_status_scan(&HookStatusScanRequest {
            scan_root: project.clone(),
            include_global: false,
            tool_root: tool.clone(),
            result_path: None,
            no_persist: false,
            max_depth: 0,
        })
        .unwrap();
        assert_eq!(scan.document["recordsMatched"], 2, "{}", scan.document);
        assert_eq!(read_install_registry(&tool).installs.len(), 1);
    }
    let before = fs::read(&codex).unwrap();
    let root = project.to_string_lossy();
    let result = invoke_project_relocation(
        &root,
        &format!("{root}/"),
        &[record],
        &tool,
        &tool.join("sync-hooks.json"),
        false,
    );
    assert!(result.succeeded());
    assert_eq!(fs::read(&codex).unwrap(), before);
}

fn synthetic_fleet(projects: usize) {
    let (_temp, tool, root) = fixture();
    let start = std::time::Instant::now();
    for i in 0..projects {
        let project = root.join(format!("project-{i:04}"));
        fs::create_dir(&project).unwrap();
        let clients = if i % 2 == 0 {
            &["claude", "codex"][..]
        } else {
            &["codex"][..]
        };
        let report = install_hook(&request(&tool, &project, clients, Some(90)));
        assert_eq!(report.overall, OverallResult::Ok, "{report:?}");
    }
    let install_duration = start.elapsed();
    let project = root.join("project-0000");
    let codex = project.join(".codex/hooks.json");
    let before = fs::read(&codex).unwrap();
    let mut times = Vec::new();
    for _ in 0..3 {
        let before = std::time::Instant::now();
        let summary = preview_fleet_update(&tool);
        assert_eq!(summary.total_managed, projects);
        assert_eq!(summary.failed, 0);
        assert_eq!(summary.current, projects);
        times.push(before.elapsed());
    }
    times.sort();
    assert_eq!(fs::read(&codex).unwrap(), before);
    let mut changed: Value = serde_json::from_slice(&before).unwrap();
    changed["hooks"]["Stop"][0]["hooks"][0]["statusMessage"] = json!("stale");
    fs::write(&codex, changed.to_string()).unwrap();
    assert_eq!(
        evaluate_fleet(&tool)
            .iter()
            .filter(|r| r.eval.state.as_str() == "stale")
            .count(),
        1
    );
    let peer_file = root.join("project-0001/.codex/hooks.json");
    let peer = fs::read(&peer_file).unwrap();
    let before_update = std::time::Instant::now();
    let repaired = run_fleet_update(&tool, None);
    let update_time = before_update.elapsed();
    assert_eq!(repaired.failed, 0, "{repaired:?}");
    assert_eq!(repaired.updated, 1);
    assert_eq!(fs::read(&peer_file).unwrap(), peer);
    let records: Vec<_> = read_install_registry(&tool)
        .installs
        .into_iter()
        .filter_map(|record| record.into_managed())
        .filter(|record| {
            nhm_manager::path_canonical::paths_equal_platform(
                &record.target_project_root,
                &project.to_string_lossy(),
            )
        })
        .collect();
    assert_eq!(records.len(), 1);
    let relocated = root.join("project-relocated");
    fs::create_dir(&relocated).unwrap();
    let before_relocate = std::time::Instant::now();
    let result = invoke_project_relocation(
        &project.to_string_lossy(),
        &relocated.to_string_lossy(),
        &records,
        &tool,
        &tool.join("sync-hooks.json"),
        false,
    );
    let relocation_time = before_relocate.elapsed();
    assert!(result.succeeded(), "{result:?}");
    assert_eq!(fs::read(&peer_file).unwrap(), peer);
    eprintln!(
        "synthetic records={projects} install={install_duration:?} preview median={:?} maximum={:?} one update={update_time:?} one relocation={relocation_time:?}",
        times[1], times[2]
    );
}

#[test]
fn regression_fleet_fixture() {
    synthetic_fleet(10);
}

#[test]
#[ignore = "CI-only synthetic fleet scale measurement"]
fn regression_fleet_fixture_large() {
    synthetic_fleet(3001);
}

#[test]
fn regression_bridge_retention_and_status_report() {
    let (_temp, tool, project) = fixture();
    let oc = project.join(".opencode/plugins/numera-hook-maker-bridge");
    write_opencode_bridge(&project, "/bin/Numera Hook Maker").unwrap();
    write_antigravity_bridge(&project, "/bin/Numera Hook Maker").unwrap();
    fs::write(oc.join("user-plugin.js"), "user data").unwrap();
    fs::write(
        project.join(".opencode/numera-hooks.json"),
        r#"{"hooks":{"Stop":[{}]}}"#,
    )
    .unwrap();
    assert!(!remove_opencode_bridge_if_unused(&project).unwrap());
    assert!(oc.join("index.js").is_file());
    assert!(remove_antigravity_bridge_if_unused(&project).unwrap());
    fs::remove_file(project.join(".opencode/numera-hooks.json")).unwrap();
    assert!(remove_opencode_bridge_if_unused(&project).unwrap());
    assert_eq!(
        fs::read_to_string(oc.join("user-plugin.js")).unwrap(),
        "user data"
    );
    assert!(!oc.join("index.js").exists());
    write_opencode_bridge(&project, "/bin/Numera Hook Maker").unwrap();
    fs::write(oc.join("index.js"), "custom user edit").unwrap();
    assert!(remove_opencode_bridge_if_unused(&project).is_err());
    assert_eq!(
        fs::read_to_string(oc.join("index.js")).unwrap(),
        "custom user edit"
    );
    let output = tool.join("report.json");
    fs::create_dir(&output).unwrap();
    let scan = run_hook_status_scan(&HookStatusScanRequest {
        scan_root: project,
        include_global: false,
        tool_root: tool.clone(),
        result_path: Some(output.clone()),
        no_persist: true,
        max_depth: 0,
    })
    .unwrap();
    assert_eq!(scan.exit_code, 1);
    assert!(scan.document["outputError"].is_string());
    assert!(output.is_dir());
}

#[test]
fn regression_route_updates_serialize() {
    let (_temp, tool, project) = fixture();
    let config = tool.join("sync-hooks.json");
    let a = project.join("a");
    let b = project.join("b");
    let c = project.join("c");
    let d = project.join("d");
    fs::write(
        &config,
        json!({"profiles":[{"routes":[{"source":{"root":a},"destination":{"root":b}}]}]})
            .to_string(),
    )
    .unwrap();
    assert_eq!(
        nhm_manager::relocate::get_sync_config_roots(&config).len(),
        2
    );
    std::thread::scope(|scope| {
        let left = scope.spawn(|| {
            nhm_manager::relocate::update_sync_config_root(
                &config,
                &a.to_string_lossy(),
                &c.to_string_lossy(),
                false,
            )
        });
        let right = scope.spawn(|| {
            nhm_manager::relocate::update_sync_config_root(
                &config,
                &b.to_string_lossy(),
                &d.to_string_lossy(),
                false,
            )
        });
        left.join().unwrap().expect("left route update");
        right.join().unwrap().expect("right route update");
    });
    let roots = nhm_manager::relocate::get_sync_config_roots(&config);
    assert!(
        roots
            .iter()
            .any(|path| nhm_manager::path_canonical::paths_equal_platform(
                path,
                &c.to_string_lossy()
            ))
    );
    assert!(
        roots
            .iter()
            .any(|path| nhm_manager::path_canonical::paths_equal_platform(
                path,
                &d.to_string_lossy()
            ))
    );
}

#[test]
fn regression_binding_race() {
    let (_temp, tool, project) = fixture();
    let barrier = std::sync::Barrier::new(3);
    std::thread::scope(|scope| {
        let a = scope.spawn(|| {
            barrier.wait();
            install_hook(&request(&tool, &project, &["codex"], Some(60)))
        });
        let b = scope.spawn(|| {
            barrier.wait();
            install_hook(&request(&tool, &project, &["codex"], Some(90)))
        });
        barrier.wait();
        assert_eq!(a.join().unwrap().overall, OverallResult::Ok);
        assert_eq!(b.join().unwrap().overall, OverallResult::Ok);
    });
    let registry = read_install_registry(&tool);
    assert_eq!(registry.installs.len(), 1);
    let record = registry.installs[0].as_managed().unwrap();
    let live: Value =
        serde_json::from_slice(&fs::read(project.join(".codex/hooks.json")).unwrap()).unwrap();
    assert_eq!(
        live["hooks"]["Stop"][0]["hooks"][0]["timeout"].as_u64(),
        Some(record.clients["codex"].as_ref().unwrap().timeout)
    );
}

#[test]
fn regression_linux_record_ids() {
    let (_temp, tool, root) = fixture();
    let upper = root.join("Case");
    let lower = root.join("case");
    fs::create_dir_all(&upper).unwrap();
    fs::create_dir_all(&lower).unwrap();
    let install = |path: &Path| {
        let report = install_hook(&request(&tool, path, &["codex"], Some(90)));
        assert_eq!(report.overall, OverallResult::Ok, "{report:?}");
        report.record.unwrap().id
    };
    let id = install(&upper);
    if cfg!(windows) {
        assert_eq!(install(&lower), id);
        assert_eq!(read_install_registry(&tool).installs.len(), 1);
        return;
    }
    let mut registry = read_install_registry(&tool);
    let nhm_manager::registry::model::RegistryRecord::Managed(old) = &mut registry.installs[0]
    else {
        panic!("managed")
    };
    let legacy = nhm_core::hash::short_hash(&format!(
        "session-summary-check|{}|",
        old.target_project_root.to_ascii_lowercase()
    ));
    assert_ne!(legacy, id);
    old.id.clone_from(&legacy);
    let settings = upper.join(".codex/hooks.json");
    let text = fs::read_to_string(&settings).unwrap().replace(&id, &legacy);
    fs::write(&settings, text).unwrap();
    nhm_manager::registry::storage::save_install_registry(&tool, &registry).unwrap();
    assert_eq!(install(&upper), id);
    assert!(get_install_record_by_id(&tool, &legacy).is_none());
    assert_eq!(
        get_install_record_by_id(&tool, &id).unwrap().history.len(),
        2
    );
    assert_eq!(install(&upper), id);
    let before = fs::read(&settings).unwrap();
    let peer_id = install(&lower);
    assert_ne!(id, peer_id);
    assert_eq!(read_install_registry(&tool).installs.len(), 2);
    assert_eq!(fs::read(&settings).unwrap(), before);
}

#[test]
fn regression_unknown_activity_and_modified_bridges_are_preserved() {
    let (_temp, _tool, project) = fixture();
    let binary = "/bin/Numera Hook Maker";
    write_antigravity_bridge(&project, binary).unwrap();
    write_opencode_bridge(&project, binary).unwrap();
    let plugin = project.join(".opencode/plugins/numera-hook-maker-bridge");
    let index = plugin.join("index.js");
    let package = plugin.join("package.json");
    let ag = project.join(".agents/hooks.json");
    let manifest = project.join(".claude/settings.local.json");
    fs::create_dir_all(manifest.parent().unwrap()).unwrap();
    for malformed in [
        "{",
        "",
        "[]",
        r#"{"hooks":{"Stop":7}}"#,
        r#"{"disableAllHooks":"true"}"#,
        r#"{"disableAllHooks":true,"hooks":false}"#,
        r#"{"disableAllHooks":true,"hooks":{"Stop":7}}"#,
    ] {
        fs::write(&manifest, malformed).unwrap();
        assert!(remove_antigravity_bridge_if_unused(&project).is_err());
        assert!(remove_opencode_bridge_if_unused(&project).is_err());
        assert!(index.is_file() && ag.is_file() && package.is_file());
    }
    fs::remove_file(&manifest).unwrap();
    fs::create_dir(&manifest).unwrap();
    assert!(remove_opencode_bridge_if_unused(&project).is_err());
    fs::remove_dir(&manifest).unwrap();
    fs::write(project.join(".agents/numera-hooks.json"), "bad").unwrap();
    fs::write(project.join(".opencode/numera-hooks.json"), "bad").unwrap();
    assert!(remove_antigravity_bridge_if_unused(&project).is_err());
    assert!(remove_opencode_bridge_if_unused(&project).is_err());
    fs::write(&manifest, r#"{"hooks":{"Stop":[{}]}}"#).unwrap();
    let modified = r#"{"numera-hook-maker-bridge":{"user":"custom"}}"#;
    fs::write(&ag, modified).unwrap();
    assert!(write_antigravity_bridge(&project, binary).is_err());
    assert_eq!(fs::read_to_string(&ag).unwrap(), modified);
    fs::write(&index, "custom index").unwrap();
    let bytes = fs::read(&package).unwrap();
    assert!(write_opencode_bridge(&project, binary).is_err());
    assert_eq!(fs::read_to_string(&index).unwrap(), "custom index");
    assert_eq!(fs::read(&package).unwrap(), bytes);
    fs::write(&package, "{}").unwrap();
    assert!(write_opencode_bridge(&project, binary).is_err());
    assert_eq!(fs::read_to_string(&package).unwrap(), "{}");
}

#[test]
fn regression_preserved_hook_must_match_prior_before_repair() {
    use nhm_manager::installer::install_ignore_pre_push;
    let (_temp, _tool, project) = fixture();
    assert!(
        std::process::Command::new("git")
            .current_dir(&project)
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success()
    );
    let install = |previous: Option<&nhm_manager::registry::model::NativeGitSubrecord>| {
        install_ignore_pre_push("Ignore-Rules-Check", &project, "/bin/nhm", previous)
    };
    let mut prior = install(None).unwrap().unwrap();
    let wrapper = project.join(".git/hooks/pre-push");
    let backup = wrapper.with_file_name("pre-push.hookmaker-existing");
    let original = fs::read(&wrapper).unwrap();
    fs::write(&backup, "unknown").unwrap();
    assert!(install(Some(&prior)).is_err());
    assert!(install(None).is_err());
    prior.previous_hook_preserved = true;
    prior.previous_hook_path = project.join("unrelated").to_string_lossy().into();
    assert!(install(Some(&prior)).is_err());
    assert_eq!(fs::read(&wrapper).unwrap(), original);
    assert_eq!(fs::read(&backup).unwrap(), b"unknown");
    fs::remove_file(&backup).unwrap();
    assert!(install(Some(&prior)).is_err());
}

#[test]
fn regression_relocation_reuses_only_the_verified_destination_backup() {
    let (_temp, tool, source) = fixture();
    let target = tool.parent().unwrap().join("destination");
    fs::create_dir_all(&target).unwrap();
    assert!(
        std::process::Command::new("git")
            .current_dir(&target)
            .args(["init", "-q"])
            .status()
            .unwrap()
            .success()
    );
    let git_hooks = target.join(".git/hooks");
    fs::create_dir_all(&git_hooks).unwrap();
    let wrapper = git_hooks.join("pre-push");
    let backup = git_hooks.join("pre-push.hookmaker-existing");
    let user = b"#!/bin/sh\necho user-hook\n";
    fs::write(&wrapper, user).unwrap();
    for (client, timeout, event) in [("claude", 60, "PreToolUse"), ("codex", 90, "Stop")] {
        let mut req = request(&tool, &source, &[client], Some(timeout));
        req.hook_name = "Ignore-Rules-Check".into();
        req.events = vec![event.into()];
        let result = install_hook(&req);
        assert_eq!(result.overall, OverallResult::Ok, "{result:?}");
    }
    let orig = read_install_registry(&tool)
        .installs
        .remove(0)
        .into_managed()
        .unwrap();
    let relocate = || {
        invoke_project_relocation(
            &source.to_string_lossy(),
            &target.to_string_lossy(),
            std::slice::from_ref(&orig),
            &tool,
            &tool.join("sync-hooks.json"),
            false,
        )
    };
    fs::write(&backup, "foreign").unwrap();
    let refused = relocate();
    assert!(!refused.succeeded());
    assert_eq!(fs::read(&backup).unwrap(), b"foreign");
    assert_eq!(fs::read(&wrapper).unwrap(), user);
    assert!(get_install_record_by_id(&tool, &orig.id).is_some());
    fs::remove_file(&backup).unwrap();
    let report = relocate();
    assert!(report.succeeded(), "{report:?}");
    assert_eq!(report.installed, 2);
    assert_eq!(fs::read(&backup).unwrap(), user);
    assert!(
        fs::read_to_string(&wrapper)
            .unwrap()
            .contains(nhm_manager::installer::PRE_PUSH_MARKER)
    );
    assert!(target.join(".agents/hooks.json").is_file());
    assert!(get_install_record_by_id(&tool, &orig.id).is_none());
    let registry = read_install_registry(&tool);
    assert_eq!(registry.installs.len(), 1);
    let dst = registry.installs[0].as_managed().unwrap();
    assert!(dst.native_git.as_ref().unwrap().previous_hook_preserved);
    for (client, timeout) in [("claude", 60), ("codex", 90)] {
        let binding = dst.clients[client].as_ref().unwrap();
        assert_eq!(binding.timeout, timeout);
        assert_eq!(
            binding.events,
            orig.clients[client].as_ref().unwrap().events
        );
    }
}
