use std::fs;
use std::io::Cursor;
use std::path::Path;
use std::process::Command;

use nhm_manager::catalog::HOOK_CATALOG;
use nhm_manager::installer::install::{InstallRequest, install_hook};
use nhm_manager::registry::model::{
    DISCOVERED_RECORD_SCHEMA_VERSION, DiscoveredClientEvidence, DiscoveredRecord, InstallRecord,
    InstallRegistry, MANAGED_RECORD_SCHEMA_VERSION, RegistryRecord,
};
use nhm_manager::registry::storage::{read_install_registry, save_install_registry};
use nhm_manager::wizard::flows::{StepOutcome, run_custom_hook_menu, run_uninstall_flow};
use nhm_manager::wizard::relocate_flow::run_fix_relocated_projects;
use nhm_manager::wizard::{WizardOptions, run_wizard_with_io};
use serde_json::json;
use tempfile::tempdir;

fn run_isolated(test_name: &str, sentinel: &str, root: &Path) {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(sentinel, root)
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("LOCALAPPDATA", root.join("localdata"))
        .env("APPDATA", root.join("appdata"))
        .env("XDG_DATA_HOME", root.join("xdgdata"))
        .env("XDG_STATE_HOME", root.join("xdgstate"))
        .env("HOOKMAKER_STATE_DIR", root.join("state"))
        .env("HOOKMAKER_ROOT", root.join("hmroot"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn base_managed_record(root: &str) -> InstallRecord {
    InstallRecord {
        id: "abcdef1234".to_owned(),
        schema: MANAGED_RECORD_SCHEMA_VERSION,
        friendly_name: "Rules-Check".to_owned(),
        internal_name: "Rules-Check".to_owned(),
        scope: "project".to_owned(),
        target_project_root: root.to_owned(),
        record_type: "managed".to_owned(),
        ..InstallRecord::default()
    }
}

fn write_fake_bin(tool_root: &Path) {
    fs::create_dir_all(tool_root.join("bin")).unwrap();
    #[cfg(windows)]
    fs::write(tool_root.join("bin/Numera Hook Maker.exe"), b"").unwrap();
    #[cfg(not(windows))]
    fs::write(tool_root.join("bin/Numera Hook Maker"), b"").unwrap();
}

fn make_discovered_record(id: &str, root: &str, settings: &str, policy: &str) -> DiscoveredRecord {
    DiscoveredRecord {
        id: id.to_owned(),
        schema: DISCOVERED_RECORD_SCHEMA_VERSION,
        record_type: "discovered".to_owned(),
        origin: "statusScan".to_owned(),
        friendly_name: "Disc-Hook".to_owned(),
        hook_type: "ClaudeRegistration".to_owned(),
        scope: "project".to_owned(),
        target_project_root: root.to_owned(),
        status: "active".to_owned(),
        managed_by: "external".to_owned(),
        removal_policy: policy.to_owned(),
        first_seen_utc: "2026-01-01T00:00:00Z".to_owned(),
        last_seen_utc: "2026-01-01T00:00:00Z".to_owned(),
        last_scan_id: "scan-1".to_owned(),
        clients: vec![DiscoveredClientEvidence {
            client: "claude".to_owned(),
            settings_path: settings.to_owned(),
            registration_status: "registered".to_owned(),
            ..DiscoveredClientEvidence::default()
        }],
        ..DiscoveredRecord::default()
    }
}

fn install_req(tool: &Path, hook: &str, proj: &str, stamp: &str, skip_reg: bool) -> InstallRequest {
    InstallRequest {
        tool_root: tool.to_path_buf(),
        hook_name: hook.to_owned(),
        scope: "project".to_owned(),
        target_project: proj.to_owned(),
        events: vec!["SessionStart".to_owned()],
        clients: vec!["claude".to_owned()],
        timeout: None,
        profile: String::new(),
        config_path: String::new(),
        result_path: None,
        batch_backup_stamp: stamp.to_owned(),
        skip_registry_write: skip_reg,
    }
}

fn run_menu(input: &[u8], tool: &Path, cfg: &Path) -> Result<StepOutcome, &'static str> {
    run_custom_hook_menu(
        &mut Cursor::new(input),
        &mut Vec::new(),
        tool,
        cfg,
        false,
        "w6",
    )
}

#[test]
fn wizard_main_menu_covers_2_3_4_invalid_0_and_eof() {
    let dir = tempdir().unwrap();
    let cfg = dir.path().join("sync-hooks.json");
    fs::write(
        &cfg,
        r#"{"profiles":[{"id":"p1","name":"Team","routes":[]}]}"#,
    )
    .unwrap();
    let opts = WizardOptions {
        tool_root: dir.path().to_path_buf(),
        config_path: cfg,
        no_install: true,
    };
    for input in [
        b"2\n3\n4\n0\n9\n0\n".as_slice(),
        b"1\n0\n".as_slice(),
        b"".as_slice(),
    ] {
        assert_eq!(
            run_wizard_with_io(&opts, &mut Cursor::new(input), &mut Vec::new()),
            0
        );
    }
}

#[test]
fn relocate_flow_covers_empty_multi_guess_back_invalid_dir_skip_and_parallel() {
    let dir = tempdir().unwrap();
    let root = dunce::canonicalize(dir.path()).unwrap();
    let tool = root.join("tool");
    write_fake_bin(&tool);
    let cfg = tool.join("sync-hooks.json");
    fs::write(&cfg, r#"{"profiles":[]}"#).unwrap();

    assert_eq!(
        run_fix_relocated_projects(
            &mut Cursor::new(b"".as_slice()),
            &mut Vec::new(),
            &tool,
            &cfg
        ),
        Ok(StepOutcome::Done)
    );

    let old_a = root.join("OldA");
    let old_b = root.join("OldB");
    let old_a_s = old_a.to_string_lossy().into_owned();
    let old_b_s = old_b.to_string_lossy().into_owned();
    let new_a = root.join("NewA");
    let new_a2 = root.join("NewA2");
    let new_b = root.join("NewB");
    fs::create_dir_all(&new_a).unwrap();
    fs::create_dir_all(new_a2.join(".claude")).unwrap();
    fs::create_dir_all(&new_b).unwrap();

    let inst_a = install_hook(&install_req(
        &tool,
        "Rules-Check",
        &new_a.to_string_lossy(),
        "w6a",
        true,
    ));
    assert!(inst_a.error.is_none(), "{:?}", inst_a.error);
    let mut rec_a = inst_a.record.unwrap();
    rec_a.target_project_root = old_a_s.clone();

    let inst_b = install_hook(&install_req(
        &tool,
        "Skills-Check",
        &new_b.to_string_lossy(),
        "w6b",
        true,
    ));
    assert!(inst_b.error.is_none(), "{:?}", inst_b.error);
    let mut rec_b = inst_b.record.unwrap();
    rec_b.target_project_root = old_b_s;

    let meta_a = new_a.join(".claude/hooks/Numera-Hook-Maker/Rules-Check");
    fs::create_dir_all(&meta_a).unwrap();
    fs::write(
        meta_a.join(".hookmaker-runtime.json"),
        json!({"recordId": rec_a.id}).to_string(),
    )
    .unwrap();
    fs::write(
        new_a2.join(".claude/settings.local.json"),
        json!({"note": old_a_s}).to_string(),
    )
    .unwrap();
    let meta_b = new_b.join(".claude/hooks/Numera-Hook-Maker/Skills-Check");
    fs::create_dir_all(&meta_b).unwrap();
    fs::write(
        meta_b.join(".hookmaker-runtime.json"),
        json!({"recordId": rec_b.id}).to_string(),
    )
    .unwrap();

    let mut reg = InstallRegistry::default();
    reg.installs.push(RegistryRecord::Managed(rec_a));
    reg.installs.push(RegistryRecord::Managed(rec_b));
    save_install_registry(&tool, &reg).unwrap();

    let script = format!(
        "bad\n\n0\n\n{}\n1\n0\n1\n\"{}\"\n",
        root.join("does-not-exist-w6").display(),
        new_b.display()
    );
    let mut out = Vec::new();
    assert_eq!(
        run_fix_relocated_projects(&mut Cursor::new(script.as_bytes()), &mut out, &tool, &cfg),
        Ok(StepOutcome::Done)
    );
    let text = String::from_utf8_lossy(&out);
    assert!(text.matches("New path for").count() >= 4, "text={text}");
    assert_eq!(read_install_registry(&tool).installs.len(), 2);

    let old_c = root.join("SubC/OldC");
    fs::create_dir_all(root.join("SubC")).unwrap();
    let mut reg_skip = InstallRegistry::default();
    reg_skip
        .installs
        .push(RegistryRecord::Managed(base_managed_record(
            &old_c.to_string_lossy(),
        )));
    save_install_registry(&tool, &reg_skip).unwrap();
    assert_eq!(
        run_fix_relocated_projects(
            &mut Cursor::new(b"\nskip\n".as_slice()),
            &mut Vec::new(),
            &tool,
            &cfg
        ),
        Ok(StepOutcome::Done)
    );
}

#[test]
fn wizard_flows_cover_uninstall_discovered_and_custom_hook_menu_branches() {
    const CHILD: &str = "NHM_W6_FLOWS";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = dunce::canonicalize(Path::new(&sb)).unwrap();
        let tool = root.join("tool");
        let proj = root.join("proj");
        write_fake_bin(&tool);
        fs::create_dir_all(&proj).unwrap();
        let proj_s = proj.to_string_lossy().into_owned();
        let cfg = tool.join("sync-hooks.json");

        let inst = install_hook(&install_req(&tool, "Rules-Check", &proj_s, "w6u", false));
        assert!(inst.error.is_none(), "{:?}", inst.error);
        let settings_s = proj
            .join(".claude/settings.local.json")
            .to_string_lossy()
            .into_owned();
        let mut reg = read_install_registry(&tool);
        reg.installs
            .push(RegistryRecord::Discovered(make_discovered_record(
                "disc-11111111111111111111111111111111",
                &proj_s,
                &settings_s,
                "full",
            )));
        reg.installs
            .push(RegistryRecord::Discovered(make_discovered_record(
                "disc-22222222222222222222222222222222",
                &proj_s,
                &settings_s,
                "unavailable",
            )));
        save_install_registry(&tool, &reg).unwrap();

        let managed_idx = read_install_registry(&tool)
            .installs
            .iter()
            .position(|r| r.as_managed().is_some())
            .unwrap()
            + 1;
        assert_eq!(
            run_uninstall_flow(
                &mut Cursor::new(b"0\n".as_slice()),
                &mut Vec::new(),
                &tool,
                "w6"
            ),
            Ok(StepOutcome::Back)
        );
        assert_eq!(
            run_uninstall_flow(
                &mut Cursor::new(format!("\"{proj_s}\"\n{managed_idx}\ny\n").as_bytes()),
                &mut Vec::new(),
                &tool,
                "w6"
            ),
            Ok(StepOutcome::Done)
        );
        assert_eq!(
            run_uninstall_flow(
                &mut Cursor::new(format!("{proj_s}\n\ny\n").as_bytes()),
                &mut Vec::new(),
                &tool,
                "w6"
            ),
            Ok(StepOutcome::Done)
        );
        assert_eq!(read_install_registry(&tool).installs.len(), 1);

        assert_eq!(
            run_menu(b"9\n2\n0\n0\n", &tool, &cfg),
            Ok(StepOutcome::Back)
        );
        assert_eq!(
            run_menu(b"2\n5\nMy Skeleton\nn\n", &tool, &cfg),
            Ok(StepOutcome::Done)
        );
        assert_eq!(
            run_menu(
                format!("2\n2\nMy Guard\nsecret\ny\n2\n{proj_s}\ndone\ny\n").as_bytes(),
                &tool,
                &cfg
            ),
            Ok(StepOutcome::Done)
        );
        assert_eq!(run_menu(b"4\n", &tool, &cfg), Ok(StepOutcome::Done));

        let mut shipped: Vec<_> = HOOK_CATALOG.iter().filter(|e| !e.is_sync_engine).collect();
        shipped.sort_by_key(|e| e.order);
        let env_dir = tool.join("hooks").join(shipped[0].internal_name);
        assert_eq!(
            run_menu(b"3\n999\n1\n0\n", &tool, &cfg),
            Ok(StepOutcome::Back)
        );
        fs::create_dir_all(&env_dir).unwrap();
        for body in [
            "CLIENTS=bogus\n".to_owned(),
            "CLIENTS=all\nEVENTS=SessionStart,BadEvent\n".to_owned(),
            format!(
                "CLIENTS=all\nEVENTS=SessionStart\nTARGET_PROJECTS={}\n",
                root.join("missing").display()
            ),
            "CLIENTS=all\nEVENTS=SessionStart\nTARGET_PROJECTS=\n".to_owned(),
        ] {
            fs::write(env_dir.join(".env"), body).unwrap();
            assert_eq!(run_menu(b"3\n1\n0\n", &tool, &cfg), Ok(StepOutcome::Back));
        }
        fs::write(
            env_dir.join(".env"),
            format!("CLIENTS=all\nEVENTS=SessionStart\nTARGET_PROJECTS={proj_s}\n"),
        )
        .unwrap();
        assert_eq!(run_menu(b"3\n1\ny\n", &tool, &cfg), Ok(StepOutcome::Done));

        let custom_ev =
            format!("1\n3\n5\nbad\n5\n0\n5\nSessionStart,PreToolUse\n2\n{proj_s}\ndone\ny\n");
        assert_eq!(
            run_menu(custom_ev.as_bytes(), &tool, &cfg),
            Ok(StepOutcome::Done)
        );
        let multi = format!(
            "1\n3,4\n9\n3,4\n2\n2\n0\n3\n2\n{proj_s}\ndone\n0\n3,4\n2\n4\n2\n{proj_s}\ndone\n4\n2\n{proj_s}\ndone\nn\n"
        );
        assert_eq!(
            run_menu(multi.as_bytes(), &tool, &cfg),
            Ok(StepOutcome::Done)
        );
        let base = shipped.len();
        assert_eq!(
            run_menu(
                format!("1\n{}\n{proj_s}\ny\n", base + 4).as_bytes(),
                &tool,
                &cfg
            ),
            Ok(StepOutcome::Done)
        );
        assert_eq!(
            run_menu(
                format!("1\n{}\n0\n{}\n", base + 5, base + 7).as_bytes(),
                &tool,
                &cfg
            ),
            Ok(StepOutcome::Done)
        );
        return;
    }
    let dir = tempdir().unwrap();
    run_isolated(
        "wizard_flows_cover_uninstall_discovered_and_custom_hook_menu_branches",
        CHILD,
        dir.path(),
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
