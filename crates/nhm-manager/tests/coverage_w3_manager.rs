use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_manager::ci_tools::review::{CiReviewRequest, run_ci_workload_review};
use nhm_manager::guarded_runner::runner::{GuardedRunRequest, run_tests_guarded};
use nhm_manager::installer::install::{InstallRequest, install_hook};
use nhm_manager::status::records::{build_discovered_records, save_discovered_records};
use nhm_manager::status::scan::{WalkState, invoke_scan_walk};
use nhm_manager::uninstaller::uninstall::{UninstallRequest, uninstall_hook};
use nhm_manager::wizard::flows::parse_client_menu_selection;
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

#[test]
fn client_menu_selection_covers_all_ranges_lists_and_errors() {
    assert_eq!(
        parse_client_menu_selection("").unwrap().unwrap(),
        vec!["claude", "codex", "antigravity", "opencode"]
    );
    assert_eq!(
        parse_client_menu_selection("1").unwrap().unwrap(),
        vec!["claude", "codex", "antigravity", "opencode"]
    );
    assert_eq!(
        parse_client_menu_selection("2,4").unwrap().unwrap(),
        vec!["claude", "antigravity"]
    );
    assert_eq!(
        parse_client_menu_selection("3-5").unwrap().unwrap(),
        vec!["codex", "antigravity", "opencode"]
    );
    assert_eq!(
        parse_client_menu_selection("all").unwrap().unwrap(),
        vec!["claude", "codex", "antigravity", "opencode"]
    );
    assert!(parse_client_menu_selection("0").unwrap().is_none());
    assert!(parse_client_menu_selection("9").is_err());
    assert!(parse_client_menu_selection("abc").is_err());
    assert!(parse_client_menu_selection("5-2").is_err());
}

#[test]
fn install_uninstall_guarded_runner_and_review_cover_lifecycle_and_errors() {
    const CHILD: &str = "NHM_W3_MGR_LIFE";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        let tool = root.join("tool");
        let proj = root.join("proj");
        fs::create_dir_all(&tool).unwrap();
        fs::create_dir_all(proj.join(".git/hooks")).unwrap();
        fs::write(
            tool.join("hooks.json"),
            json!({
                "hooks": {
                    "Rules-Check": {
                        "events": ["SessionStart"],
                        "defaultEvent": "SessionStart",
                        "description": "Rules check"
                    }
                }
            })
            .to_string(),
        )
        .unwrap();

        // Install error: unknown hook & missing target project.
        let bad_hook = install_hook(&InstallRequest {
            tool_root: tool.clone(),
            hook_name: "No-Such-Hook".to_owned(),
            scope: "project".to_owned(),
            target_project: proj.to_string_lossy().into_owned(),
            events: vec!["SessionStart".to_owned()],
            clients: vec!["claude".to_owned()],
            timeout: None,
            profile: String::new(),
            config_path: String::new(),
            result_path: Some(root.join("inst-bad.json")),
            batch_backup_stamp: String::new(),
            skip_registry_write: false,
        });
        assert!(bad_hook.error.is_some());

        let bad_proj = install_hook(&InstallRequest {
            tool_root: tool.clone(),
            hook_name: "Rules-Check".to_owned(),
            scope: "project".to_owned(),
            target_project: root.join("missing-proj").to_string_lossy().into_owned(),
            events: vec!["SessionStart".to_owned()],
            clients: vec!["claude".to_owned()],
            timeout: Some(15),
            profile: String::new(),
            config_path: String::new(),
            result_path: None,
            batch_backup_stamp: String::new(),
            skip_registry_write: false,
        });
        assert!(bad_proj.error.is_some());

        // Valid install -> uninstall missing record -> valid uninstall.
        let ok_inst = install_hook(&InstallRequest {
            tool_root: tool.clone(),
            hook_name: "Rules-Check".to_owned(),
            scope: "project".to_owned(),
            target_project: proj.to_string_lossy().into_owned(),
            events: vec!["SessionStart".to_owned()],
            clients: vec!["claude".to_owned(), "codex".to_owned()],
            timeout: Some(10),
            profile: String::new(),
            config_path: String::new(),
            result_path: Some(root.join("inst-ok.json")),
            batch_backup_stamp: String::new(),
            skip_registry_write: false,
        });
        if let Some(rec) = ok_inst.record {
            let miss_un = uninstall_hook(&UninstallRequest {
                tool_root: tool.clone(),
                record_id: "does-not-exist".to_owned(),
                clients: vec!["claude".to_owned()],
                retire_sync_routes: false,
                result_path: None,
                batch_backup_stamp: String::new(),
                skip_registry_write: false,
            });
            assert!(miss_un.error.is_some());

            let part_un = uninstall_hook(&UninstallRequest {
                tool_root: tool.clone(),
                record_id: rec.id.clone(),
                clients: vec!["codex".to_owned()],
                retire_sync_routes: false,
                result_path: Some(root.join("un-part.json")),
                batch_backup_stamp: String::new(),
                skip_registry_write: false,
            });
            assert!(part_un.error.is_none());

            let full_un = uninstall_hook(&UninstallRequest {
                tool_root: tool.clone(),
                record_id: rec.id,
                clients: vec![],
                retire_sync_routes: true,
                result_path: Some(root.join("un-full.json")),
                batch_backup_stamp: String::new(),
                skip_registry_write: false,
            });
            assert!(full_un.error.is_none());
        }

        // Guarded runner: missing exe error, then clean `git --version` run with result & progress file.
        let bad_run = run_tests_guarded(&GuardedRunRequest {
            file_path: root
                .join("nonexistent-bin-xyz")
                .to_string_lossy()
                .into_owned(),
            arguments: vec![],
            working_directory: Some(proj.clone()),
            timeout_seconds: 10,
            idle_timeout_seconds: Some(10),
            progress_file: Some(root.join("prog-bad.log")),
            heartbeat_seconds: Some(1),
            max_memory_mb: Some(512),
            project_fingerprint: "fp123".to_owned(),
            run_id: "w3-bad".to_owned(),
            result_path: Some(root.join("res-bad.json")),
            max_workers: Some(1),
            suite_label: "bad".to_owned(),
        });
        assert!(bad_run.is_err() || bad_run.unwrap().exit_code != 0);

        let res_ok = root.join("res-ok.json");
        let prog_ok = root.join("prog-ok.log");
        let ok_run = run_tests_guarded(&GuardedRunRequest {
            file_path: "git".to_owned(),
            arguments: vec!["--version".to_owned()],
            working_directory: Some(proj.clone()),
            timeout_seconds: 15,
            idle_timeout_seconds: Some(10),
            progress_file: Some(prog_ok),
            heartbeat_seconds: Some(1),
            max_memory_mb: Some(512),
            project_fingerprint: "fp123".to_owned(),
            run_id: "w3-ok".to_owned(),
            result_path: Some(res_ok.clone()),
            max_workers: Some(2),
            suite_label: "git-ver".to_owned(),
        })
        .unwrap();
        assert_eq!(ok_run.exit_code, 0);
        assert!(res_ok.is_file());

        // Discovered records scan + persist.
        fs::create_dir_all(proj.join(".claude")).unwrap();
        fs::write(
            proj.join(".claude/settings.local.json"),
            json!({
                "hooks": {
                    "SessionStart": [{
                        "hooks": [{ "type": "command", "command": "\"Numera Hook Maker\" hook Rules-Check" }]
                    }]
                }
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            proj.join(".git/hooks/pre-push"),
            "#!/bin/sh\n# Numera Hook Maker pre-push\n# Ignore-Rules-Check Secrets-Check Utf8-Encoding-Check\nexit 0\n",
        )
        .unwrap();
        let mut walk = WalkState::default();
        invoke_scan_walk(&proj, 3, &mut walk);
        let roots = vec![proj.to_string_lossy().into_owned()];
        let mut recs = build_discovered_records("scan-w3", &roots, &walk);
        let _stats = save_discovered_records(&tool, "scan-w3", &roots, &mut recs, true);

        // Additional ci_tools::review rejection paths.
        let policy = root.join("policy.json");
        fs::write(&policy, r#"{"schema":1}"#).unwrap();
        for (repo, commit, hash) in [
            ("bad-repo", "a".repeat(40), ""),
            ("Acme/Demo", "short".to_owned(), ""),
            ("Acme/Demo", "a".repeat(40), "deadbeef"),
        ] {
            let out = run_ci_workload_review(&CiReviewRequest {
                tool_root: tool.clone(),
                record_id: "r1".to_owned(),
                client: "claude".to_owned(),
                policy_path: policy.clone(),
                repository: repo.to_owned(),
                commit,
                branch: "main".to_owned(),
                expected_policy_hash: hash.to_owned(),
                apply: false,
                review_confirmed: false,
            });
            assert_ne!(out.exit_code, 0);
        }
        return;
    }
    let dir = tempdir().unwrap();
    run_isolated(
        "install_uninstall_guarded_runner_and_review_cover_lifecycle_and_errors",
        CHILD,
        dir.path(),
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
