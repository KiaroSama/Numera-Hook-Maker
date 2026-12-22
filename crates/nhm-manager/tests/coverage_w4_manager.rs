use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_manager::ci_tools::cost_report::{
    CostReportOptions, run_cost_report, sanitize_project_folder_name,
};
use nhm_manager::guarded_runner::runner::{GuardedRunRequest, run_tests_guarded};
use nhm_manager::installer::bridges::execute_upstream_bridge_event;
use nhm_manager::installer::install::{InstallRequest, install_hook};
use nhm_manager::status::{HookStatusScanRequest, run_hook_status_scan};
use nhm_manager::uninstaller::uninstall::{UninstallRequest, uninstall_hook};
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
fn manager_w4_covers_bridges_subprocess_cost_discovery_heartbeat_and_status_global() {
    const CHILD: &str = "NHM_W4_MGR";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        let proj = root.join("proj");
        let tool = root.join("tool");
        let home = root.join("home");
        fs::create_dir_all(proj.join(".claude")).unwrap();
        fs::create_dir_all(&tool).unwrap();
        fs::create_dir_all(home.join(".claude")).unwrap();

        // 1. Bridge subprocess execution path (non-in-process handler command).
        fs::write(
            proj.join(".claude/settings.local.json"),
            json!({
                "hooks": {
                    "PreToolUse": [{
                        "matcher": "Bash",
                        "hooks": [{ "type": "command", "command": "git --version" }]
                    }],
                    "SessionStart": [{
                        "hooks": [{ "type": "command", "command": "git --version" }]
                    }]
                }
            })
            .to_string(),
        )
        .unwrap();
        let proj_s = proj.to_string_lossy().into_owned();
        let agy_pre = json!({
            "hookEventName": "PreToolUse",
            "cwd": proj_s,
            "toolCall": {"name": "run_command", "args": {"CommandLine": "echo hi"}}
        })
        .to_string();
        let out_agy = execute_upstream_bridge_event("antigravity", &agy_pre);
        assert!(serde_json::from_str::<serde_json::Value>(&out_agy).is_ok());

        // Spawn-failure fallback inside run_single_handler.
        fs::write(
            proj.join(".claude/settings.local.json"),
            json!({
                "hooks": {
                    "SessionStart": [{
                        "hooks": [{ "type": "command", "command": "definitely-missing-nhm-helper-xyz" }]
                    }]
                }
            })
            .to_string(),
        )
        .unwrap();
        let agy_ss = json!({"hookEventName": "SessionStart", "cwd": proj_s}).to_string();
        assert!(
            serde_json::from_str::<serde_json::Value>(&execute_upstream_bridge_event(
                "antigravity",
                &agy_ss
            ))
            .is_ok()
        );

        // 2. Cost report auto-discovery across ~/.claude/projects/<sanitized>/*.jsonl.
        let san = sanitize_project_folder_name(&proj_s);
        let pdir = home.join(".claude/projects").join(&san);
        fs::create_dir_all(&pdir).unwrap();
        fs::write(
            pdir.join("s1.jsonl"),
            json!({
                "subtype": "stop_hook_summary",
                "hookInfos": [
                    {"command": "\"Numera Hook Maker\" hook Rules-Check", "durationMs": 33.0},
                    {"command": "pwsh -File \"/tmp/Custom.ps1\"", "durationMs": 12.0}
                ]
            })
            .to_string()
                + "\n",
        )
        .unwrap();
        fs::write(pdir.join("ignore.txt"), "skip").unwrap();
        let (rep, _txt) = run_cost_report(&CostReportOptions {
            project_root: Some(proj.clone()),
            transcript_path: None,
            newest: 2,
            json: false,
        })
        .unwrap();
        assert_eq!(rep.files_read, 1);

        // 3. Guarded runner memory-limit / heartbeat path with a short-lived git command.
        let res_p = root.join("gr-w4.json");
        let _gr = run_tests_guarded(&GuardedRunRequest {
            file_path: "git".to_owned(),
            arguments: vec!["--version".to_owned()],
            working_directory: Some(proj.clone()),
            timeout_seconds: 10,
            idle_timeout_seconds: Some(10),
            progress_file: Some(root.join("gr-w4.prog")),
            heartbeat_seconds: Some(1),
            max_memory_mb: Some(1024),
            project_fingerprint: "fp-w4".to_owned(),
            run_id: "w4-hb".to_owned(),
            result_path: Some(res_p),
            max_workers: Some(1),
            suite_label: "w4".to_owned(),
        });

        // 4. Install/uninstall validation error paths.
        let miss_target = install_hook(&InstallRequest {
            tool_root: tool.clone(),
            hook_name: "Rules-Check".to_owned(),
            scope: "project".to_owned(),
            target_project: String::new(),
            events: vec![],
            clients: vec!["claude".to_owned()],
            timeout: None,
            profile: String::new(),
            config_path: String::new(),
            result_path: Some(root.join("inst-miss.json")),
            batch_backup_stamp: String::new(),
            skip_registry_write: false,
        });
        assert!(miss_target.error.is_some());

        let bad_client = uninstall_hook(&UninstallRequest {
            tool_root: tool.clone(),
            record_id: "0123abcd89".to_owned(),
            clients: vec!["not-a-client".to_owned()],
            retire_sync_routes: false,
            result_path: None,
            batch_backup_stamp: String::new(),
            skip_registry_write: false,
        });
        assert!(bad_client.error.is_some());

        // 5. Status scan with include_global and result_path-inside-root rejection.
        fs::write(
            home.join(".claude/settings.json"),
            json!({"hooks": {"Stop": [{"hooks": [{"type": "command", "command": "\"Numera Hook Maker\" hook Rules-Check"}]}]}}).to_string(),
        )
        .unwrap();
        let bad_res = run_hook_status_scan(&HookStatusScanRequest {
            tool_root: tool.clone(),
            scan_root: proj.clone(),
            include_global: true,
            max_depth: 2,
            result_path: Some(proj.join("inside.json")),
            no_persist: true,
        });
        assert!(bad_res.is_err());
        let ok_scan = run_hook_status_scan(&HookStatusScanRequest {
            tool_root: tool,
            scan_root: proj,
            include_global: true,
            max_depth: 2,
            result_path: Some(root.join("outside.json")),
            no_persist: true,
        });
        assert!(ok_scan.is_ok());
        return;
    }
    let dir = tempdir().unwrap();
    run_isolated(
        "manager_w4_covers_bridges_subprocess_cost_discovery_heartbeat_and_status_global",
        CHILD,
        dir.path(),
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
