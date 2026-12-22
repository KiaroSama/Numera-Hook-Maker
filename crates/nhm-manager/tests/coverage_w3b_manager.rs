use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_manager::ci_tools::cost_report::{CostReportOptions, run_cost_report};
use nhm_manager::ci_tools::review::{CiReviewRequest, run_ci_workload_review};
use nhm_manager::installer::bridges::execute_upstream_bridge_event;
use nhm_manager::installer::install::{InstallRequest, install_hook};
use nhm_manager::registry::storage::{
    is_record_id_reserved, is_record_id_safe, move_corrupt_registry, read_install_registry_state,
    repair_interrupted_generation, restore_registry_journal, save_install_registry,
};
use nhm_manager::uninstaller::uninstall::{UninstallRequest, uninstall_hook};
use serde_json::json;
use tempfile::tempdir;

fn git(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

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
fn manager_install_all_clients_bridges_cost_report_storage_and_review() {
    const CHILD: &str = "NHM_W3B_MGR";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        let tool = root.join("tool");
        let bare = root.join("remote.git");
        let proj = root.join("proj");
        fs::create_dir_all(&tool).unwrap();
        fs::create_dir_all(&bare).unwrap();
        fs::create_dir_all(proj.join(".claude")).unwrap();
        git(&bare, &["init", "--bare", "-b", "main"]);
        git(&proj, &["init", "-b", "main"]);
        git(&proj, &["config", "user.name", "Tester"]);
        git(&proj, &["config", "user.email", "tester@example.com"]);
        fs::write(proj.join("README.md"), "# Demo\n").unwrap();
        git(&proj, &["add", "."]);
        git(&proj, &["commit", "-m", "init"]);
        git(
            &proj,
            &[
                "remote",
                "add",
                "origin",
                "https://github.com/Acme/Demo.git",
            ],
        );
        let head = git(&proj, &["rev-parse", "HEAD"]);
        // Point origin/main to head so rev-parse @{upstream} matches when configured.
        let _ = git(&proj, &["update-ref", "refs/remotes/origin/main", &head]);
        let _ = git(&proj, &["config", "branch.main.remote", "origin"]);
        let _ = git(&proj, &["config", "branch.main.merge", "refs/heads/main"]);

        // Install catalog with Ci-Status-Check & Rules-Check.
        fs::write(
            tool.join("hooks.json"),
            json!({
                "hooks": {
                    "Ci-Status-Check": {
                        "events": ["Stop"],
                        "defaultEvent": "Stop",
                        "description": "CI status"
                    },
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

        // Install for all 4 clients + verify bridge events.
        let proj_s = proj.to_string_lossy().into_owned();
        let inst = install_hook(&InstallRequest {
            tool_root: tool.clone(),
            hook_name: "Ci-Status-Check".to_owned(),
            scope: "project".to_owned(),
            target_project: proj_s.clone(),
            events: vec!["Stop".to_owned()],
            clients: vec![
                "claude".to_owned(),
                "codex".to_owned(),
                "antigravity".to_owned(),
                "opencode".to_owned(),
            ],
            timeout: Some(25),
            profile: String::new(),
            config_path: String::new(),
            result_path: Some(root.join("inst-all.json")),
            batch_backup_stamp: "stamp1".to_owned(),
            skip_registry_write: false,
        });
        assert!(inst.error.is_none());

        // Exercise bridge events for antigravity & opencode.
        let agy_pre = json!({
            "hookEventName": "PreToolUse",
            "cwd": proj_s,
            "toolCall": {"name": "run_command", "args": {"CommandLine": "echo hi"}}
        })
        .to_string();
        assert!(!execute_upstream_bridge_event("antigravity", &agy_pre).is_empty());
        let agy_ss = json!({
            "hookEventName": "SessionStart",
            "cwd": proj_s
        })
        .to_string();
        assert!(!execute_upstream_bridge_event("antigravity", &agy_ss).is_empty());
        let oc_pre = json!({
            "event": "tool.execute.before",
            "directory": proj_s,
            "tool": "bash",
            "args": {"command": "echo hi"}
        })
        .to_string();
        assert!(!execute_upstream_bridge_event("opencode", &oc_pre).is_empty());

        // Exercise review-ci-workload past selection into policy validation.
        if let Some(rec) = inst.record {
            for (name, body) in [
                ("bad.json", "{bad"),
                ("bom-bad-schema.json", "\u{FEFF}{\"schema\":2}"),
                ("enrolled.json", r#"{"schema":1,"enrollment":{}}"#),
                ("forbidden.json", r#"{"schema":1,"results":[]}"#),
            ] {
                let p = root.join(name);
                fs::write(&p, body).unwrap();
                let out = run_ci_workload_review(&CiReviewRequest {
                    tool_root: tool.clone(),
                    record_id: rec.id.clone(),
                    client: "claude".to_owned(),
                    policy_path: p,
                    repository: "Acme/Demo".to_owned(),
                    commit: head.clone(),
                    branch: "main".to_owned(),
                    expected_policy_hash: String::new(),
                    apply: false,
                    review_confirmed: false,
                });
                assert_ne!(out.exit_code, 0);
            }

            // Uninstall remaining record cleanly.
            let un = uninstall_hook(&UninstallRequest {
                tool_root: tool.clone(),
                record_id: rec.id,
                clients: vec![
                    "claude".to_owned(),
                    "codex".to_owned(),
                    "antigravity".to_owned(),
                    "opencode".to_owned(),
                ],
                retire_sync_routes: true,
                result_path: Some(root.join("un-all.json")),
                batch_backup_stamp: "stamp2".to_owned(),
                skip_registry_write: false,
            });
            assert!(un.error.is_none());
        }

        // Cost report project_root auto-discovery (missing folder fallback + registered timeouts).
        let (_rep, msg) = run_cost_report(&CostReportOptions {
            project_root: Some(proj.clone()),
            transcript_path: None,
            newest: 3,
            json: false,
        })
        .unwrap();
        assert!(msg.contains("No transcript folder found"));

        // Registry storage backup & corrupt read paths.
        let reg_tool = root.join("reg-tool");
        fs::create_dir_all(&reg_tool).unwrap();
        assert!(is_record_id_reserved("CON"));
        assert!(!is_record_id_safe("../bad"));
        let st_empty = read_install_registry_state(&reg_tool);
        let _ = st_empty.state;
        let _ = restore_registry_journal(&reg_tool);
        let _ = repair_interrupted_generation(&reg_tool);
        fs::write(reg_tool.join("install-registry.json"), "{corrupt").unwrap();
        let _ = read_install_registry_state(&reg_tool);
        let _ = move_corrupt_registry(&reg_tool);
        let empty_doc = nhm_manager::registry::model::InstallRegistry::default();
        let _ = save_install_registry(&reg_tool, &empty_doc);
        return;
    }
    let dir = tempdir().unwrap();
    run_isolated(
        "manager_install_all_clients_bridges_cost_report_storage_and_review",
        CHILD,
        dir.path(),
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
