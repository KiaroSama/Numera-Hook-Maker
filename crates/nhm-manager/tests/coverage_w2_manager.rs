use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_manager::ci_tools::cost_report::{
    CostReportOptions, extract_hook_leaf_name, run_cost_report, sanitize_project_folder_name,
};
use nhm_manager::ci_tools::review::{CiReviewRequest, run_ci_workload_review};
use nhm_manager::installer::bridges::{
    execute_upstream_bridge_event, remove_antigravity_bridge_if_unused,
    remove_opencode_bridge_if_unused, sync_project_upstream_bridges, write_antigravity_bridge,
    write_opencode_bridge,
};
use nhm_manager::status::scan::{WalkState, find_upward_context, invoke_scan_walk};
use serde_json::json;
use tempfile::tempdir;

fn run_isolated(test_name: &str, sentinel: &str, root: &Path) {
    let out = Command::new(env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(sentinel, root)
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("LOCALAPPDATA", root)
        .env("APPDATA", root)
        .env("XDG_STATE_HOME", root.join("xdg"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn cost_report_covers_leaf_extraction_json_and_text_outputs() {
    assert_eq!(
        sanitize_project_folder_name("G:\\App/Demo 1"),
        "G--App-Demo-1"
    );
    assert_eq!(extract_hook_leaf_name(""), "(other)");
    assert_eq!(
        extract_hook_leaf_name("\"Numera Hook Maker\" hook Ci-Status-Check"),
        "Ci-Status-Check"
    );
    assert_eq!(
        extract_hook_leaf_name("node /tools/custom-lint.js --strict"),
        "(other)"
    );
    assert_eq!(
        extract_hook_leaf_name("pwsh -File \"/tools/custom-lint.ps1\""),
        "custom-lint"
    );
    assert_eq!(extract_hook_leaf_name("pwsh -File '/tools/foo.ps1'"), "foo");
    assert_eq!(extract_hook_leaf_name("pwsh -File /tools/bar.ps1"), "bar");

    let dir = tempdir().unwrap();
    let tx = dir.path().join("session.jsonl");
    let lines = [
        json!({
            "subtype": "stop_hook_summary",
            "hookInfos": [
                {
                    "command": "\"Numera Hook Maker\" hook Rules-Check",
                    "durationMs": 42.0
                },
                {
                    "command": "\"Numera Hook Maker\" hook Rules-Check",
                    "durationMs": 120.0
                },
                {
                    "command": "\"Numera Hook Maker\" hook Rules-Check"
                }
            ]
        })
        .to_string(),
        "{\"subtype\":\"stop_hook_summary\",broken".to_owned(),
        json!({
            "subtype": "stop_hook_summary",
            "hookInfos": [
                {
                    "command": "\"Numera Hook Maker\" hook Secrets-Check",
                    "durationMs": 65000.0
                }
            ]
        })
        .to_string(),
    ];
    fs::write(&tx, lines.join("\n") + "\n").unwrap();

    let (rep_json, out_json) = run_cost_report(&CostReportOptions {
        project_root: None,
        transcript_path: Some(tx.clone()),
        newest: 5,
        json: true,
    })
    .unwrap();
    assert_eq!(rep_json.files_read, 1);
    assert!(rep_json.skipped_lines >= 1);
    assert!(rep_json.rows.len() >= 2);
    let parsed: serde_json::Value = serde_json::from_str(&out_json).unwrap();
    assert_eq!(parsed["FilesRead"], 1);

    let (_rep_txt, out_txt) = run_cost_report(&CostReportOptions {
        project_root: None,
        transcript_path: Some(tx),
        newest: 5,
        json: false,
    })
    .unwrap();
    assert!(out_txt.contains("Rules-Check"));
    assert!(out_txt.contains("Secrets-Check"));

    // Missing transcript returns non-zero cleanly.
    let (miss_code, _) = run_cost_report(&CostReportOptions {
        project_root: None,
        transcript_path: Some(dir.path().join("absent.jsonl")),
        newest: 1,
        json: false,
    })
    .unwrap_err();
    assert_ne!(miss_code, 0);
}

#[test]
fn bridges_sync_write_remove_and_event_dispatch_work_hermetically() {
    let dir = tempdir().unwrap();
    let proj = dir.path().join("proj");
    fs::create_dir_all(&proj).unwrap();

    // Initially no Claude/AGY/OC hooks -> removes (no-op).
    let rep0 = sync_project_upstream_bridges(&proj, "/bin/nhm").unwrap();
    assert!(!rep0.antigravity_written);
    assert!(!rep0.opencode_written);
    assert!(!remove_antigravity_bridge_if_unused(&proj).unwrap());
    assert!(!remove_opencode_bridge_if_unused(&proj).unwrap());

    // Direct write & remove roundtrip.
    write_antigravity_bridge(&proj, r"C:\Bin\Numera Hook Maker.exe").unwrap();
    let agy_file = proj.join(".agents/hooks.json");
    assert!(agy_file.is_file());
    let agy_raw = fs::read_to_string(&agy_file).unwrap();
    assert!(agy_raw.contains("bridge antigravity"));
    assert!(remove_antigravity_bridge_if_unused(&proj).unwrap());

    write_opencode_bridge(&proj, "/bin/nhm").unwrap();
    assert!(
        proj.join(".opencode/plugins/numera-hook-maker-bridge")
            .is_dir()
    );
    assert!(remove_opencode_bridge_if_unused(&proj).unwrap());

    // Active Claude settings auto-write both upstream bridges.
    let settings = proj.join(".claude/settings.local.json");
    fs::create_dir_all(settings.parent().unwrap()).unwrap();
    fs::write(
        &settings,
        json!({
            "hooks": {
                "SessionStart": [{
                    "hooks": [{
                        "type": "command",
                        "command": "\"/bin/nhm\" hook Rules-Check"
                    }]
                }]
            }
        })
        .to_string(),
    )
    .unwrap();
    let rep1 = sync_project_upstream_bridges(&proj, "/bin/nhm").unwrap();
    assert!(rep1.antigravity_written);
    assert!(rep1.opencode_written);

    // Bridge event dispatch returns valid JSON on empty/unrecognized input.
    let res_agy = execute_upstream_bridge_event("antigravity", "{}");
    assert!(serde_json::from_str::<serde_json::Value>(&res_agy).is_ok());
    let res_oc = execute_upstream_bridge_event("opencode", "not-json");
    assert!(serde_json::from_str::<serde_json::Value>(&res_oc).is_ok());
}

#[test]
fn status_scan_and_ci_review_cover_walk_upward_and_rejection_paths() {
    const CHILD: &str = "NHM_W2_MGR_ROOT";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);
        let proj = root_path.join("app");
        let sub_claude = proj.join(".claude");
        let nm = proj.join("node_modules/pkg");
        fs::create_dir_all(&sub_claude).unwrap();
        fs::create_dir_all(&nm).unwrap();
        fs::write(
            sub_claude.join("settings.local.json"),
            json!({
                "hooks": {
                    "PreToolUse": [{
                        "matcher": "Bash",
                        "hooks": [{ "type": "command", "command": "\"Numera Hook Maker\" hook Test-Run-Guard" }]
                    }]
                }
            })
            .to_string(),
        )
        .unwrap();
        fs::write(nm.join("ignored.txt"), "skip").unwrap();
        fs::create_dir_all(proj.join(".git/hooks")).unwrap();
        fs::write(proj.join(".git/hooks/pre-push"), "#!/bin/sh\nexit 0\n").unwrap();

        let mut walk = WalkState::default();
        invoke_scan_walk(&proj, 3, &mut walk);
        assert!(walk.directories_inspected >= 1);
        assert!(walk.settings_files_seen >= 1);
        assert!(walk.git_repositories_seen >= 1);
        assert!(!walk.registrations.is_empty());
        assert!(!walk.natives.is_empty());

        let mut up = WalkState::default();
        find_upward_context(&sub_claude, &mut up);
        assert!(up.settings_files_seen >= 1);

        // ci_tools::review error matrix: empty record, unconfirmed review, missing record.
        let tool = root_path.join("tool");
        fs::create_dir_all(&tool).unwrap();
        let policy = root_path.join("policy.json");
        fs::write(&policy, r#"{"schema":1}"#).unwrap();

        let bad_req = CiReviewRequest {
            tool_root: tool,
            record_id: "missing-id".to_owned(),
            client: "claude".to_owned(),
            policy_path: policy,
            repository: "Acme/Demo".to_owned(),
            commit: "a".repeat(40),
            branch: "main".to_owned(),
            expected_policy_hash: String::new(),
            apply: false,
            review_confirmed: false,
        };
        let out_missing = run_ci_workload_review(&bad_req);
        assert_ne!(out_missing.exit_code, 0);
        assert!(!out_missing.message.is_empty());

        let out_apply = run_ci_workload_review(&CiReviewRequest {
            apply: true,
            review_confirmed: false,
            ..bad_req.clone()
        });
        assert_ne!(out_apply.exit_code, 0);

        let out_client = run_ci_workload_review(&CiReviewRequest {
            client: "unknown".to_owned(),
            ..bad_req
        });
        assert_ne!(out_client.exit_code, 0);
        return;
    }

    let root = tempdir().unwrap();
    run_isolated(
        "status_scan_and_ci_review_cover_walk_upward_and_rejection_paths",
        CHILD,
        root.path(),
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
