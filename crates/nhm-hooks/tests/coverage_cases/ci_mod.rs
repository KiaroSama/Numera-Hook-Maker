use std::fs;

use serde_json::json;
use tempfile::TempDir;

use super::workload_eval::CiRunSnapshot;
use super::{execute, get_ci_coverage_advisory, resolve_runtime_policy_path};
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};

fn snap_with_runs(runs: Vec<serde_json::Value>, aux: Vec<serde_json::Value>) -> CiRunSnapshot {
    CiRunSnapshot {
        runs,
        auxiliary_runs: aux,
        pending_runs: Vec::new(),
        approval_runs: Vec::new(),
        failed_runs: Vec::new(),
        infra_runs: Vec::new(),
        billing_runs: Vec::new(),
        fingerprint: String::new(),
        all_success: true,
        provenance: None,
        checks_complete: true,
        commit_checks_safe: true,
        workload_reason: String::new(),
        private_dual_proof: false,
    }
}

#[test]
fn runtime_policy_path_always_targets_ci_policy_json() {
    let path = resolve_runtime_policy_path();
    assert_eq!(
        path.file_name().and_then(|n| n.to_str()),
        Some("_ci-policy.json")
    );
}

#[test]
fn coverage_advisory_checks_ci_output_and_workflow_thresholds() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().to_string_lossy().into_owned();

    // Output under 85% triggers advisory
    let low_out = snap_with_runs(vec![json!({"name": "coverage: 72.5%"})], vec![]);
    let note = get_ci_coverage_advisory(&root, &low_out).unwrap();
    assert!(note.contains("72.5%"));

    let low_aux = snap_with_runs(vec![], vec![json!({"summary": "cov 84.9%"})]);
    assert!(
        get_ci_coverage_advisory(&root, &low_aux)
            .unwrap()
            .contains("84.9%")
    );

    // Non-code repo with >=85% output is silent
    let ok_out = snap_with_runs(vec![json!({"name": "coverage: 88.2%"})], vec![]);
    assert!(get_ci_coverage_advisory(&root, &ok_out).is_none());

    // Code repo without workflows is silent
    fs::write(dir.path().join("Cargo.toml"), "[package]\nname = \"x\"\n").unwrap();
    assert!(get_ci_coverage_advisory(&root, &ok_out).is_none());

    // Workflow without coverage tool triggers >85% advisory
    let wf_dir = dir.path().join(".github").join("workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    fs::write(wf_dir.join("notes.txt"), "not yaml").unwrap();
    assert!(get_ci_coverage_advisory(&root, &ok_out).is_none());

    fs::write(
        wf_dir.join("ci.yml"),
        "on: [push]\njobs:\n  test:\n    runs-on: ubuntu-24.04\n",
    )
    .unwrap();
    assert!(
        get_ci_coverage_advisory(&root, &ok_out)
            .unwrap()
            .contains("no coverage check found")
    );

    // Workflow with threshold < 85% triggers advisory
    fs::write(
        wf_dir.join("ci.yml"),
        "on: [push]\njobs:\n  test:\n    steps:\n      - run: cargo llvm-cov --fail-under-lines=80\n",
    )
    .unwrap();
    assert!(
        get_ci_coverage_advisory(&root, &ok_out)
            .unwrap()
            .contains("80%")
    );

    // Workflow with threshold >= 85% is clean
    fs::write(
        wf_dir.join("ci.yml"),
        "on: [push]\njobs:\n  test:\n    steps:\n      - run: cargo llvm-cov --fail-under-lines=90\n",
    )
    .unwrap();
    assert!(get_ci_coverage_advisory(&root, &ok_out).is_none());

    // Oversized workflow ignored
    fs::write(wf_dir.join("huge.yaml"), "x".repeat(70_000)).unwrap();
    assert!(get_ci_coverage_advisory(&root, &ok_out).is_none());
}

#[test]
fn execute_is_silent_for_invalid_cwd_stand_down_and_non_stop_events() {
    let dir = TempDir::new().unwrap();
    let empty_cwd = HookInput {
        hook_event_name: Some("Stop".to_owned()),
        cwd: Some("   ".to_owned()),
        ..Default::default()
    };
    assert_eq!(
        execute(&empty_cwd, Some(ClientId::Claude)).kind,
        HookResultKind::Silent
    );

    let missing_cwd = HookInput {
        hook_event_name: Some("Stop".to_owned()),
        cwd: Some(dir.path().join("nope").to_string_lossy().into_owned()),
        ..Default::default()
    };
    assert_eq!(
        execute(&missing_cwd, Some(ClientId::Claude)).kind,
        HookResultKind::Silent
    );

    let subagent = HookInput {
        hook_event_name: Some("SubagentStop".to_owned()),
        cwd: Some(dir.path().to_string_lossy().into_owned()),
        ..Default::default()
    };
    assert_eq!(
        execute(&subagent, Some(ClientId::Claude)).kind,
        HookResultKind::Silent
    );

    let stand_down = HookInput::from_value(json!({
        "hook_event_name": "Stop",
        "cwd": dir.path().to_string_lossy(),
        "stop_hook_active": true
    }))
    .unwrap();
    assert_eq!(
        execute(&stand_down, Some(ClientId::Claude)).kind,
        HookResultKind::Silent
    );
}
