//! Unit tests for `ci_status_check` including V106 `111.md` verification cases.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;

use nhm_core::hash::short_hash;
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use nhm_protocol::delivery::{get_delivery_identity, invoke_delivery_claim};
use serde_json::json;
use tempfile::TempDir;

use super::cli::validate_external_blocker_args;
use super::execute;
use super::private_infra::test_ci_private_workload_review;
use super::runner_alive::{
    eval_windows_runner_procs, get_runner_repository_slug_for_root,
    invoke_runner_left_running_gate, normalize_windows_runner_path, test_ci_runner_local_config,
    test_ci_runner_physical_path,
};

#[test]
fn normalizes_windows_runner_paths_consistently() {
    let exe = r"G:\repo\.ci-runner-win\bin\RunnerService.exe";
    let image = r#""G:/repo/.ci-runner-win/bin/RunnerService.exe""#;
    assert_eq!(
        normalize_windows_runner_path(exe),
        normalize_windows_runner_path(image)
    );
    assert_eq!(
        normalize_windows_runner_path(exe),
        "G:/repo/.ci-runner-win/bin/RunnerService.exe"
    );
}

#[test]
fn validates_temp_dir_runner_service_and_physical_layout() {
    let Ok(tmp) = TempDir::new() else {
        panic!("temp dir creation failed");
    };
    let win_root = tmp.path().join(".ci-runner-win");
    let bin_dir = win_root.join("bin");
    let work_dir = win_root.join("_work");
    if let Err(e) = fs::create_dir_all(&bin_dir).and_then(|()| fs::create_dir_all(&work_dir)) {
        panic!("mkdir failed: {e}");
    }
    let runner_cfg = win_root.join(".runner");
    let svc_file = win_root.join(".service");
    let exe_file = bin_dir.join("RunnerService.exe");
    let cfg_json = json!({
        "agentId": 42,
        "agentName": "win-box-1",
        "gitHubUrl": "https://github.com/Acme/App",
        "workFolder": "_work"
    });
    if let Err(e) = fs::write(&runner_cfg, cfg_json.to_string())
        .and_then(|()| fs::write(&svc_file, "actions.runner.Acme-App.win-box-1\n"))
        .and_then(|()| fs::write(&exe_file, b"stub"))
    {
        panic!("write failed: {e}");
    }

    assert!(test_ci_runner_physical_path(&runner_cfg, true));
    assert!(test_ci_runner_physical_path(&svc_file, true));
    assert!(test_ci_runner_physical_path(&exe_file, true));
    assert!(test_ci_runner_physical_path(&work_dir, false));

    let Ok(svc_raw) = fs::read_to_string(&svc_file) else {
        panic!("read service failed");
    };
    assert!(test_ci_runner_local_config(
        &cfg_json,
        "acme/app",
        svc_raw.trim()
    ));
    assert!(!test_ci_runner_local_config(
        &cfg_json,
        "other/app",
        svc_raw.trim()
    ));
}

#[test]
fn private_workload_review_validates_schema_and_rejects_missing_sengi() {
    let workflows = vec![
        json!({
            "path": ".github/workflows/ci.yml",
            "branch": "main",
            "event": "push",
            "jobs": [{"name": "linux-test"}]
        }),
        json!({
            "path": ".github/workflows/gitleaks.yml",
            "branch": "main",
            "event": "push",
            "jobs": [{"name": "Gitleaks secret scan"}]
        }),
    ];
    let valid = json!({
        "windowsContext": "ci/circleci: windows-test",
        "windowsAppId": "12345",
        "linuxWorkflow": ".github/workflows/ci.yml",
        "linuxJob": "linux-test",
        "linuxRunnerGroup": "Default",
        "linuxLabels": ["self-hosted", "sengi-ubuntu-24.04"]
    });
    assert!(test_ci_private_workload_review(&valid, &workflows, "main"));

    let missing_sengi = json!({
        "windowsContext": "ci/circleci: windows-test",
        "windowsAppId": "12345",
        "linuxWorkflow": ".github/workflows/ci.yml",
        "linuxJob": "linux-test",
        "linuxRunnerGroup": "Default",
        "linuxLabels": ["self-hosted", "ubuntu-24.04"]
    });
    assert!(!test_ci_private_workload_review(
        &missing_sengi,
        &workflows,
        "main"
    ));
}

#[test]
fn windows_runner_proc_eval_distinguishes_idle_from_busy() {
    let folder = PathBuf::from(r"G:\repo\.ci-runner-win");
    let idle = eval_windows_runner_procs(
        &folder,
        &[(
            1042,
            "Runner.Listener".to_owned(),
            r"G:\repo\.ci-runner-win\bin\Runner.Listener.exe".to_owned(),
        )],
    );
    assert!(idle.checked);
    assert_eq!(idle.pids, vec![1042]);
    assert!(idle.stop.contains("Win32_Process"));

    let busy = eval_windows_runner_procs(
        &folder,
        &[
            (
                1042,
                "Runner.Listener".to_owned(),
                r"G:\repo\.ci-runner-win\bin\Runner.Listener.exe".to_owned(),
            ),
            (
                2084,
                "Runner.Worker".to_owned(),
                r"G:\repo\.ci-runner-win\bin\Runner.Worker.exe".to_owned(),
            ),
        ],
    );
    assert!(busy.checked);
    assert!(busy.pids.is_empty());
}

#[test]
fn dual_proof_delivery_claim_dedupes_and_runner_gate_is_silent_when_clean() {
    let Ok(tmp) = TempDir::new() else {
        panic!("temp dir creation failed");
    };
    let state_dir = tmp.path().join("state");
    let project_dir = tmp.path().join("clean-repo");
    if let Err(e) = fs::create_dir_all(&project_dir) {
        panic!("mkdir failed: {e}");
    }
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let key = short_hash(&project_dir.to_string_lossy().to_ascii_lowercase());
    let claim_path = state_dir.join(format!("CiStatusCheck-DualProof-{key}.claims.json"));
    let input = HookInput {
        cwd: Some(project_dir.to_string_lossy().into_owned()),
        session_id: Some("sess-v106-1".to_owned()),
        hook_event_name: Some("Stop".to_owned()),
        ..Default::default()
    };
    let val = input.to_value();
    let id = get_delivery_identity(&val);
    let Ok(first) = invoke_delivery_claim(&claim_path, &id, sha, -1, false) else {
        panic!("first delivery claim failed");
    };
    assert!(first.admitted);
    let Ok(second) = invoke_delivery_claim(&claim_path, &id, sha, -1, false) else {
        panic!("second delivery claim failed");
    };
    assert!(!second.admitted);

    let cfg = HashMap::new();
    let runner_gate = invoke_runner_left_running_gate(
        &input,
        &project_dir.to_string_lossy(),
        sha,
        &state_dir,
        &cfg,
        "Stop",
        Some(ClientId::Claude),
    );
    assert!(runner_gate.is_none());
}

#[test]
fn validates_external_blocker_classifications_and_lengths() {
    assert!(validate_external_blocker_args("invalid", "long enough reason").is_err());
    assert!(validate_external_blocker_args("github-outage", "too short").is_err());
    assert!(validate_external_blocker_args("other-external", "under thirty characters").is_err());
    assert!(
        validate_external_blocker_args(
            "other-external",
            "Verified upstream GitHub status page incident 2026-12-17"
        )
        .is_ok()
    );
    assert_eq!(
        get_runner_repository_slug_for_root(r"G:\Projects\Numera Hook Maker\"),
        "numera-hook-maker"
    );
}

#[test]
fn execute_is_silent_for_non_stop_and_non_git_dir() {
    let Ok(tmp) = TempDir::new() else {
        panic!("temp dir creation failed");
    };
    let non_stop = HookInput {
        hook_event_name: Some("PreToolUse".to_owned()),
        cwd: Some(tmp.path().to_string_lossy().into_owned()),
        ..Default::default()
    };
    let out1 = execute(&non_stop, Some(ClientId::Claude));
    assert_eq!(out1.kind, HookResultKind::Silent);

    let non_git_stop = HookInput {
        hook_event_name: Some("Stop".to_owned()),
        cwd: Some(tmp.path().to_string_lossy().into_owned()),
        ..Default::default()
    };
    let out2 = execute(&non_git_stop, Some(ClientId::Claude));
    assert_eq!(out2.kind, HookResultKind::Silent);
}
