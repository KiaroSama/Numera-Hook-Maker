use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde_json::json;
use tempfile::TempDir;

use super::{
    eval_windows_runner_procs, get_ci_runner_retirement_advice, get_live_project_runner,
    get_runner_left_running_text, get_runner_repository_slug_for_root,
    invoke_runner_left_running_gate, normalize_windows_runner_path, test_ci_runner_local_config,
    test_ci_runner_physical_path,
};
use crate::ci_status_check::api::CiRuntimeCtx;
use nhm_protocol::client::{ClientId, HookInput};

const REPO: &str = "Acme/Fixture";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

fn make_ctx(dir: &TempDir) -> CiRuntimeCtx {
    let input = HookInput::from_value(json!({"session_id": "sess-run"})).unwrap();
    CiRuntimeCtx::new(30, &dir.path().to_string_lossy(), "repo", REPO, &input)
}

#[test]
fn runner_path_normalization_slug_and_config_validation() {
    assert_eq!(
        normalize_windows_runner_path(r#"  "G:\repo\.ci-runner-win\bin\RunnerService.exe"  "#),
        "G:/repo/.ci-runner-win/bin/RunnerService.exe"
    );
    assert_eq!(
        get_runner_repository_slug_for_root("/srv/projects/My App (2026)///"),
        "my-app-2026"
    );
    assert_eq!(
        get_runner_repository_slug_for_root(r"G:\Code\Alpha_Beta.rs\"),
        "alpha_beta.rs"
    );

    let cfg = json!({
        "agentName": "win-01",
        "agentId": 7,
        "gitHubUrl": "https://github.com/Acme/Fixture",
        "workFolder": "_work"
    });
    assert!(test_ci_runner_local_config(
        &cfg,
        REPO,
        "actions.runner.Acme-Fixture.win-01"
    ));
    assert!(!test_ci_runner_local_config(
        &cfg,
        REPO,
        "actions.runner.Acme-Fixture.wrong"
    ));
    assert!(!test_ci_runner_local_config(
        &json!({"agentName": "bad name", "agentId": 7, "gitHubUrl": "https://github.com/Acme/Fixture", "workFolder": "_work"}),
        REPO,
        "actions.runner.Acme-Fixture.bad name"
    ));
    assert!(!test_ci_runner_local_config(
        &json!({"agentName": "win-01", "agentId": 0, "gitHubUrl": "https://github.com/Acme/Fixture", "workFolder": "_work"}),
        REPO,
        "actions.runner.Acme-Fixture.win-01"
    ));
}

#[test]
fn physical_path_rejects_type_mismatch_and_missing_paths() {
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("runner.cfg");
    let sub = dir.path().join("_work");
    fs::write(&file, "{}").unwrap();
    fs::create_dir_all(&sub).unwrap();

    assert!(test_ci_runner_physical_path(&file, true));
    assert!(!test_ci_runner_physical_path(&file, false));
    assert!(test_ci_runner_physical_path(&sub, false));
    assert!(!test_ci_runner_physical_path(&sub, true));
    assert!(!test_ci_runner_physical_path(
        &dir.path().join("missing"),
        true
    ));

    #[cfg(unix)]
    {
        let link = dir.path().join("link.cfg");
        if std::os::unix::fs::symlink(&file, &link).is_ok() {
            assert!(!test_ci_runner_physical_path(&link, true));
        }
    }
}

#[test]
fn eval_windows_runner_procs_handles_idle_busy_and_escaping() {
    let folder = Path::new(r"G:\repo [1]\.ci-runner-win");
    let idle = eval_windows_runner_procs(
        folder,
        &[
            (
                20,
                "Runner.Listener".to_owned(),
                r"G:\repo [1]\.ci-runner-win\bin\Runner.Listener.exe".to_owned(),
            ),
            (
                10,
                "Runner.Service".to_owned(),
                r"g:\repo [1]\.ci-runner-win\bin\RunnerService.exe".to_owned(),
            ),
            (
                30,
                "Runner.Listener".to_owned(),
                r"G:\other\.ci-runner-win\bin\Runner.Listener.exe".to_owned(),
            ),
        ],
    );
    assert!(idle.checked);
    assert_eq!(idle.pids, vec![10, 20]);
    assert!(idle.stop.contains("`[1`]"));

    let busy = eval_windows_runner_procs(
        folder,
        &[
            (
                10,
                "Runner.Listener".to_owned(),
                r"G:\repo [1]\.ci-runner-win\bin\Runner.Listener.exe".to_owned(),
            ),
            (
                11,
                "Runner.Worker".to_owned(),
                r"G:\repo [1]\.ci-runner-win\bin\Runner.Worker.exe".to_owned(),
            ),
        ],
    );
    assert!(busy.checked);
    assert!(busy.pids.is_empty());
    assert!(busy.stop.is_empty());

    let dir = TempDir::new().unwrap();
    let root = dir.path().to_string_lossy().into_owned();
    let live = get_live_project_runner(&root);
    assert!(!live.checked);
    assert!(get_runner_left_running_text(&root).is_empty());
    let input = HookInput::from_value(json!({"session_id": "sess-run"})).unwrap();
    assert!(
        invoke_runner_left_running_gate(
            &input,
            &root,
            SHA,
            dir.path(),
            &HashMap::new(),
            "Stop",
            Some(ClientId::Claude)
        )
        .is_none()
    );
}

#[test]
fn retirement_advice_returns_empty_on_unproven_missing_or_empty_inventory() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().to_string_lossy().into_owned();
    let prov = json!({"sha": SHA, "repository": REPO});

    let mut c = make_ctx(&dir);
    assert!(
        get_ci_runner_retirement_advice(&mut c, &root, REPO, SHA, "main", Some(&prov), false)
            .is_empty()
    );
    assert!(
        get_ci_runner_retirement_advice(&mut c, &root, REPO, "other", "main", Some(&prov), true)
            .is_empty()
    );
    assert!(
        get_ci_runner_retirement_advice(
            &mut c,
            &root,
            "other/repo",
            SHA,
            "main",
            Some(&prov),
            true
        )
        .is_empty()
    );

    c.api_cache.insert(
        format!("repos/{REPO}/actions/runners?per_page=100"),
        json!({"total_count": 0, "runners": []}),
    );
    assert!(
        get_ci_runner_retirement_advice(&mut c, &root, REPO, SHA, "main", Some(&prov), true)
            .is_empty()
    );
}
