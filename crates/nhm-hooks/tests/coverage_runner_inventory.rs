use std::path::Path;

use nhm_core::clock::{Duration, Utc};
use nhm_hooks::ci_status_check::{
    private_infra::{CircleState, get_ci_circle_observation, test_ci_sengi_job},
    runner_alive::{eval_windows_runner_procs, get_runner_repository_slug_for_root},
};
use serde_json::{Value, json};

#[test]
fn runner_snapshot_reports_only_idle_processes_in_the_project_directory() {
    let root = Path::new(r"C:\CI\O'Brien [team]\.ci-runner-win");
    let row = |pid, name: &str, path: &str| (pid, name.into(), path.into());
    let mut processes = vec![
        row(
            11,
            "Runner.Listener",
            r"c:\ci\o'brien [team]\.ci-runner-win\bin\Runner.Listener.exe",
        ),
        row(
            4,
            "Runner.Listener",
            r"C:\CI\O'Brien [team]\.ci-runner-win\second\Runner.Listener.exe",
        ),
        row(
            99,
            "Runner.Worker",
            r"C:\CI\O'Brien [team]\.ci-runner-win-other\bin\Runner.Worker.exe",
        ),
        row(1, "Runner.Listener", ""),
    ];
    let idle = eval_windows_runner_procs(root, &processes);
    assert!(idle.checked);
    assert_eq!(idle.pids, [4, 11]);
    assert!(idle.stop.contains("O''Brien `[team`]"));
    processes.push(row(
        12,
        "Runner.Worker",
        r"C:\CI\O'Brien [team]\.ci-runner-win\bin\Runner.Worker.exe",
    ));
    let busy = eval_windows_runner_procs(root, &processes);
    assert!(busy.checked);
    assert!(busy.pids.is_empty() && busy.stop.is_empty());
    assert_eq!(
        get_runner_repository_slug_for_root(r"C:\CI\--Demo   Repo_v2.0--\"),
        "demo-repo_v2.0"
    );
}

#[test]
fn reviewed_windows_receipts_distinguish_unfinished_failed_and_confirmed_work() {
    let now = Utc::now();
    let early = now - Duration::from_mins(5);
    let late = now - Duration::from_mins(2);
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let prefix = "https://app.circleci.com/pipelines/github/Acme/Fixture/";
    let binding = json!({
        "windowsContext":"windows",
        "windowsAppId":"12",
        "windowsCreatorId":"34",
        "windowsTargetPrefix":prefix
    });
    let check = json!({
        "name":"windows","app":{"id":12},"head_sha":sha,"status":"completed",
        "conclusion":"success","completed_at":early.to_rfc3339()
    });
    let status = json!({
        "context":"windows","creator":{"id":34},"target_url":format!("{prefix}7"),
        "state":"success","updated_at":late.to_rfc3339()
    });
    let observe = |checks: &[Value], statuses: &[Value]| {
        get_ci_circle_observation(&binding, checks, statuses, sha)
    };
    assert!(matches!(observe(&[], &[]), CircleState::Pending));
    assert!(
        matches!(observe(std::slice::from_ref(&check),std::slice::from_ref(&status)),
            CircleState::Success(time) if time == early)
    );
    let mut changed = check.clone();
    changed["status"] = json!("queued");
    assert!(matches!(
        observe(&[changed], std::slice::from_ref(&status)),
        CircleState::Pending
    ));
    for (field, value) in [
        ("conclusion", json!("failure")),
        ("conclusion", json!("cancelled")),
        ("completed_at", json!("invalid")),
        (
            "completed_at",
            json!((now + Duration::from_hours(24)).to_rfc3339()),
        ),
    ] {
        let mut changed = check.clone();
        let failure = value == "failure";
        changed[field] = value;
        let observed = observe(&[changed], std::slice::from_ref(&status));
        if failure {
            assert!(matches!(observed, CircleState::Failed));
        } else {
            assert!(matches!(observed, CircleState::Unverified));
        }
    }
    assert!(matches!(
        observe(&[check.clone(), check], &[status]),
        CircleState::Unverified
    ));
}

#[test]
fn reviewed_linux_runner_requires_the_exact_label_set_and_group() {
    let binding = json!({
        "linuxLabels":["self-hosted","linux","sengi"],
        "linuxRunnerGroup":"Project owned"
    });
    let mut job = json!({
        "labels":["sengi","self-hosted","linux"],
        "runner_group_name":"Project owned"
    });
    assert!(test_ci_sengi_job(&binding, &job));
    job["labels"] = json!(["sengi", "self-hosted", "sengi"]);
    assert!(!test_ci_sengi_job(&binding, &job));
    job["labels"] = json!(["sengi", "self-hosted", "linux"]);
    job["runner_group_name"] = json!("Unrelated");
    assert!(!test_ci_sengi_job(&binding, &job));
}
