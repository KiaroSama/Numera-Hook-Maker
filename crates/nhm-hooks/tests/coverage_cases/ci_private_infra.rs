use nhm_core::clock::{Duration, Utc};
use serde_json::json;
use tempfile::TempDir;

use super::{
    CircleState, emit_ci_visibility_reminder, get_ci_circle_observation, get_ci_cloud_recovery,
    get_ci_remote_tip, get_ci_repository_visibility, get_ci_visibility_reminder,
    test_ci_circle_target, test_ci_private_workload_review, test_ci_sengi_job,
};
use crate::ci_status_check::api::CiRuntimeCtx;
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};

const REPO: &str = "Acme/Fixture";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

fn make_ctx(dir: &TempDir) -> CiRuntimeCtx {
    let input = HookInput::from_value(
        json!({"session_id": "sess-priv", "cwd": dir.path().to_string_lossy()}),
    )
    .unwrap();
    CiRuntimeCtx::new(30, &dir.path().to_string_lossy(), "repo", REPO, &input)
}

#[test]
fn circle_target_and_sengi_job_and_observation_states() {
    assert!(test_ci_circle_target(
        "https://app.circleci.com/pipelines/github/Acme/App/",
        ""
    ));
    assert!(test_ci_circle_target(
        "https://app.circleci.com/pipelines/github/Acme/App/12",
        "https://app.circleci.com/pipelines/github/Acme/App/"
    ));
    assert!(!test_ci_circle_target(
        "https://app.circleci.com/pipelines/../bad/",
        ""
    ));
    assert!(!test_ci_circle_target(
        "https://evil.example/pipelines/",
        ""
    ));

    let binding = json!({
        "windowsContext": "ci/circleci: win",
        "windowsAppId": "100",
        "windowsCreatorId": "200",
        "windowsTargetPrefix": "https://app.circleci.com/pipelines/github/Acme/App/",
        "linuxWorkflow": ".github/workflows/ci.yml",
        "linuxJob": "linux-test",
        "linuxRunnerGroup": "Default",
        "linuxLabels": ["self-hosted", "sengi-ubuntu"]
    });
    assert!(test_ci_sengi_job(
        &binding,
        &json!({"labels": ["sengi-ubuntu", "self-hosted"], "runner_group_name": "Default"})
    ));
    assert!(!test_ci_sengi_job(
        &binding,
        &json!({"labels": ["self-hosted"], "runner_group_name": "Default"})
    ));

    let done = (Utc::now() - Duration::from_secs(10)).to_rfc3339();
    assert_eq!(
        get_ci_circle_observation(&binding, &[], &[], SHA),
        CircleState::Pending
    );
    let ok = get_ci_circle_observation(
        &binding,
        &[
            json!({"name": "ci/circleci: win", "head_sha": SHA, "status": "completed", "conclusion": "success", "completed_at": done, "app": {"id": 100}}),
        ],
        &[
            json!({"context": "ci/circleci: win", "state": "success", "updated_at": done, "creator": {"id": 200}, "target_url": "https://app.circleci.com/pipelines/github/Acme/App/42"}),
        ],
        SHA,
    );
    assert!(matches!(ok, CircleState::Success(_)));

    let cancelled = get_ci_circle_observation(
        &binding,
        &[
            json!({"name": "ci/circleci: win", "head_sha": SHA, "status": "completed", "conclusion": "cancelled", "completed_at": done, "app": {"id": 100}}),
        ],
        &[],
        SHA,
    );
    assert_eq!(cancelled, CircleState::Unverified);

    let failed = get_ci_circle_observation(
        &binding,
        &[
            json!({"name": "ci/circleci: win", "head_sha": SHA, "status": "completed", "conclusion": "failure", "completed_at": done, "app": {"id": 100}}),
        ],
        &[],
        SHA,
    );
    assert_eq!(failed, CircleState::Failed);

    let wfs = vec![
        json!({"path": ".github/workflows/ci.yml", "branch": "main", "event": "push", "jobs": [{"name": "linux-test"}]}),
        json!({"path": ".github/workflows/gitleaks.yml", "branch": "main", "event": "push", "jobs": [{"name": "Gitleaks secret scan"}]}),
    ];
    assert!(test_ci_private_workload_review(&binding, &wfs, "main"));
    let mut bad_ctx = binding;
    bad_ctx["windowsContext"] = json!("gitleaks");
    assert!(!test_ci_private_workload_review(&bad_ctx, &wfs, "main"));
}

#[test]
fn remote_tip_visibility_recovery_and_visibility_reminder_dedupe() {
    let dir = TempDir::new().unwrap();
    let mut c = make_ctx(&dir);
    assert!(get_ci_remote_tip(&mut c, "bad slug", "main", false).is_empty());
    assert!(get_ci_remote_tip(&mut c, REPO, "a/../b", false).is_empty());
    c.api_cache.insert(
        format!("repos/{REPO}/branches/main"),
        json!({"commit": {"sha": SHA}}),
    );
    assert_eq!(get_ci_remote_tip(&mut c, REPO, "main", false), SHA);

    assert_eq!(get_ci_repository_visibility(&mut c, "bad"), "unknown");
    c.api_cache.insert(
        format!("repos/{REPO}"),
        json!({"full_name": REPO, "private": true, "visibility": "private"}),
    );
    assert_eq!(get_ci_repository_visibility(&mut c, REPO), "private");
    assert!(get_ci_cloud_recovery(&mut c, REPO).contains("sengi.run"));

    assert!(get_ci_visibility_reminder(SHA).contains(SHA));
    let input = HookInput::from_value(json!({
        "session_id": "sess-vis",
        "cwd": dir.path().to_string_lossy()
    }))
    .unwrap();
    let state = dir.path().to_string_lossy().into_owned();
    let first =
        emit_ci_visibility_reminder(&input, SHA, &state, "Stop", Some(ClientId::Claude)).unwrap();
    assert_eq!(first.kind, HookResultKind::Advisory);
    assert!(
        emit_ci_visibility_reminder(&input, SHA, &state, "Stop", Some(ClientId::Claude)).is_none()
    );
}
