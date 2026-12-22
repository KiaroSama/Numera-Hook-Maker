use std::{fs, path::Path, process::Command};

use nhm_core::clock::{Duration, Utc};
use nhm_core::{git_meta::RepositoryStateEvidence, hash::short_hash};
use nhm_hooks::test_completion_check::{
    ci_evidence::{
        get_observation_matching_field, get_unresolved_observation_lines,
        resolve_failed_run_verdict, test_ci_cleared_failure,
    },
    evidence::get_result_incident_key,
    ledger::CompletionLedger,
};
use serde_json::json;
use tempfile::tempdir;

fn git(root: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

#[test]
fn fresh_ci_evidence_follows_the_clean_commit_and_times_of_the_recorded_failure() {
    let repo = tempdir().unwrap();
    let state = tempdir().unwrap();
    let root = repo.path().to_str().unwrap();
    let slug = "Acme/Fixture";
    let now = Utc::now();
    let ended = now - Duration::from_mins(5);
    assert_eq!(
        test_ci_cleared_failure(root, None, state.path()).unwrap_err(),
        "no failure end time"
    );
    git(repo.path(), &["init", "-b", "main"]);
    git(
        repo.path(),
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/Acme/Fixture.git",
        ],
    );
    git(
        repo.path(),
        &[
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=.git/no-hooks",
            "commit",
            "--allow-empty",
            "-m",
            "fixture",
        ],
    );
    let sha = git(repo.path(), &["rev-parse", "HEAD"]);
    assert_eq!(
        test_ci_cleared_failure(root, Some(ended), state.path()).unwrap_err(),
        "no CI observation"
    );
    let key = short_hash(&format!("{}|{}", root.to_lowercase(), slug.to_lowercase()));
    let file = state.path().join(format!("CiStatusCheck-{key}.txt"));
    let observed = (now - Duration::from_secs(30)).to_rfc3339();
    let finished = (now - Duration::from_secs(45)).to_rfc3339();
    let fp = "e".repeat(64);
    let doc = json!({
        "schema":1,"repository":slug,"sha":sha,"outcome":"ci-green",
        "workloadFingerprint":fp,"sourceFingerprint":fp,"observedUtc":observed,
        "completedUtc":finished,"circleCiCompletedUtc":finished,
        "runs":[{"id":"11","attempt":"1","workflowId":"22","path":".github/workflows/ci.yml",
          "event":"push","branch":"main","completedUtc":observed}]
    });
    fs::write(
        file,
        format!("{sha}\nverified\n{observed}\nci-green\n{doc}\n"),
    )
    .unwrap();
    assert_eq!(
        test_ci_cleared_failure(root, Some(ended), state.path()).unwrap(),
        sha
    );
    assert!(
        test_ci_cleared_failure(root, Some(now), state.path())
            .unwrap_err()
            .contains("predates")
    );
    let negative = json!({"overall":"failed","runId":"fixture-1","exitCode":1,
        "commandFingerprint":"cargo-test","endedUtc":ended.to_rfc3339()});
    let mut ledger = CompletionLedger::load(state.path(), root, "fixture", 1);
    let disabled =
        resolve_failed_run_verdict(&negative, "", "", root, false, "local-only", &mut ledger);
    assert!(disabled.blocking);
    assert!(disabled.lines[0].contains("local-only"));
    let verdict = resolve_failed_run_verdict(&negative, "", "", root, true, "", &mut ledger);
    assert!(!verdict.blocking);
    assert!(verdict.lines[0].contains(&sha[..7]));
    assert!(ledger.test_incident_resolved(&get_result_incident_key(&negative, "")));
    fs::write(repo.path().join("uncommitted.txt"), "not part of hosted CI").unwrap();
    assert_eq!(
        test_ci_cleared_failure(root, Some(ended), state.path()).unwrap_err(),
        "dirty tree: CI cannot verify"
    );
    let dirty = resolve_failed_run_verdict(
        &negative,
        "",
        "build reached tests",
        root,
        true,
        "",
        &mut ledger,
    );
    assert!(dirty.blocking);
    assert!(
        dirty
            .lines
            .iter()
            .any(|line| line.contains("build reached tests"))
    );
}

#[test]
fn unresolved_diagnostic_distinguishes_stale_unavailable_and_missing_evidence() {
    let obs = json!({"commandFingerprint":"test","projectFingerprint":"tree","observedUtc":"2026-01-03T11:00:00Z",
                    "runId":"bound","runIdControlled":true,"guarded":false});
    let result = json!({"commandFingerprint":"test","projectFingerprint":"tree","startedUtc":"2026-01-03T11:00:01Z",
                        "endedUtc":"2026-01-03T11:00:20Z","runId":"bound","overall":"ok"});
    for (field, invalid, expected) in [
        ("commandFingerprint", "", "commandFingerprint:missing"),
        ("projectFingerprint", "", "projectFingerprint:missing"),
        ("commandFingerprint", "other", "commandFingerprint:mismatch"),
        ("projectFingerprint", "other", "projectFingerprint:mismatch"),
        ("startedUtc", "invalid", "startedUtc:invalid"),
        ("endedUtc", "invalid", "endedUtc:invalid"),
        (
            "startedUtc",
            "2026-01-03T10:59:00Z",
            "startedUtc:beforeObservation",
        ),
        ("endedUtc", "2026-01-03T10:59:00Z", "endedUtc:beforeStart"),
        ("runId", "other", "runId:mismatch"),
    ] {
        let mut bad = result.clone();
        bad[field] = json!(invalid);
        assert_eq!(
            get_observation_matching_field(Some(&obs), Some(&bad), "tree"),
            expected
        );
    }
    assert_eq!(
        get_observation_matching_field(Some(&obs), Some(&result), "other"),
        "repositoryStateFingerprint:mismatch"
    );
    let mut state = RepositoryStateEvidence {
        project_key: "fixture".into(),
        repository_state_fingerprint: "tree".into(),
        state: "available".into(),
        binding_fingerprint: "tree".into(),
        diagnosis: String::new(),
        repository_root: "fixture".into(),
        git_environment: Default::default(),
    };
    let stale =
        get_unresolved_observation_lines(Some(&obs), Some(&result), &state, false, "fixture", 5)
            .join("\n");
    assert!(stale.contains("STALE >5min"));
    assert!(stale.contains("UNGUARDED"));
    assert!(stale.contains("CURRENT needs same scope"));
    let missing =
        get_unresolved_observation_lines(Some(&obs), None, &state, false, "fixture", 5).join("\n");
    assert!(missing.contains("exact observation lacks guarded result"));
    assert!(missing.contains("resultDocument:missing"));
    state.state = "unavailable".into();
    state.diagnosis = "fixture access unavailable".into();
    let unavailable =
        get_unresolved_observation_lines(Some(&obs), Some(&result), &state, true, "fixture", 5)
            .join("\n");
    assert!(unavailable.contains("repositoryStateFingerprint:unavailable"));
    assert!(unavailable.contains("fixture access unavailable"));
}
