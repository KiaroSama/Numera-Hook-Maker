use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_core::clock::{Duration, Utc};
use serde_json::json;
use tempfile::TempDir;

use super::{invoke_ci_wait_command, report_external_blocker, validate_external_blocker_args};
use crate::ci_status_check::blocker::ALLOWED_CLASSIFICATIONS;
use crate::ci_status_check::wait_state::get_ci_wait_path;

fn git(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn setup_pushed_repo(dir: &TempDir) -> (std::path::PathBuf, String) {
    let origin = dir.path().join("origin.git");
    let work = dir.path().join("work");
    fs::create_dir_all(&origin).unwrap();
    fs::create_dir_all(&work).unwrap();
    git(&origin, &["init", "--bare", "-b", "main"]);
    git(&work, &["init", "-b", "main"]);
    git(
        &work,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/Acme/Fixture.git",
        ],
    );
    fs::write(work.join("README.md"), "hello\n").unwrap();
    git(&work, &["add", "README.md"]);
    git(
        &work,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-m",
            "init",
        ],
    );
    let sha = git(&work, &["rev-parse", "HEAD"]);
    git(&work, &["update-ref", "refs/remotes/origin/main", &sha]);
    git(&work, &["config", "branch.main.remote", "origin"]);
    git(&work, &["config", "branch.main.merge", "refs/heads/main"]);
    (work, sha)
}

#[test]
fn validate_external_blocker_args_checks_all_classifications_and_normalizes_newlines() {
    for cls in ALLOWED_CLASSIFICATIONS {
        let reason = if *cls == "other-external" {
            "line one\r\nline two with enough verified details"
        } else {
            "short ok\nreason"
        };
        let normalized = validate_external_blocker_args(cls, reason).unwrap();
        assert!(!normalized.contains('\r') && !normalized.contains('\n'));
    }
    assert!(validate_external_blocker_args("", "valid evidence text").is_err());
    assert!(validate_external_blocker_args("code-failure", "valid evidence text").is_err());
    assert!(validate_external_blocker_args("github-outage", "   tiny  ").is_err());
    assert!(
        validate_external_blocker_args("other-external", "twenty nine chars only!!12345").is_err()
    );
    assert_eq!(
        validate_external_blocker_args("  github-outage  ", "  status page outage  ").unwrap(),
        "status page outage"
    );
}

#[test]
fn invoke_ci_wait_command_rejects_unpushed_mismatch_and_already_claimed_receipt() {
    let dir = TempDir::new().unwrap();
    let state = dir.path().join("state");
    let policy = dir.path().join("policy.json");

    let err = invoke_ci_wait_command(
        &dir.path().to_string_lossy(),
        "0123456789abcdef0123456789abcdef01234567",
        &state,
        &policy,
    )
    .unwrap_err();
    assert_eq!(err.0, 1);
    assert!(err.1.contains("exact pushed SHA"));

    let (work, sha) = setup_pushed_repo(&dir);
    let work_str = work.to_string_lossy().into_owned();

    let mismatch = invoke_ci_wait_command(&work_str, "short", &state, &policy).unwrap_err();
    assert_eq!(mismatch.0, 1);
    assert!(mismatch.1.contains("exact pushed SHA"));

    // Pre-claim wait receipt as already finished with failure -> immediate terminal return without network.
    let wait_path = get_ci_wait_path(&state, "Acme/Fixture", &sha);
    fs::create_dir_all(&state).unwrap();
    let first = Utc::now() - Duration::from_mins(5);
    let due = first + Duration::from_mins(30);
    fs::write(
        &wait_path,
        json!({
            "schema": 1,
            "sha": sha,
            "firstUtc": first.to_rfc3339(),
            "deadlineUtc": due.to_rfc3339(),
            "outcome": "failed",
            "ownerPid": 0,
            "ownerStartedUtc": "",
            "heartbeatUtc": "",
            "continued": false,
            "reporter": "prior"
        })
        .to_string(),
    )
    .unwrap();
    let claimed = invoke_ci_wait_command(&work_str, &sha, &state, &policy).unwrap_err();
    assert_eq!(claimed.0, 3);
    assert!(claimed.1.is_empty());

    // Corrupt receipt returns exit 1 unavailable message.
    fs::write(&wait_path, "{").unwrap();
    let bad = invoke_ci_wait_command(&work_str, &sha, &state, &policy).unwrap_err();
    assert_eq!(bad.0, 1);
    assert!(bad.1.contains("unavailable"));
}

#[test]
fn report_external_blocker_rejects_bad_args_and_non_git_dirs() {
    let dir = TempDir::new().unwrap();
    let state = dir.path().join("state");
    let policy = dir.path().join("policy.json");

    let bad_cls = report_external_blocker(
        &dir.path().to_string_lossy(),
        "unknown",
        "enough text here",
        &state,
        &policy,
    )
    .unwrap_err();
    assert!(bad_cls.contains("ineligible"));

    let non_git = report_external_blocker(
        &dir.path().to_string_lossy(),
        "github-outage",
        "Verified upstream GitHub incident",
        &state,
        &policy,
    )
    .unwrap_err();
    assert!(non_git.contains("pushed HEAD UNKNOWN"));
}
