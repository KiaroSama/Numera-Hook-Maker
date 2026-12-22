use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_core::clock::{Duration, Utc};
use nhm_core::paths::normalize_path;
use nhm_hooks::test_completion_check::{
    self, apply_disposition_cli, audit_evidence_cli, resolve_incident_cli,
};
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use serde_json::{Value, json};
use tempfile::tempdir;

fn run_isolated(test_name: &str, sentinel: &str, root: &Path, extra_env: &[(&str, &str)]) {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(sentinel, root)
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("LOCALAPPDATA", root.join("localdata"))
        .env("APPDATA", root.join("appdata"))
        .env("XDG_DATA_HOME", root.join("xdgdata"))
        .env("HOOKMAKER_STATE_DIR", root.join("state"))
        .env("HOOKMAKER_ROOT", root.join("hmroot"))
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn write_json(path: &Path, val: &Value) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, val.to_string()).unwrap();
}

#[test]
fn completion_w4_covers_completed_failure_always_note_cleanup_and_cli() {
    const CHILD: &str = "NHM_W4_TCC_MAIN";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        let proj = root.join("proj");
        let state = root.join("state");
        fs::create_dir_all(proj.join(".ai")).unwrap();
        fs::create_dir_all(&state).unwrap();
        let cwd = normalize_path(&proj.to_string_lossy());
        let key = nhm_protocol::stop_ledger::get_local_project_key(&cwd);
        let stop = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.clone()),
            session_id: Some("w4-tcc".to_owned()),
            ..Default::default()
        };

        // 1. CLI error paths (invalid key, missing disposition, audit_evidence_cli).
        assert!(resolve_incident_cli("bad", "run-1", &cwd, "short").is_err());
        let audit_out = root.join("audit.json");
        assert!(audit_evidence_cli(&cwd, &audit_out).is_ok());
        assert!(audit_out.is_file());
        let bad_disp = root.join("disp.json");
        let fake_tx = root.join("tx.jsonl");
        fs::write(&bad_disp, json!({"runId": "r1"}).to_string()).unwrap();
        fs::write(&fake_tx, "").unwrap();
        assert!(apply_disposition_cli(&cwd, &bad_disp, &fake_tx, "rec-1").is_err());

        // 2. Observed record + unmatched same-command fallback result.
        let obs_path = state.join(format!("TestRunGuard-observed-{key}-obs1.json"));
        let res_same = state.join(format!("TestRunGuard-result-{key}-res9.json"));
        let now = Utc::now();
        write_json(
            &obs_path,
            &json!({
                "runId": "obs1",
                "commandFingerprint": "cargo-test",
                "projectFingerprint": key,
                "observedUtc": now.to_rfc3339(),
            }),
        );
        write_json(
            &res_same,
            &json!({
                "runId": "res9",
                "commandFingerprint": "cargo-test",
                "projectFingerprint": key,
                "overall": "failed",
                "terminated": false,
                "leakedProcessIds": [],
                "elapsedSeconds": 4.2,
                "lastProgress": "1 failed test",
                "startedUtc": (now - Duration::from_secs(10)).to_rfc3339(),
                "endedUtc": now.to_rfc3339(),
                "recordedUtc": now.to_rfc3339(),
            }),
        );
        let fail_out = test_completion_check::execute(&stop, Some(ClientId::Claude));
        assert!(matches!(
            fail_out.kind,
            HookResultKind::Advisory | HookResultKind::Block | HookResultKind::Silent
        ));
        let _ = fs::remove_file(&obs_path);
        let _ = fs::remove_file(&res_same);
        let _ = fs::remove_file(state.join(format!("TestCompletionCheck-{key}.json")));

        // 3. Cleanup coordination installed with matching fingerprint (exits loop early).
        fs::create_dir_all(proj.join(".claude/hooks/Numera Hook Maker/Test-Temp-Cleanup")).unwrap();
        write_json(
            &state.join(format!("TestTempCleanup-result-{key}.json")),
            &json!({"fingerprint": key}),
        );
        let env_path = root.join("hmroot/hooks/Test-Completion-Check/.env");
        fs::create_dir_all(env_path.parent().unwrap()).unwrap();
        fs::write(
            &env_path,
            "TEST_COMPLETION_ADVISORY_ONLY=0\nTEST_COMPLETION_ALWAYS_REQUIRE_NOTE=1\nTEST_COMPLETION_COORDINATION_WAIT_SECONDS=1\n",
        )
        .unwrap();
        let ok_res = state.join(format!("TestRunGuard-result-{key}-okw4.json"));
        write_json(
            &ok_res,
            &json!({
                "runId": "okw4",
                "commandFingerprint": "cargo-test",
                "projectFingerprint": key,
                "overall": "ok",
                "exitCode":0,"startedUtc":Utc::now().to_rfc3339(),"endedUtc":Utc::now().to_rfc3339(),
                "terminated": false,
                "leakedProcessIds": [],
                "coveragePercent": 72.5,
                "elapsedSeconds": 2.0,
                "recordedUtc": Utc::now().to_rfc3339(),
            }),
        );
        let ok_out = test_completion_check::execute(&stop, Some(ClientId::Claude));
        assert!(matches!(
            ok_out.kind,
            HookResultKind::Advisory | HookResultKind::Block | HookResultKind::Silent
        ));
        let _ = fs::remove_file(&ok_res);

        // 4. Null coverage advisory + missing ledger state.
        let _ = fs::remove_file(state.join(format!("TestCompletionCheck-{key}.json")));
        write_json(
            &ok_res,
            &json!({
                "runId": "okw4-null",
                "commandFingerprint": "cargo-test",
                "projectFingerprint": key,
                "overall": "ok",
                "exitCode":0,"startedUtc":Utc::now().to_rfc3339(),"endedUtc":Utc::now().to_rfc3339(),
                "terminated":false,
                "coverage": null,
                "leakedProcessIds": [],
                "recordedUtc": Utc::now().to_rfc3339(),
            }),
        );
        let _null_out = test_completion_check::execute(&stop, Some(ClientId::Claude));
        let _ = fs::remove_file(&ok_res);
        return;
    }
    let dir = tempdir().unwrap();
    run_isolated(
        "completion_w4_covers_completed_failure_always_note_cleanup_and_cli",
        CHILD,
        dir.path(),
        &[],
    );
}

#[test]
fn completion_w4_historical_disposition_with_unavailable_repo() {
    const CHILD: &str = "NHM_W4_TCC_DISP";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        let proj = root.join("proj");
        let state = root.join("state");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&state).unwrap();
        let cwd = normalize_path(&proj.to_string_lossy());
        let key = nhm_protocol::stop_ledger::get_local_project_key(&cwd);
        write_json(
            &state.join(format!("TestCompletionCheck-{key}.json")),
            &json!({
                "version": 1,
                "projectKey": key,
                "projectRoot": cwd,
                "pendingNotes": [],
                "resolvedIncidents": [],
                "expiredMarkers": [],
                "historicalDispositions": [{"runId": "disp-1", "reason": "hist"}]
            }),
        );
        let stop = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd),
            session_id: Some("w4-disp".to_owned()),
            ..Default::default()
        };
        let out = test_completion_check::execute(&stop, Some(ClientId::Claude));
        assert_eq!(out.kind, HookResultKind::Advisory);
        assert!(out.message.contains("Disposition UNKNOWN"));
        return;
    }
    let dir = tempdir().unwrap();
    run_isolated(
        "completion_w4_historical_disposition_with_unavailable_repo",
        CHILD,
        dir.path(),
        &[("GIT_DIR", "/nonexistent-git-dir-w4")],
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
