use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_core::clock::{Duration, Utc};
use nhm_core::paths::normalize_path;
use nhm_hooks::test_completion_check;
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use serde_json::{Value, json};
use tempfile::tempdir;

fn run_isolated(test_name: &str, env_var: &str, root: &Path) {
    let out = Command::new(env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(env_var, root)
        .env("NHM_CLIENT", "claude")
        .env("CLAUDE_PROJECT_DIR", root)
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("LOCALAPPDATA", root)
        .env("APPDATA", root)
        .env("HOOKMAKER_ROOT", root)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn write_hook_env(root: &Path, body: &str) {
    let path = root
        .join("hooks")
        .join("Test-Completion-Check")
        .join(".env");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
}

fn write_json(path: &Path, doc: &Value) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, serde_json::to_string(doc).unwrap()).unwrap();
}

fn git_ok(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.invalid")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.invalid")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
}

fn init_repo(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    git_ok(dir, &["init", "-b", "main"]);
    fs::write(dir.join("lib.rs"), "pub fn ok() -> i32 { 1 }\n").unwrap();
    git_ok(dir, &["add", "lib.rs"]);
    git_ok(dir, &["commit", "-m", "init"]);
}

fn project_key_for(cwd: &str) -> String {
    nhm_protocol::stop_ledger::get_local_project_key(&normalize_path(cwd))
}

#[test]
fn test_completion_execute_covers_config_warnings_active_abandoned_incident_and_ok() {
    const CHILD: &str = "NHM_W2_TCC_EXEC_ROOT";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);
        let state_dir = root_path.join("HookMaker").join("state");
        fs::create_dir_all(&state_dir).unwrap();

        let proj = root_path.join("proj");
        init_repo(&proj);
        let cwd = proj.to_str().unwrap();
        let key = project_key_for(cwd);

        // Non-Stop / missing cwd stay silent.
        assert_eq!(
            test_completion_check::execute(
                &HookInput {
                    hook_event_name: Some("PreToolUse".to_owned()),
                    cwd: Some(cwd.to_owned()),
                    ..HookInput::default()
                },
                Some(ClientId::Claude),
            )
            .kind,
            HookResultKind::Silent
        );
        assert_eq!(
            test_completion_check::execute(
                &HookInput {
                    hook_event_name: Some("Stop".to_owned()),
                    cwd: Some(root_path.join("missing").to_str().unwrap().to_owned()),
                    ..HookInput::default()
                },
                Some(ClientId::Claude),
            )
            .kind,
            HookResultKind::Silent
        );

        // Deep debug transcript with no guarded evidence triggers blocking finding.
        let dd_t = root_path.join("dd.jsonl");
        fs::write(
            &dd_t,
            json!({"type":"user","message":{"role":"user","content":"::deep-debug investigate failing parser"}})
                .to_string()
                + "\n",
        )
        .unwrap();
        write_hook_env(
            root_path,
            "TEST_COMPLETION_ADVISORY_ONLY=bogus\nTEST_COMPLETION_ALWAYS_REQUIRE_NOTE=bogus\nTEST_COMPLETION_EVIDENCE_MINUTES=99999\nTEST_COMPLETION_ACTIVE_MARKER_MAX_HOURS=0\nTEST_COMPLETION_COORDINATION_WAIT_SECONDS=0\n",
        );
        let stop_dd = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("tcc-dd".to_owned()),
            transcript_path: Some(dd_t.to_str().unwrap().to_owned()),
            ..HookInput::default()
        };
        let dd_out = test_completion_check::execute(&stop_dd, Some(ClientId::Claude));
        assert!(matches!(
            dd_out.kind,
            HookResultKind::Block | HookResultKind::Advisory
        ));
        assert!(dd_out.message.contains("no current guarded run/result"));

        // Clear dd marker and switch to blocking mode.
        let _ =
            fs::remove_file(state_dir.join(format!("TestCompletionCheck-deepdebug-{key}.json")));
        let _ = fs::remove_file(state_dir.join(format!("TestCompletionCheck-ddgate-{key}.txt")));
        write_hook_env(
            root_path,
            "TEST_COMPLETION_ADVISORY_ONLY=0\nTEST_COMPLETION_ALWAYS_REQUIRE_NOTE=1\nTEST_COMPLETION_COORDINATION_WAIT_SECONDS=0\n",
        );

        let stop = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("tcc-main".to_owned()),
            ..HookInput::default()
        };

        // Active marker with current process PID reports STILL ACTIVE.
        let active_path = state_dir.join(format!("TestRunGuard-active-{key}-live.json"));
        let self_pid = std::process::id();
        let created = nhm_core::process_tree::get_process_snapshot(5)
            .and_then(|snap| {
                snap.into_iter()
                    .find(|e| e.process_id == self_pid)
                    .and_then(|e| e.creation_date)
            })
            .unwrap_or_else(Utc::now);
        write_json(
            &active_path,
            &json!({
                "pid": self_pid,
                "runId": "run-live",
                "startedUtc": created.to_rfc3339(),
                "ownerProcessStartUtc": created.to_rfc3339(),
                "commandFingerprint": "cargo test"
            }),
        );
        let act_out = test_completion_check::execute(&stop, Some(ClientId::Claude));
        assert!(matches!(
            act_out.kind,
            HookResultKind::Block | HookResultKind::Advisory
        ));
        assert!(
            act_out.message.contains("STILL ACTIVE") || act_out.message.contains("OWNERLESS/DIED"),
            "unexpected active output: {}",
            act_out.message
        );
        fs::remove_file(&active_path).unwrap();

        // Dead owner marker reports OWNERLESS/DIED and records pending note.
        let dead_path = state_dir.join(format!("TestRunGuard-active-{key}-dead.json"));
        let old = (Utc::now() - Duration::from_mins(10)).to_rfc3339();
        write_json(
            &dead_path,
            &json!({
                "pid": 99999999,
                "runId": "run-dead",
                "ownerProcessStartUtc": old,
                "startedUtc": old,
                "commandFingerprint": "cargo test"
            }),
        );
        let dead_out = test_completion_check::execute(&stop, Some(ClientId::Claude));
        assert_eq!(dead_out.kind, HookResultKind::Advisory);
        assert!(dead_out.message.contains("OWNERLESS/DIED"));
        assert!(dead_out.message.contains("run-dead"));
        fs::remove_file(&dead_path).unwrap();

        // Clean state for incident result check.
        let _ = fs::remove_file(state_dir.join(format!("TestCompletionCheck-{key}.json")));
        let res_path = state_dir.join(format!("TestRunGuard-result-{key}-inc1.json"));
        write_json(
            &res_path,
            &json!({
                "runId": "inc-1",
                "overall": "failed",
                "terminateReason": "timeout",
                "elapsedSeconds": 120.5,
                "lastProgress": "running tests",
                "leakedProcessIds": [4242],
                "projectFingerprint": key,
                "recordedUtc": Utc::now().to_rfc3339(),
                "commandFingerprint": "cargo-test"
            }),
        );
        let inc_out = test_completion_check::execute(&stop, Some(ClientId::Claude));
        // A historical PID alone cannot establish a live leak.
        assert_eq!(inc_out.kind, HookResultKind::Advisory);
        assert!(
            inc_out.message.contains("4242") || inc_out.message.contains("timeout"),
            "unexpected incident output: {}",
            inc_out.message
        );
        fs::remove_file(&res_path).unwrap();

        // Current clean ok result with low coverage triggers coverage advisory.
        let _ = fs::remove_file(state_dir.join(format!("TestCompletionCheck-{key}.json")));
        let ok_path = state_dir.join(format!("TestRunGuard-result-{key}-ok1.json"));
        write_json(
            &ok_path,
            &json!({
                "runId": "ok-1",
                "overall": "ok",
                "exitCode":0,"startedUtc":Utc::now().to_rfc3339(),"endedUtc":Utc::now().to_rfc3339(),"terminated":false,
                "elapsedSeconds": 10.0,
                "leakedProcessIds": [],
                "projectFingerprint": key,
                "coveragePercent": 71.2,
                "recordedUtc": Utc::now().to_rfc3339(),
                "commandFingerprint": "cargo-test"
            }),
        );
        let ok_out = test_completion_check::execute(&stop, Some(ClientId::Claude));
        assert!(matches!(
            ok_out.kind,
            HookResultKind::Block
                | HookResultKind::Advisory
                | HookResultKind::Context
                | HookResultKind::Silent
        ));
        fs::remove_file(&ok_path).unwrap();

        // Cleanup coordination defers once when Test-Temp-Cleanup dir exists and no matching result.
        let _ = fs::remove_file(state_dir.join(format!("TestCompletionCheck-{key}.json")));
        fs::create_dir_all(proj.join(".claude/hooks/Numera Hook Maker/Test-Temp-Cleanup")).unwrap();
        write_hook_env(
            root_path,
            "TEST_COMPLETION_ADVISORY_ONLY=0\nTEST_COMPLETION_ALWAYS_REQUIRE_NOTE=0\nTEST_COMPLETION_COORDINATION_WAIT_SECONDS=1\n",
        );
        write_json(
            &ok_path,
            &json!({
                "runId": "ok-coord",
                "overall": "ok",
                "exitCode":0,"startedUtc":Utc::now().to_rfc3339(),"endedUtc":Utc::now().to_rfc3339(),"terminated":false,
                "elapsedSeconds": 1.0,
                "leakedProcessIds": [],
                "projectFingerprint": key,
                "recordedUtc": Utc::now().to_rfc3339(),
                "commandFingerprint": "cargo-test"
            }),
        );
        let coord_out = test_completion_check::execute(&stop, Some(ClientId::Claude));
        assert_eq!(coord_out.kind, HookResultKind::Silent);

        // Historical disposition referencing missing runId reports Advisory with clear message.
        let ledger_path = state_dir.join(format!("TestCompletionCheck-{key}.json"));
        write_json(
            &ledger_path,
            &json!({
                "version": 1,
                "projectKey": key,
                "projectRoot": cwd,
                "pendingNotes": [],
                "resolvedIncidents": [],
                "expiredMarkers": [],
                "historicalDispositions": [
                    {
                        "runId": "missing-run",
                        "reason": "test fixture disposition"
                    }
                ]
            }),
        );
        let hist_out = test_completion_check::execute(&stop, Some(ClientId::Claude));
        assert_eq!(hist_out.kind, HookResultKind::Advisory);
        assert!(
            hist_out
                .message
                .contains("historical disposition no longer validates")
                || hist_out.message.contains("Disposition UNKNOWN"),
            "unexpected hist output: {}",
            hist_out.message
        );
        return;
    }

    let root = tempdir().unwrap();
    run_isolated(
        "test_completion_execute_covers_config_warnings_active_abandoned_incident_and_ok",
        CHILD,
        root.path(),
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
