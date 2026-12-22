use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use nhm_core::guarded_identity::state_path;
use nhm_core::paths::normalize_path;
use nhm_hooks::test_completion_check::evidence::{
    get_active_marker_state, get_completion_state_entries_for_project,
};
use nhm_protocol::stop_ledger::get_local_project_key;
use serde_json::{Value, json};

struct Fixture {
    _root: tempfile::TempDir,
    local_data: PathBuf,
    project: PathBuf,
    state: PathBuf,
}

impl Fixture {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let local_data = root.path().join("data");
        let project = root.path().join("پروژه spaced");
        let state = local_data.join("HookMaker").join("state");
        fs::create_dir_all(&project).unwrap();
        fs::create_dir_all(&local_data).unwrap();
        Self {
            _root: root,
            local_data,
            project,
            state,
        }
    }

    fn cli(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_numera-hook-maker"));
        command
            .current_dir(&self.project)
            .env_remove("HOOKMAKER_STATE_DIR")
            .env("LOCALAPPDATA", &self.local_data)
            .env("HOME", self._root.path())
            .env("USERPROFILE", self._root.path())
            .env("GIT_CEILING_DIRECTORIES", self._root.path())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        command
    }

    fn start(
        &self,
        run_id: &str,
        executable: &str,
        arguments: &[&str],
        timeout: &str,
        export: Option<&Path>,
    ) -> Child {
        let mut cli = self.cli();
        cli.args([
            "run-tests-guarded",
            "--file-path",
            executable,
            "--arguments-json",
            &json!(arguments).to_string(),
            "--timeout-seconds",
            timeout,
            "--run-id",
            run_id,
        ]);
        if let Some(path) = export {
            cli.arg("--result-path").arg(path);
        }
        cli.spawn().unwrap()
    }

    fn key(&self) -> String {
        get_local_project_key(&normalize_path(&self.project.to_string_lossy()))
    }

    fn entries(&self, kind: &str) -> Vec<nhm_hooks::test_completion_check::evidence::StateEntry> {
        let mut malformed = Vec::new();
        let entries = get_completion_state_entries_for_project(
            &self.state,
            &self.key(),
            kind,
            Some(&self.project.to_string_lossy()),
            &mut malformed,
        );
        assert!(malformed.is_empty(), "{malformed:?}");
        entries
    }
}

fn wait_for_active(fixture: &Fixture, run_id: &str) -> Value {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        if let Some(entry) = fixture
            .entries("active")
            .into_iter()
            .find(|entry| entry.doc["runId"] == run_id)
        {
            let snapshot = nhm_core::process_tree::get_process_snapshot(3).unwrap();
            let active = get_active_marker_state(&entry.doc, &entry.path, 12, &[], Some(&snapshot));
            assert_eq!(active.state, "live", "{}", active.detail);
            return entry.doc;
        }
        assert!(
            Instant::now() < deadline,
            "active marker did not become visible"
        );
        thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn cli_default_state_is_visible_to_completion_reader_and_export_preserves_canonical_receipt() {
    let fixture = Fixture::new();
    let exe = std::env::current_exe().unwrap();
    let executable = exe.to_str().unwrap();
    let args = &[
        "--exact",
        "fixture_print_progress",
        "--ignored",
        "--nocapture",
    ];
    let run = "live-run:1";
    let child = fixture.start(run, executable, args, "10", None);
    let marker = wait_for_active(&fixture, run);
    assert_eq!(marker["ownerPid"].as_u64(), Some(u64::from(child.id())));
    assert!(fixture.entries("result").is_empty());
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(fixture.entries("active").is_empty());
    let entries = fixture.entries("result");
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].doc["runId"], run);
    assert_eq!(entries[0].doc["overall"], "ok");
    assert_eq!(entries[0].doc["lastProgress"], "fixture-done");

    let exported = fixture._root.path().join("custom receipt.json");
    let next = fixture
        .start("live-run1", executable, args, "10", Some(&exported))
        .wait_with_output()
        .unwrap();
    assert!(
        next.status.success(),
        "{}",
        String::from_utf8_lossy(&next.stderr)
    );
    let entries = fixture.entries("result");
    assert_eq!(entries.len(), 2);
    let result = entries
        .iter()
        .find(|entry| entry.doc["runId"] == "live-run1")
        .unwrap();
    assert_eq!(
        fs::read(&result.path).unwrap(),
        fs::read(&exported).unwrap()
    );
    assert_ne!(
        state_path(&fixture.state, "result", &fixture.key(), run),
        state_path(&fixture.state, "result", &fixture.key(), "live-run1")
    );

    let audit = fixture._root.path().join("audit.json");
    let output = fixture
        .cli()
        .args(["hook", "Test-Completion-Check", "--audit-evidence"])
        .arg(&audit)
        .args(["--project-root"])
        .arg(&fixture.project)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: Value = serde_json::from_slice(&fs::read(audit).unwrap()).unwrap();
    assert_eq!(report["originals"].as_array().unwrap().len(), 2);
}

#[test]
fn inherited_pipe_holder_is_bounded_and_terminal_evidence_retained() {
    let fixture = Fixture::new();
    let exe = std::env::current_exe().unwrap();
    let executable = exe.to_str().unwrap();
    let args = &[
        "--exact",
        "fixture_inherit_pipe",
        "--ignored",
        "--nocapture",
    ];
    let start = Instant::now();
    let output = fixture
        .start("inherited-pipe", executable, args, "4", None)
        .wait_with_output()
        .unwrap();
    assert!(
        start.elapsed() < Duration::from_secs(9),
        "pipe outlived deadline: {:?}",
        start.elapsed()
    );
    assert_eq!(
        output.status.code(),
        Some(124),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let results = fixture.entries("result");
    assert_eq!(results.len(), 1);
    let result = &results[0].doc;
    assert_eq!(result["overall"], "terminated");
    assert_eq!(result["exitCode"], 124);
    assert!(matches!(
        result["terminateReason"].as_str(),
        Some("wallTimeout" | "outputDrainTimeout")
    ));
    assert_eq!(result["lastProgress"], "parent-exit");
    assert!(fixture.entries("active").is_empty());
    assert!(
        result["leakedProcessIds"].as_array().unwrap().is_empty(),
        "{result}"
    );
    assert_eq!(result["leakCheckComplete"], true, "{result}");
    assert!(
        result["peakTreeSize"].as_u64().unwrap_or(0) >= 2,
        "{result}"
    );
    assert!(
        result["peakMemoryMB"]
            .as_f64()
            .is_some_and(|memory| memory > 0.0),
        "{result}"
    );
    if cfg!(windows) {
        assert!(
            result["cpuSeconds"].as_f64().is_some_and(|cpu| cpu >= 0.0),
            "{result}"
        );
    }
}

#[test]
fn failing_export_keeps_canonical_terminal_evidence_and_marker() {
    let fixture = Fixture::new();
    let parent_file = fixture._root.path().join("file-instead-of-directory");
    fs::write(&parent_file, "fixture sentinel").unwrap();
    let export = parent_file.join("receipt.json");
    let (executable, args): (&str, &[&str]) = if cfg!(windows) {
        ("cmd.exe", &["/C", "echo fixture-done"])
    } else {
        ("sh", &["-c", "printf 'fixture-done\\n'"])
    };
    let output = fixture
        .start("export-error", executable, args, "5", Some(&export))
        .wait_with_output()
        .unwrap();
    assert!(!output.status.success());
    assert_eq!(fs::read_to_string(parent_file).unwrap(), "fixture sentinel");
    assert_eq!(fixture.entries("result").len(), 1);
    assert_eq!(fixture.entries("active").len(), 1);
    assert!(!export.exists());
}

#[cfg(windows)]
#[test]
fn rejected_windows_memory_configuration_never_runs_the_unassigned_child() {
    let fixture = Fixture::new();
    let output = fixture
        .cli()
        .args([
            "run-tests-guarded",
            "--file-path",
            "cmd.exe",
            "--arguments-json",
            r#"["/C","echo started>must-not-start.txt"]"#,
            "--run-id",
            "invalid-resource-limit",
            "--timeout-seconds",
            "5",
            "--max-memory-mb",
            "18446744073709551615",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(!fixture.project.join("must-not-start.txt").exists());
    assert!(fixture.entries("result").is_empty());
    assert!(String::from_utf8_lossy(&output.stderr).contains("memory cap is out of range"));
}

// Native child fixtures keep shell startup and command parsing out of deadline tests.
#[test]
#[ignore = "launched only by the guarded receipt test"]
fn fixture_print_progress() {
    thread::sleep(Duration::from_secs(2));
    println!("\nfixture-done");
    std::process::exit(0);
}

#[test]
#[ignore = "launched only as the inherited-pipe descendant"]
fn fixture_pipe_waiter() {
    fs::write("pipe-ready", []).unwrap();
    thread::sleep(Duration::from_secs(12));
}

#[test]
#[ignore = "launched only by the inherited pipe test"]
fn fixture_inherit_pipe() {
    let executable = std::env::current_exe().unwrap();
    let mut waiter = Command::new(executable)
        .args(["--exact", "fixture_pipe_waiter", "--ignored", "--nocapture"])
        .spawn()
        .unwrap();
    let start = Instant::now();
    while !Path::new("pipe-ready").is_file() {
        if start.elapsed() > Duration::from_secs(3) {
            waiter.kill().unwrap();
            waiter.wait().unwrap();
            panic!("pipe holder did not start");
        }
        thread::sleep(Duration::from_millis(10));
    }
    thread::sleep(Duration::from_millis(1600));
    println!("\nparent-exit");
    std::process::exit(0);
}
