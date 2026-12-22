use crate::common::{IsolatedEnv, git_commit_all, init_git_repo};
use nhm_manager::wizard::{WizardOptions, run_wizard_with_io};
use serde_json::json;
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;

fn repo_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates dir")
        .parent()
        .expect("repo root")
        .to_path_buf()
}

#[test]
fn validate_config_repo_trust_and_report_cost_cli_roundtrip() {
    let env = IsolatedEnv::new();
    init_git_repo(&env.project);

    let cfg = env.root.join("sync-hooks.json");
    fs::write(
        &cfg,
        r#"{"profiles":[{"id":"p1","name":"Demo","routes":[]}]}"#,
    )
    .expect("cfg");
    let v_ok = env.run(
        &["validate-config", "--config-path", &cfg.to_string_lossy()],
        "",
        None,
    );
    assert_eq!(v_ok.code, 0);
    assert!(v_ok.stdout.contains("Configuration is valid."));

    let proj = env.project.to_string_lossy().into_owned();
    let tr = env.tool_root.to_string_lossy().into_owned();
    let status = env.run(
        &[
            "repo-trust",
            "--project-root",
            &proj,
            "--status",
            "--tool-root",
            &tr,
        ],
        "",
        None,
    );
    assert_eq!(status.code, 0);
    assert!(status.stdout.contains("not-approved"));

    let approve = env.run(
        &[
            "repo-trust",
            "--project-root",
            &proj,
            "--approve",
            "--owner-confirmed",
            "--tool-root",
            &tr,
        ],
        "",
        None,
    );
    assert_eq!(approve.code, 0);
    assert!(approve.stdout.contains("approved"));

    let tx = env.root.join("sample.jsonl");
    fs::write(
        &tx,
        json!({
            "type": "system",
            "subtype": "stop_hook_summary",
            "hookInfos": [{
                "command": "\"C:/bin/Numera Hook Maker.exe\" hook Secrets-Check --client claude",
                "durationMs": 55.0
            }]
        })
        .to_string(),
    )
    .expect("tx");
    let cost = env.run(
        &[
            "report-cost",
            "--project-root",
            &proj,
            "--transcript-path",
            &tx.to_string_lossy(),
            "--json",
        ],
        "",
        None,
    );
    assert_eq!(cost.code, 0);
    let cj = cost.stdout_json().expect("cost json");
    assert_eq!(cj["Rows"][0]["Hook"].as_str(), Some("Secrets-Check"));
    assert_eq!(cj["Rows"][0]["TimeoutSeconds"].as_u64(), Some(60));
}

#[test]
fn status_scan_finds_projects_under_ordinary_build_dist_and_target_folders() {
    let env = IsolatedEnv::new();
    for parent in ["build", "dist", "target", "node_modules"] {
        let settings = env.project.join(parent).join("project").join(".claude");
        fs::create_dir_all(&settings).unwrap();
        fs::write(
            settings.join("settings.json"),
            json!({"hooks":{"Stop":[{"hooks":[{"type":"command","command":"inert-status-fixture"}]}]}})
                .to_string(),
        )
        .unwrap();
    }
    let result_path = env.root.join("status.json");
    let out = env.run(
        &[
            "status",
            "--scan-root",
            env.project.to_str().unwrap(),
            "--result-path",
            result_path.to_str().unwrap(),
            "--tool-root",
            env.tool_root.to_str().unwrap(),
            "--no-persist",
        ],
        "",
        None,
    );
    assert_eq!(out.code, 0, "{}", out.stderr);
    let result: serde_json::Value =
        serde_json::from_slice(&fs::read(result_path).unwrap()).unwrap();
    assert_eq!(result["overall"], "partial");
    assert_eq!(result["coverage"]["complete"], false);
    assert_eq!(result["counts"]["settingsFiles"], 3);
    assert_eq!(result["counts"]["logicalHooks"], 3);
    assert_eq!(result["coverage"]["prunedDirectories"], 1);
    assert_eq!(result["coverage"]["prunedNames"], json!(["node_modules"]));
    assert_eq!(result["recordsAdded"], 0);
    assert!(!std::path::Path::new(result["registryPath"].as_str().unwrap()).exists());
}

#[test]
fn status_scan_ci_evidence_and_run_tests_guarded_work_via_cli() {
    let env = IsolatedEnv::new();
    init_git_repo(&env.project);
    fs::write(env.project.join(".gitignore"), "/.claude/\n").expect("gitignore");
    fs::create_dir_all(env.project.join(".claude")).expect(".claude");
    fs::write(
        env.project.join(".claude").join("settings.local.json"),
        json!({
            "hooks": {
                "Stop": [{
                    "hooks": [{
                        "type": "command",
                        "command": "\"C:/bin/Numera Hook Maker.exe\" hook Secrets-Check --client claude"
                    }]
                }]
            }
        })
        .to_string(),
    )
    .expect("settings");
    fs::write(env.project.join("README.md"), "# Doc\n").expect("readme");
    git_commit_all(&env.project, "chore: add docs and hook");

    let head = std::process::Command::new("git")
        .arg("-C")
        .arg(&env.project)
        .args(["rev-parse", "HEAD"])
        .output()
        .expect("rev-parse");
    let sha = String::from_utf8_lossy(&head.stdout).trim().to_owned();

    let tr = env.tool_root.to_string_lossy().into_owned();
    let proj = env.project.to_string_lossy().into_owned();

    let scan_out = env.root.join("scan-out.json");
    let st = env.run(
        &[
            "status",
            "--scan-root",
            &proj,
            "--result-path",
            &scan_out.to_string_lossy(),
            "--tool-root",
            &tr,
        ],
        "",
        None,
    );
    assert_eq!(st.code, 0, "status stderr: {}", st.stderr);
    assert!(scan_out.is_file());

    let ev_out = env.root.join("ev-out.json");
    let ev = env.run(
        &[
            "ci-evidence",
            "--project-root",
            &proj,
            "--commit",
            &sha,
            "--document",
            "README.md",
            "--result-path",
            &ev_out.to_string_lossy(),
            "--log-directory",
            &env.root.join("ev_logs").to_string_lossy(),
            "--tool-root",
            &tr,
        ],
        "",
        None,
    );
    assert_eq!(ev.code, 0, "ci-evidence stderr: {}", ev.stderr);
    assert!(ev_out.is_file());

    let guard_out = env.root.join("guard-res.json");
    let (exe, arg1, arg2) = if cfg!(windows) {
        ("cmd.exe", "/C", "echo guard-pass")
    } else {
        ("sh", "-c", "echo guard-pass")
    };
    let gr = env.run(
        &[
            "run-tests-guarded",
            "--file-path",
            exe,
            "--arguments",
            arg1,
            "--arguments",
            arg2,
            "--working-directory",
            &proj,
            "--result-path",
            &guard_out.to_string_lossy(),
            "--timeout-seconds",
            "15",
        ],
        "",
        None,
    );
    assert_eq!(gr.code, 0);
    assert!(gr.stdout.contains("guard-pass"));
    assert!(guard_out.is_file());
}

#[test]
fn wizard_scripted_menus_thin_launchers_and_embedded_logo_match_spec() {
    let env = IsolatedEnv::new();
    let cfg = env.tool_root.join("sync-hooks.json");
    fs::write(
        &cfg,
        r#"{"profiles":[{"id":"p1","name":"Team","routes":[]}]}"#,
    )
    .expect("cfg");
    let mut input = Cursor::new(b"1\n0\n2\n3\n0\n".to_vec());
    let mut out = Vec::new();
    let code = run_wizard_with_io(
        &WizardOptions {
            tool_root: env.tool_root.clone(),
            config_path: cfg,
            no_install: true,
        },
        &mut input,
        &mut out,
    );
    assert_eq!(code, 0);

    // Check thin launcher files `run.ps1` and `run.sh`.
    let root = repo_root();
    let ps1 = fs::read_to_string(root.join("run.ps1")).expect("run.ps1");
    assert!(ps1.contains(r"bin\Numera Hook Maker.exe"));
    assert!(!ps1.contains("Setup-SyncGroup.ps1"));

    let sh_bytes = fs::read(root.join("run.sh")).expect("run.sh");
    assert!(
        !sh_bytes.windows(2).any(|w| w == b"\r\n"),
        "run.sh must use LF only"
    );
    let sh = String::from_utf8(sh_bytes).expect("utf8 run.sh");
    assert!(sh.contains("bin/Numera Hook Maker"));

    // Verify logo assets: assets/logo.png is a valid PNG and assets/logo.ico has a valid ICO header.
    let assets_png = fs::read(root.join("assets").join("logo.png")).expect("assets/logo.png");
    assert!(
        assets_png.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]),
        "assets/logo.png must start with a valid PNG signature"
    );

    let ico = fs::read(root.join("assets").join("logo.ico")).expect("assets/logo.ico");
    assert!(ico.len() > 22 && ico[0..4] == [0x00, 0x00, 0x01, 0x00]);
}

#[test]
fn report_cost_preserves_legacy_numeric_duration_strings() {
    let env = IsolatedEnv::new();
    let transcript = env.root.join("sample.jsonl");
    fs::write(
        &transcript,
        json!({
            "subtype": "stop_hook_summary",
            "hookInfos": [
                {"command":"pwsh -File \"C:/fixture/Rules-Check.ps1\"", "durationMs":" 2.5e2 "},
                {"command":"pwsh -File \"C:/fixture/Rules-Check.ps1\"", "durationMs":50},
                {"command":"pwsh -File \"C:/fixture/Rules-Check.ps1\"", "durationMs":"unknown"}
            ]
        })
        .to_string(),
    )
    .unwrap();

    let args = [
        "report-cost",
        "--transcript-path",
        transcript.to_str().unwrap(),
        "--json",
    ];
    let result = env.run(&args, "", None);
    assert_eq!(result.code, 0, "{}", result.stderr);
    let output = result
        .stdout_json()
        .unwrap_or_else(|| panic!("{}", result.stdout));
    assert_eq!(output["FilesRead"], 1);
    assert_eq!(output["Rows"][0]["MedianMs"].as_f64(), Some(150.0));
    assert_eq!(output["Rows"][0]["NoDuration"], 1);
}

fn run_launcher_fixture(
    env: &IsolatedEnv,
    executable: &str,
    caller: &std::path::Path,
    extra: &std::collections::BTreeMap<&str, &str>,
) -> crate::common::NhlOutput {
    env.run_with_env(
        &[
            "run-tests-guarded",
            "--file-path",
            executable,
            "--working-directory",
            env.project.to_str().unwrap(),
            "--result-path",
            env.root.join("launcher.json").to_str().unwrap(),
            "--timeout-seconds",
            "6",
        ],
        "",
        Some(caller),
        extra,
    )
}

fn write_test_launcher(path: &std::path::Path, marker: &str, code: i32) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    if cfg!(windows) {
        fs::write(
            path,
            format!("@echo off\r\necho {marker}\r\nexit /b {code}\r\n"),
        )
        .unwrap();
    } else {
        fs::write(
            path,
            format!("#!/bin/sh\nprintf '%s\\n' '{marker}'\nexit {code}\n"),
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
}

#[test]
fn guarded_launcher_resolves_project_relative_path_then_caller() {
    let env = IsolatedEnv::new();
    let executable = if cfg!(windows) {
        "tést dir/fixture.cmd"
    } else {
        "tést dir/fixture"
    };
    let project_tool = env.project.join(executable);
    write_test_launcher(&project_tool, "project-target", 0);
    write_test_launcher(&env.root.join(executable), "caller-target", 0);
    let extra = std::collections::BTreeMap::new();

    let result = run_launcher_fixture(&env, executable, &env.root, &extra);
    assert_eq!(result.code, 0, "{}", result.stderr);
    assert!(result.stdout.contains("project-target"));
    fs::remove_file(project_tool).unwrap();
    fs::remove_file(env.root.join("launcher.json")).unwrap();

    let result = run_launcher_fixture(&env, executable, &env.root, &extra);
    assert_eq!(result.code, 0, "{}", result.stderr);
    assert!(result.stdout.contains("caller-target"));
}

#[cfg(windows)]
#[test]
fn guarded_launcher_finds_bare_cmd_shim_and_preserves_receipt_exit() {
    let env = IsolatedEnv::new();
    let dir = env.root.join("fixture PATH with spaces");
    write_test_launcher(&dir.join("nhm-fixture-shim.cmd"), "cmd-marker", 7);
    let dirs = std::env::join_paths(std::iter::once(dir).chain(std::env::split_paths(
        &std::env::var_os("PATH").unwrap_or_default(),
    )))
    .unwrap();
    let extra = std::collections::BTreeMap::from([
        ("PATH", dirs.to_str().unwrap()),
        ("PATHEXT", ".PS1;.EXE;.CMD"),
    ]);

    for executable in ["nhm-fixture-shim.cmd", "nhm-fixture-shim"] {
        let result = run_launcher_fixture(&env, executable, &env.root, &extra);
        assert_eq!(result.code, 7, "{}", result.stderr);
        assert!(result.stdout.contains("cmd-marker"));
        let receipt: serde_json::Value =
            serde_json::from_slice(&fs::read(env.root.join("launcher.json")).unwrap()).unwrap();
        assert_eq!(receipt["exitCode"], 7);
        assert_eq!(receipt["overall"], "failed");
        fs::remove_file(env.root.join("launcher.json")).unwrap();
    }
}

#[test]
fn guarded_runner_exports_the_same_worker_ceiling_it_records() {
    const KEY: &str = "HOOKMAKER_MAX_TEST_WORKERS";
    let env = IsolatedEnv::new();
    let (exe, flag, script) = if cfg!(windows) {
        (
            "cmd.exe",
            "/C",
            "echo worker-cap:%HOOKMAKER_MAX_TEST_WORKERS%",
        )
    } else {
        (
            "sh",
            "-c",
            "printf 'worker-cap:%s\n' \"$HOOKMAKER_MAX_TEST_WORKERS\"",
        )
    };
    let state = env.root.join("timing-state");
    let mut previous = Vec::new();
    for (ambient, requested) in [("8", "1"), ("1", "8"), ("1", "4")] {
        let receipt = env.root.join(format!("worker-{ambient}-{requested}.json"));
        let out = env.run_with_env(
            &[
                "run-tests-guarded",
                "--file-path",
                exe,
                "--arguments",
                flag,
                "--arguments",
                script,
                "--working-directory",
                env.project.to_str().unwrap(),
                "--result-path",
                receipt.to_str().unwrap(),
                "--max-workers",
                requested,
                "--timeout-seconds",
                "15",
            ],
            "",
            None,
            &std::collections::BTreeMap::from([
                (KEY, ambient),
                ("HOOKMAKER_STATE_DIR", state.to_str().unwrap()),
            ]),
        );
        assert_eq!(out.code, 0, "{}", out.stderr);
        let doc: serde_json::Value = serde_json::from_slice(&fs::read(receipt).unwrap()).unwrap();
        assert_eq!(doc["workerBudget"], 1);
        assert_eq!(doc["overall"], "ok");
        assert_eq!(doc["exitCode"], 0);
        let project_key =
            nhm_manager::guarded_runner::derive_project_key(env.project.to_str().unwrap());
        let fingerprint = nhm_manager::guarded_runner::derive_command_fingerprint(
            exe,
            &[flag.to_owned(), script.to_owned()],
        );
        assert_eq!(doc["projectKey"], project_key);
        assert_eq!(doc["commandFingerprint"], fingerprint);
        let timing = state.join(format!("TestTiming-{project_key}-{fingerprint}.json"));
        let sidecar = timing.with_extension("json.lock");
        assert!(sidecar.is_file());
        let history: serde_json::Value =
            serde_json::from_slice(&fs::read(timing).unwrap()).unwrap();
        let samples = history["samples"].as_array().unwrap();
        assert_eq!(samples.len(), previous.len() + 1);
        assert_eq!(&samples[..previous.len()], &previous);
        assert_eq!(samples.last().unwrap()["workerCeiling"], 1);
        assert_eq!(samples.last().unwrap()["runId"], doc["runId"]);
        previous = samples.clone();
        assert!(
            out.stdout.lines().any(|line| line.trim() == "worker-cap:1"),
            "ambient cap {ambient}, requested cap {requested}: {}",
            out.stdout
        );
    }
}

#[test]
fn guarded_progress_file_preserves_idle_and_wall_limits() {
    use std::{sync::mpsc, thread, time::Duration};

    let env = IsolatedEnv::new();
    let marker = env.project.join("fixture-progress.txt");
    // Build before any guarded timers start. A native, quiet executable avoids
    // shell/profile startup differences across hosted architectures.
    let source = env.root.join("quiet-child.rs");
    let child = env
        .root
        .join(format!("quiet-child{}", std::env::consts::EXE_SUFFIX));
    fs::write(
        &source,
        r#"fn main() {
            let ready = std::env::args_os().nth(1).expect("ready marker");
            std::fs::write(ready, "ready").expect("write ready marker");
            std::thread::sleep(std::time::Duration::from_secs(6));
        }"#,
    )
    .unwrap();
    let rustc = "rustc";
    let build = std::process::Command::new(rustc)
        .arg(&source)
        .arg("-o")
        .arg(&child)
        .output()
        .unwrap();
    assert!(
        build.status.success(),
        "native fixture build: {}",
        String::from_utf8_lossy(&build.stderr)
    );

    let run = |label: &str, wall: &str| {
        let receipt = env.root.join(format!("progress-{label}.json"));
        let ready = env.root.join(format!("ready-{label}.txt"));
        let mut args = vec![
            "run-tests-guarded",
            "--file-path",
            child.to_str().unwrap(),
            "--arguments",
            ready.to_str().unwrap(),
        ];
        args.extend([
            "--working-directory",
            env.project.to_str().unwrap(),
            "--result-path",
            receipt.to_str().unwrap(),
            "--idle-timeout-seconds",
            "3",
            "--timeout-seconds",
            wall,
            "--progress-file",
            marker.to_str().unwrap(),
        ]);
        let out = env.run(&args, "", None);
        let doc: serde_json::Value = serde_json::from_slice(
            &fs::read(&receipt).unwrap_or_else(|e| panic!("{label}: {e}; {}", out.stderr)),
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(&ready)
                .unwrap_or_else(|e| panic!("{label}: child never became ready: {e}; {doc}")),
            "ready",
        );
        (out.code, doc)
    };

    // Model a heartbeat producer independently from shell startup. The thread
    // writes and closes the exact monitored path, and must stop even if the run errs.
    let with_heartbeat = |label: &str, wall: &str| {
        thread::scope(|scope| {
            let (stop, signal) = mpsc::channel::<()>();
            let marker = &marker;
            let writer = scope.spawn(move || {
                let mut writes = 0;
                for i in 0..100 {
                    if signal.recv_timeout(Duration::from_millis(200))
                        != Err(mpsc::RecvTimeoutError::Timeout)
                    {
                        break;
                    }
                    fs::write(marker, format!("heartbeat {i}")).unwrap();
                    writes += 1;
                }
                writes
            });
            let receipt = run(label, wall);
            drop(stop);
            let writes = writer.join().unwrap();
            assert!(
                writes >= 2,
                "{label}: expected repeated file updates, got {writes}"
            );
            receipt
        })
    };

    let (code, receipt) = with_heartbeat("active", "15");
    assert_eq!(code, 0, "{receipt}");
    assert!(
        receipt["elapsedSeconds"].as_f64().unwrap() > 3.0,
        "{receipt}"
    );
    assert_eq!(receipt["stdoutBytes"], 0);
    assert_eq!(receipt["stderrBytes"], 0);
    assert!(marker.is_file());
    let (code, receipt) = run("stale", "15");
    assert_eq!(code, 124, "{receipt}");
    assert_eq!(receipt["terminateReason"], "idleTimeout");
    fs::remove_file(&marker).unwrap();
    let (code, receipt) = run("missing", "15");
    assert_eq!(code, 124, "{receipt}");
    assert_eq!(receipt["terminateReason"], "idleTimeout");
    let (code, receipt) = with_heartbeat("wall", "4");
    assert_eq!(code, 124, "{receipt}");
    assert_eq!(receipt["terminateReason"], "wallTimeout");
    assert!(marker.is_file());
}
