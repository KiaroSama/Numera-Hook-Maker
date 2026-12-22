use std::fs;

use nhm_core::hash::short_hash;
use nhm_core::paths::normalize_path;
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use serde_json::json;
use tempfile::tempdir;

use super::{
    count_timing_baselines, dotnet_utc_ticks_now, execute, has_word_boundary_match,
    inspect_ci_coverage_status, runner_project_key,
};

struct PlanStateGuard {
    key: String,
}

impl Drop for PlanStateGuard {
    fn drop(&mut self) {
        if let Some(sd) = crate::common::hookmaker_state_dir() {
            let _ = fs::remove_file(sd.join(format!("TestPlanCheck-{}.json", self.key)));
        }
    }
}

#[test]
fn plan_check_helpers_word_boundary_timing_baselines_and_coverage_status() {
    assert!(has_word_boundary_match("run pytest now", "pytest"));
    assert!(!has_word_boundary_match("my_pytest_runner", "pytest"));
    assert!(!has_word_boundary_match("pytest-cov", "pytest"));
    assert!(dotnet_utc_ticks_now() > 621_355_968_000_000_000);
    assert_eq!(runner_project_key("/A/B").len(), 12);
    assert_eq!(runner_project_key("/A/B"), runner_project_key("/a/b"));

    let dir = tempdir().unwrap();
    let root = dir.path().to_string_lossy().into_owned();
    assert!(inspect_ci_coverage_status(&root).is_none());

    // Code repo without .github/workflows.
    fs::write(dir.path().join("package.json"), "{}").unwrap();
    assert!(
        inspect_ci_coverage_status(&root)
            .unwrap()
            .contains(".github/workflows not found")
    );

    // .sln / .csproj recognized as code repo too.
    let dot_dir = tempdir().unwrap();
    fs::write(dot_dir.path().join("app.csproj"), "<Project/>").unwrap();
    assert!(inspect_ci_coverage_status(&dot_dir.path().to_string_lossy()).is_some());

    // Timing baselines count only matching projectKey with >= 2 ok samples.
    let state = tempdir().unwrap();
    let pk = runner_project_key(&normalize_path(&root));
    fs::write(
        state.path().join(format!("TestTiming-{pk}-cmd1.json")),
        json!({
            "projectKey": pk,
            "samples": [{"outcome":"ok"},{"outcome":"ok"},{"outcome":"failed"}]
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        state.path().join(format!("TestTiming-{pk}-cmd2.json")),
        json!({
            "projectKey": pk,
            "samples": [{"outcome":"ok"}]
        })
        .to_string(),
    )
    .unwrap();
    assert_eq!(count_timing_baselines(&root, Some(state.path())), 1);
    assert_eq!(count_timing_baselines(&root, None), 0);
    assert_eq!(
        count_timing_baselines(&root, Some(&state.path().join("missing"))),
        0
    );

    // Oversized workflow ignored; yaml with coverage >= 85 passes.
    let wf = dir.path().join(".github/workflows");
    fs::create_dir_all(&wf).unwrap();
    fs::File::create(wf.join("huge.yml"))
        .unwrap()
        .set_len(65_537)
        .unwrap();
    fs::write(
        wf.join("cov.yaml"),
        "run: pytest --cov --cov-fail-under=90\n",
    )
    .unwrap();
    assert!(inspect_ci_coverage_status(&root).is_none());
}

#[test]
fn plan_check_execute_filters_events_scans_test_files_and_deduplicates() {
    let dir = tempdir().unwrap();
    let root = normalize_path(&dir.path().to_string_lossy());
    let _guard = PlanStateGuard {
        key: short_hash(&root.to_lowercase()),
    };

    // stop_hook_active, unsupported event, empty/missing cwd stay silent.
    assert_eq!(
        execute(
            &HookInput {
                stop_hook_active: Some(true),
                ..Default::default()
            },
            Some(ClientId::Claude)
        )
        .kind,
        HookResultKind::Silent
    );
    assert_eq!(
        execute(
            &HookInput {
                hook_event_name: Some("Stop".into()),
                cwd: Some(root.clone()),
                ..Default::default()
            },
            Some(ClientId::Claude)
        )
        .kind,
        HookResultKind::Silent
    );
    assert_eq!(
        execute(
            &HookInput {
                hook_event_name: Some("SessionStart".into()),
                cwd: Some("".into()),
                ..Default::default()
            },
            Some(ClientId::Claude)
        )
        .kind,
        HookResultKind::Silent
    );

    // Irrelevant / empty UserPromptSubmit stays silent.
    assert_eq!(
        execute(
            &HookInput {
                hook_event_name: Some("UserPromptSubmit".into()),
                cwd: Some(root.clone()),
                prompt: Some("   ".into()),
                ..Default::default()
            },
            Some(ClientId::Claude)
        )
        .kind,
        HookResultKind::Silent
    );
    assert_eq!(
        execute(
            &HookInput {
                hook_event_name: Some("UserPromptSubmit".into()),
                cwd: Some(root.clone()),
                prompt: Some("update the readme color".into()),
                ..Default::default()
            },
            Some(ClientId::Claude)
        )
        .kind,
        HookResultKind::Silent
    );

    // Populate a fixture code repo with test anti-patterns and excluded dirs.
    fs::write(dir.path().join("Cargo.toml"), "[package]\nname=\"demo\"\n").unwrap();
    fs::create_dir_all(dir.path().join("tests")).unwrap();
    fs::create_dir_all(dir.path().join("node_modules")).unwrap();
    fs::write(
        dir.path().join("node_modules/test_ignored.js"),
        "sleep(999)\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("tests/test_sample.py"),
        "# comment sleep(999)\nimport time, subprocess\ntime.sleep(60)\nwhile True:\n    pass\nsubprocess.run(['echo'])\n",
    )
    .unwrap();
    fs::write(
        dir.path().join("tests/Test-Demo.ps1"),
        "Start-Sleep -Seconds 45\n$p.WaitForExit()\n",
    )
    .unwrap();
    fs::write(dir.path().join("tests/test_big.sh"), "sleep 90\n").unwrap();
    fs::File::create(dir.path().join("tests/test_huge.py"))
        .unwrap()
        .set_len(410_000)
        .unwrap();

    // First SessionStart reports advisory with V107 CI coverage line + findings + partial cause.
    let first = execute(
        &HookInput {
            hook_event_name: Some("SessionStart".into()),
            cwd: Some(root.clone()),
            ..Default::default()
        },
        Some(ClientId::Claude),
    );
    assert_eq!(first.kind, HookResultKind::Advisory);
    assert!(first.message.contains("CI coverage: >85%"));
    assert!(first.message.contains("blind sleep 60s"));
    assert!(first.message.contains("WaitForExit() unbounded"));
    assert!(first.message.contains("poll loop"));
    assert!(first.message.contains("child without file wall/idle bound"));
    assert!(first.message.contains("PARTIAL:"));

    // Second SessionStart within cooldown is silent.
    let dup = execute(
        &HookInput {
            hook_event_name: Some("SessionStart".into()),
            cwd: Some(root.clone()),
            ..Default::default()
        },
        Some(ClientId::Claude),
    );
    assert_eq!(dup.kind, HookResultKind::Silent);

    // UserPromptSubmit with ::deep-debug triggers with deep-debug note.
    let dd = execute(
        &HookInput {
            hook_event_name: Some("UserPromptSubmit".into()),
            cwd: Some(root),
            prompt: Some("::deep-debug investigate timeout".into()),
            ..Default::default()
        },
        Some(ClientId::Claude),
    );
    assert_eq!(dd.kind, HookResultKind::Advisory);
    assert!(dd.message.contains("::deep-debug:"));
}

#[test]
fn configured_scan_bounds_extra_keywords_and_incomplete_evidence() {
    use std::process::Command;
    const CHILD: &str = "NHM_PLAN_BOUND_FIXTURE";
    let Some(root) = std::env::var_os(CHILD).map(std::path::PathBuf::from) else {
        let dir = tempdir().unwrap();
        let test = "test_plan_check::coverage_plan_check::configured_scan_bounds_extra_keywords_and_incomplete_evidence";
        for trip in ["0", "1"] {
            let out = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", test, "--nocapture"])
                .env(CHILD, dir.path())
                .env("NHM_PLAN_TRIP_FIXTURE", trip)
                .env("TESTPLANCHECK_TEST_TRIP_TIME_AFTER_FILES", trip)
                .env("HOOKMAKER_ROOT", dir.path().join("tool"))
                .env("LOCALAPPDATA", dir.path().join("local"))
                .env("HOME", dir.path().join("home"))
                .env("USERPROFILE", dir.path().join("home"))
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
        }
        return;
    };
    let cfg_path = root.join("tool/hooks/Test-Plan-Check/.env");
    fs::create_dir_all(cfg_path.parent().unwrap()).unwrap();
    let project = root.join("project");
    fs::create_dir_all(project.join("more")).unwrap();
    let cwd = normalize_path(&project.to_string_lossy());
    let input = HookInput {
        hook_event_name: Some("UserPromptSubmit".into()),
        cwd: Some(cwd.clone()),
        prompt: Some("investigate flarble".into()),
        ..Default::default()
    };
    fs::write(
        project.join("Test-Root.ps1"),
        "'x' -match 'WaitForExit()'\nStart-Sleep -Milliseconds 45000\n$p.WaitForExit()\n",
    )
    .unwrap();
    fs::write(project.join("more/test_child.py"), "ssh host sleep(900)\n").unwrap();
    fs::write(&cfg_path, "TEST_PLAN_EXTRA_KEYWORDS=flarble, %%bad\nTEST_PLAN_ALWAYS_REPORT=invalid\nTEST_PLAN_MAX_FILES=1\nTEST_PLAN_MAX_FINDINGS=1\n").unwrap();
    let state = root.join("local/HookMaker/state");
    fs::create_dir_all(&state).unwrap();
    let pk = runner_project_key(&cwd);
    fs::write(
        state.join(format!("TestTiming-{pk}-cmd.json")),
        json!({"projectKey":pk,"samples":[{"outcome":"ok"},{"outcome":"ok"}]}).to_string(),
    )
    .unwrap();

    if std::env::var("NHM_PLAN_TRIP_FIXTURE").as_deref() == Ok("1") {
        let result = execute(&input, Some(ClientId::Claude));
        assert!(
            result.message.contains("scan time limit 5s reached"),
            "{}",
            result.message
        );
        assert!(!result.message.contains("blind sleep 45s"));
        return;
    }
    let unrelated = HookInput {
        prompt: Some("unrelated flarbles".into()),
        ..input.clone()
    };
    assert_eq!(
        execute(&unrelated, Some(ClientId::Claude)).kind,
        HookResultKind::Silent
    );
    let result = execute(&input, Some(ClientId::Claude));
    assert_eq!(result.kind, HookResultKind::Advisory);
    for text in [
        "blind sleep 45s",
        "candidate-file ceiling 1 reached",
        "findings ceiling 1 reached",
        "TEST_PLAN_ALWAYS_REPORT must be 0 or 1",
        "Local timing baselines: 1 commands",
    ] {
        assert!(
            result.message.contains(text),
            "missing {text}: {}",
            result.message
        );
    }
    assert!(!result.message.contains("WaitForExit() unbounded"));

    fs::write(
        &cfg_path,
        "TEST_PLAN_EXTRA_KEYWORDS=flarble\nTEST_PLAN_ALWAYS_REPORT=1\n",
    )
    .unwrap();
    fs::write(project.join("more/test_invalid.py"), [0xff, 0xfe]).unwrap();
    let result = execute(&input, Some(ClientId::Claude));
    assert!(
        result
            .message
            .contains("files/directories could not be read"),
        "{}",
        result.message
    );
    assert!(!result.message.contains("blind sleep 900s"));

    fs::write(
        &cfg_path,
        "TEST_PLAN_EXTRA_KEYWORDS=flarble\nTEST_PLAN_ALWAYS_REPORT=1\nTEST_PLAN_MAX_FILES=1\n",
    )
    .unwrap();
    fs::write(project.join("Test-Other.ps1"), "# fixture\n").unwrap();
    let result = execute(&input, Some(ClientId::Claude));
    assert!(result.message.contains("candidate-file ceiling 1 reached"));
}
