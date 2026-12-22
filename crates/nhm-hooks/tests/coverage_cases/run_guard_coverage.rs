use std::collections::HashMap;
use std::fs;

use nhm_core::clock::{Duration, Utc};
use nhm_core::paths::normalize_path;
use nhm_core::process_tree::ProcessSnapshotEntry;
use nhm_core::tokens::tokenize_command;
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use serde_json::json;
use tempfile::tempdir;

use super::blind_wait::{convert_to_literal_seconds, get_blind_wait_finding};
use super::command_analysis::{
    CommandVerdictKind, GuardedInvocationArgs, GuardedRunner, convert_to_utc_date,
    find_guarded_runner, get_command_fingerprint, get_command_verdict, new_guarded_invocation,
    test_guarded_runner_marker, test_literal_identity_token,
};
use super::data_blocks::{
    get_effective_receiving_program, is_env_assignment_prefix, remove_heredoc_bodies,
    remove_power_shell_here_strings, test_segment_feeds_shell,
};
use super::execute;
use super::guards::{
    StateEntry, get_deferring_active_run, get_runner_repository_slug, get_runner_stop_finding,
    get_runner_stop_replacement, get_visible_invocation_finding, test_active_marker_owner_live,
};
use super::invocation_identity::{
    BindingFindingKind, RawCommandInput, get_guarded_binding_finding,
    get_guarded_invocation_identity,
};
use super::local_build::{
    get_local_ci_operation, get_local_heavy_build_finding, test_scoped_cargo_clean,
};
use super::state_io::{
    get_per_run_state_entries, get_per_run_state_path, load_guard_config, test_should_report,
    val_str, write_observed_record,
};

fn cleanup_state(project_key: &str) {
    if let Some(sd) = crate::common::hookmaker_state_dir()
        && let Ok(rd) = fs::read_dir(&sd)
    {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.starts_with("TestRunGuard-") && name.contains(project_key) {
                let _ = fs::remove_file(e.path());
            }
        }
    }
}

#[test]
fn data_blocks_blind_waits_and_ps_literal_edge_cases() {
    assert!(is_env_assignment_prefix("FOO=bar"));
    assert!(!is_env_assignment_prefix("1FOO=bar"));
    assert!(!is_env_assignment_prefix("=bar"));
    assert_eq!(
        get_effective_receiving_program(&[
            "sudo".into(),
            "ENV=1".into(),
            "-u".into(),
            "bash".into()
        ]),
        "bash"
    );
    assert!(test_segment_feeds_shell("env FOO=1 sh"));
    assert!(!test_segment_feeds_shell("cat notes.txt"));

    let dbl_here = "Set-Content @\"\npytest\n\"@\necho ok";
    assert!(!remove_power_shell_here_strings(dbl_here).contains("pytest"));
    let indented = "cat <<-END\n\tcargo test\n\tEND\necho done";
    let stripped = remove_heredoc_bodies(indented);
    assert!(!stripped.contains("cargo test"));
    assert!(stripped.contains("echo done"));

    assert_eq!(convert_to_literal_seconds("2h", 1.0), 7200);
    assert_eq!(convert_to_literal_seconds("1d", 1.0), 86400);
    assert_eq!(convert_to_literal_seconds("500", 0.001), 0);
    assert!(get_blind_wait_finding(&tokenize_command("sleep 60"), 0).is_none());
    assert!(get_blind_wait_finding(&tokenize_command("Start-Sleep -Seconds 45"), 30).is_some());
    assert!(get_blind_wait_finding(&tokenize_command("Start-Sleep 45"), 30).is_some());
    assert!(
        get_blind_wait_finding(&tokenize_command("Start-Sleep -Milliseconds 45000"), 30).is_some()
    );
    assert!(get_blind_wait_finding(&tokenize_command("while $true sleep 5"), 30).is_some());
    assert!(
        get_blind_wait_finding(&tokenize_command("while $true deadline sleep 5"), 30).is_none()
    );
    assert!(get_blind_wait_finding(&tokenize_command("for(;;) { Start-Sleep 1 }"), 30).is_some());
}

#[test]
fn invocation_identity_covers_binary_style_argv_and_cwd_mismatch() {
    let dir = tempdir().unwrap();
    let root = normalize_path(&dir.path().to_string_lossy());
    let bin_raw = format!(
        r#""Numera Hook Maker.exe" run-tests-guarded --file-path pytest --arguments-json '["-q","tests"]' --run-id run_9 --project-fingerprint oldfp123 --working-directory "{root}""#
    );
    let bin_tokens = tokenize_command(&bin_raw);
    let bin_id =
        get_guarded_invocation_identity(&bin_tokens, Some(&RawCommandInput::Text(bin_raw.clone())));
    assert!(bin_id.binding_known);
    assert!(bin_id.binary_style);
    assert_eq!(bin_id.run_id, "run_9");
    assert_eq!(
        bin_id.command_fingerprint,
        get_command_fingerprint("pytest", &["-q".into(), "tests".into()])
    );
    let fix = get_guarded_binding_finding(
        &bin_id,
        Some(&RawCommandInput::Text(bin_raw)),
        &root,
        "newfp456",
    )
    .unwrap();
    assert_eq!(fix.kind, BindingFindingKind::Deny);
    assert!(fix.message.contains("--project-fingerprint newfp456"));

    // Matching fingerprint passes with None.
    assert!(get_guarded_binding_finding(&bin_id, None, &root, "oldfp123").is_none());

    // Argv form with missing fingerprint appends correction flags cleanly.
    let argv = vec![
        "Numera Hook Maker".to_owned(),
        "run-tests-guarded".to_owned(),
        "--file-path".to_owned(),
        "pytest".to_owned(),
        "--arguments-json".to_owned(),
        "[\"-q\"]".to_owned(),
        "--working-directory".to_owned(),
        root.clone(),
    ];
    let argv_id =
        get_guarded_invocation_identity(&argv, Some(&RawCommandInput::Argv(argv.clone())));
    assert!(argv_id.binding_known);
    let argv_fix = get_guarded_binding_finding(
        &argv_id,
        Some(&RawCommandInput::Argv(argv)),
        &root,
        "freshfp",
    )
    .unwrap();
    assert!(argv_fix.message.contains("freshfp"));

    // Working directory mismatch denies.
    let other_dir = if cfg!(windows) {
        r"C:\other\repo"
    } else {
        "/other/repo"
    };
    let cwd_fix = get_guarded_binding_finding(&argv_id, None, other_dir, "freshfp").unwrap();
    assert!(cwd_fix.message.contains("cwd mismatch"));

    // Unknown identity returns Unknown finding.
    let unknown_id = Default::default();
    assert_eq!(
        get_guarded_binding_finding(&unknown_id, None, &root, "fp")
            .unwrap()
            .kind,
        BindingFindingKind::Unknown
    );
}

#[test]
fn guards_local_build_and_command_analysis_cover_major_branches() {
    assert!(!test_literal_identity_token(""));
    assert!(convert_to_utc_date(Some(&json!("2026-01-01 00:00:00"))).is_some());
    assert!(convert_to_utc_date(Some(&json!("bad"))).is_none());

    let dir = tempdir().unwrap();
    let root = dir.path().to_string_lossy().into_owned();
    assert_eq!(find_guarded_runner(&root), GuardedRunner::Missing);
    let marker = dir.path().join("scripts/Run-Tests-Guarded.ps1");
    fs::create_dir_all(marker.parent().unwrap()).unwrap();
    fs::write(&marker, "# Test-Run-Guard marker").unwrap();
    assert!(!test_guarded_runner_marker(&marker));
    fs::write(
        &marker,
        "param([string]$FilePath, [string]$ProjectFingerprint)",
    )
    .unwrap();
    let _ = find_guarded_runner(&root);

    let ps_cmd = new_guarded_invocation(&GuardedInvocationArgs {
        runner: &GuardedRunner::Script(marker.to_string_lossy().into_owned()),
        file_path: "pytest",
        arguments: &["-q".into()],
        wall_seconds: 600,
        idle_seconds: 120,
        heartbeat_seconds: 10,
        max_memory_mb: 512,
        max_workers: 2,
        result_path: "res.json",
        run_id: "r1",
        project_fingerprint: "fp1",
        assignment_prefix: &["CI=1".into()],
    });
    assert!(ps_cmd.contains("-FilePath"));
    assert!(ps_cmd.contains("-MaxMemoryMB 512"));

    // Local build guard branches.
    assert!(test_scoped_cargo_clean(&["-p".into(), "nhm-core".into()]));
    assert!(!test_scoped_cargo_clean(&[]));
    assert_eq!(
        get_local_ci_operation("dotnet", &["test".into()], &[], &[]),
        "test"
    );
    assert_eq!(
        get_local_ci_operation("go", &["build".into()], &[], &[]),
        "build"
    );
    assert_eq!(
        get_local_ci_operation("cmake", &["--build".into(), "out".into()], &[], &[]),
        "build"
    );
    assert_eq!(
        get_local_ci_operation("ctest", &["--output-on-failure".into()], &[], &[]),
        "test"
    );
    assert_eq!(
        get_local_ci_operation(
            "pytest",
            &["-q".into()],
            &["pytest".into(), "-q".into()],
            &[]
        ),
        "test"
    );
    assert_eq!(get_local_ci_operation("echo", &["hi".into()], &[], &[]), "");

    let local_test = tokenize_command("cargo test --workspace");
    let hit = get_local_heavy_build_finding(&local_test, &root, None, false, &[]).unwrap();
    assert!(hit.allow_bypass);
    assert_eq!(hit.kind, "local-rust-compile");
    assert_eq!(hit.operation, "test");

    let headed_ok = tokenize_command("agent-desktop click --headed");
    assert!(get_local_heavy_build_finding(&headed_ok, &root, None, true, &[]).is_none());

    // Runner stop / visible invocation / deferring active run.
    let slug = get_runner_repository_slug("/opt/My_Repo");
    assert_eq!(slug, "my_repo");
    assert!(get_runner_stop_replacement("/opt/demo", false).contains("demo"));
    assert!(
        get_runner_stop_finding(
            &tokenize_command("systemctl stop actions.runner.*"),
            "/opt/demo"
        )
        .is_some()
    );
    assert!(get_visible_invocation_finding(&tokenize_command("cmd /c start pytest")).is_some());

    let now = Utc::now();
    let active_doc = json!({
        "ownerPid": 7777,
        "ownerProcessStartUtc": now.to_rfc3339(),
        "runId": "r-act",
        "projectFingerprint": "fp1",
        "commandFingerprint": "cf1",
    });
    let snap = vec![ProcessSnapshotEntry {
        process_id: 7777,
        parent_process_id: 1,
        creation_date: Some(now),
        name: "pytest".into(),
        executable_path: String::new(),
        command_line: String::new(),
    }];
    assert!(test_active_marker_owner_live(&active_doc, &snap));
    let entries = vec![StateEntry {
        doc: active_doc,
        path: "a.json".into(),
        age_minutes: 0.2,
        mtime_utc: Some(now),
    }];
    assert!(get_deferring_active_run(&entries, "", "cf1", "fp1", None, &snap).is_some());
    assert!(get_deferring_active_run(&entries, "other", "other", "other", None, &snap).is_none());
}

#[test]
fn state_io_and_pre_post_tool_use_execute_paths() {
    let dir = tempdir().unwrap();
    let root = normalize_path(&dir.path().to_string_lossy());
    // Use a plain, stable project. An unborn Git repository has no verified HEAD.
    let state = dir.path().join("state");
    fs::create_dir(&state).unwrap();

    let mut raw_cfg = HashMap::new();
    raw_cfg.insert("TEST_GUARD_WALL_TIMEOUT_SECONDS".into(), "bad".into());
    raw_cfg.insert("TEST_GUARD_ADVISORY_ONLY".into(), "maybe".into());
    raw_cfg.insert("ALLOW_AGENT_DESKTOP_HEADED".into(), "true".into());
    raw_cfg.insert(
        "TEST_GUARD_EXTRA_TEST_COMMANDS".into(),
        "mytest,other".into(),
    );
    let cfg = load_guard_config(&raw_cfg);
    assert!(cfg.headed_approved);
    assert_eq!(cfg.issues.len(), 2);
    assert_eq!(cfg.extra_fragments.len(), 2);

    let rep = state.join("report.txt");
    assert!(test_should_report(&rep, "fp-a"));
    assert!(!test_should_report(&rep, "fp-a"));
    assert!(test_should_report(&rep, "fp-b"));

    let obs_path = get_per_run_state_path(&state, "observed", "pk", "run1");
    write_observed_record(&obs_path, &root, false, "run1", true, "cf1", "fp1");
    let loaded = get_per_run_state_entries(&state, "observed", "pk");
    assert!(loaded.len() <= 1);
    assert_eq!(val_str(&json!({"b":true,"n":5,"s":"x"}), "b"), "True");
    assert_eq!(val_str(&json!({"b":false,"n":5,"s":"x"}), "b"), "False");
    assert_eq!(val_str(&json!({"b":true,"n":5,"s":"x"}), "n"), "5");

    assert_eq!(
        get_command_verdict(&tokenize_command("echo hello"), &[], &[]).kind,
        CommandVerdictKind::None
    );

    // PreToolUse: bare cargo clean denied, non-test silent, PostToolUse non-test silent.
    let pk = nhm_protocol::stop_ledger::get_local_project_key(&root);
    let clean_in = HookInput {
        hook_event_name: Some("PreToolUse".into()),
        cwd: Some(root.clone()),
        tool_input: Some(json!({"command":"cargo clean"})),
        ..Default::default()
    };
    assert_eq!(
        execute(&clean_in, Some(ClientId::Claude)).kind,
        HookResultKind::Deny
    );

    let echo_pre = HookInput {
        hook_event_name: Some("PreToolUse".into()),
        cwd: Some(root.clone()),
        tool_input: Some(json!({"command":"echo ok"})),
        ..Default::default()
    };
    assert_eq!(
        execute(&echo_pre, Some(ClientId::Claude)).kind,
        HookResultKind::Silent
    );

    let echo_post = HookInput {
        hook_event_name: Some("PostToolUse".into()),
        cwd: Some(root.clone()),
        tool_input: Some(json!({"command":"echo ok"})),
        ..Default::default()
    };
    assert_eq!(
        execute(&echo_post, Some(ClientId::Claude)).kind,
        HookResultKind::Silent
    );

    // PostToolUse with raw test command and matching terminated/leaked result receipt.
    {
        let sd = super::state_io::guard_state_dir();
        let now = Utc::now();
        let res_path = sd.join(format!("TestRunGuard-result-{pk}-rpost.json"));
        let command = get_command_fingerprint("pytest", &["-q".into()]);
        let project = super::state_io::get_state_fingerprint_for(&root);
        let obs_path = sd.join(format!("TestRunGuard-observed-{pk}-rpost.json"));
        write_observed_record(&obs_path, &root, false, "rpost", true, &command, &project);
        let doc = json!({
            "commandFingerprint":command,"projectFingerprint":project,"runId":"rpost","overall":"terminated","exitCode":124,
            "terminateReason":"timeout","terminateDetail":"wall",
            "lastProgress":"step 3","elapsedSeconds":60,
            "peakMemoryMB":128.5,"peakTreeSize":4,
            "leakedProcessIds":[99999],"startedUtc":now.to_rfc3339(),
            "endedUtc":(now + Duration::from_secs(1)).to_rfc3339(),
        });
        let _ = fs::create_dir_all(&sd);
        let _ = fs::write(&res_path, doc.to_string());
        let post_test = HookInput {
            hook_event_name: Some("PostToolUse".into()),
            cwd: Some(root),
            tool_input: Some(json!({"command":["pytest","-q"]})),
            ..Default::default()
        };
        let out = execute(&post_test, Some(ClientId::Codex));
        assert_eq!(out.kind, HookResultKind::Advisory);
        assert!(out.message.contains("TERMINATED"), "{}", out.message);
        assert!(out.message.contains("PROCESS LEAK"));
        assert!(out.message.contains("peak memory"));
    }
    cleanup_state(&pk);
}
