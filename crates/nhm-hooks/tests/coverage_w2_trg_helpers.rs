use std::fs;
use std::path::{Path, PathBuf};

use nhm_core::clock::{Duration, Utc};
use nhm_core::tokens::tokenize_command;
use nhm_hooks::test_run_guard::{
    BindingFindingKind, CommandVerdictKind, GuardedInvocationArgs, GuardedRunner, RawCommandInput,
    convert_to_utc_date, expand_semicolon_tokens, get_command_fingerprint, get_command_verdict,
    get_guarded_binding_finding, get_guarded_invocation_identity, get_local_ci_operation,
    get_local_heavy_build_finding, get_recognized_test_command, get_safe_run_id,
    new_guarded_invocation, test_guarded_runner_marker, test_local_ci_context_change,
    test_result_matches_observed, test_scoped_cargo_clean, test_segment_is_guarded,
};
use serde_json::json;
use tempfile::tempdir;

const RUNNER_MARKER: &str = "# HookMaker-Guarded-Runner-Contract\n";

fn write_file(root: &Path, rel: &str, body: impl AsRef<[u8]>) -> PathBuf {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, body).unwrap();
    path
}

#[test]
fn ps_literal_and_invocation_identity_edge_cases() {
    let rich = r#"CI=1 pwsh -File "scripts/Run-Tests-Guarded.ps1" -FilePath "py`ntest" -Arguments @('a''b', "`r`t`0`a`b`f`v`$5", $true, $false, $null) -MaxWorkers 2 -ProjectFingerprint:oldfp"#;
    let rich_id = get_guarded_invocation_identity(&[], Some(&RawCommandInput::Text(rich.into())));
    assert!(rich_id.binding_known && rich_id.project_fingerprint == "oldfp");
    let rich_fix = get_guarded_binding_finding(
        &rich_id,
        Some(&RawCommandInput::Text(rich.into())),
        "/repo",
        "newfp",
    )
    .unwrap();
    assert!(rich_fix.message.contains("-ProjectFingerprint newfp"));

    let comma = "run-tests-guarded.ps1 -FilePath ('pytest') -Arguments a, b, c";
    let comma_id = get_guarded_invocation_identity(&[], Some(&RawCommandInput::Text(comma.into())));
    assert!(comma_id.binding_known);
    let comma_fix = get_guarded_binding_finding(
        &comma_id,
        Some(&RawCommandInput::Text(comma.into())),
        "/repo",
        "fpX",
    )
    .unwrap();
    assert!(comma_fix.message.contains(" -ProjectFingerprint fpX"));

    let empty_arr = "run-tests-guarded.ps1 -FilePath pytest -Arguments @()";
    assert!(
        get_guarded_invocation_identity(&[], Some(&RawCommandInput::Text(empty_arr.into())))
            .binding_known
    );

    for bad in [
        "run-tests-guarded.ps1 -FilePath \"a`\"",
        "run-tests-guarded.ps1 -FilePath \"$foo\"",
        "run-tests-guarded.ps1 -FilePath 'unterminated",
        "run-tests-guarded.ps1 -FilePath \"unterminated",
        "run-tests-guarded.ps1 -FilePath a`",
        "run-tests-guarded.ps1 -FilePath )pytest(",
        "run-tests-guarded.ps1 -FilePath }pytest{",
        "run-tests-guarded.ps1 -FilePath (pytest",
        "run-tests-guarded.ps1 -FilePath {pytest",
        "run-tests-guarded.ps1 -FilePath pytest -Arguments @('a', , 'b')",
        "run-tests-guarded.ps1 -FilePath pytest -Arguments 'a', @('b','c')",
        "run-tests-guarded.ps1 -FilePath $other",
        "run-tests-guarded.ps1 -FilePath pytest -RunI abc",
        "run-tests-guarded.ps1 -FilePath pytest -RunId a -RunId b",
        "run-tests-guarded.ps1 positional",
        "run-tests-guarded.ps1 -FilePath pytest && run-tests-guarded.ps1 -FilePath jest",
        "run-tests-guarded.ps1 -FilePath pytest -ArgumentsJson \"{bad\"",
        "run-tests-guarded.ps1 -FilePath pytest -ArgumentsJson '[{}]'",
        "run-tests-guarded.ps1 -FilePath pytest -ArgumentsJson '{}'",
    ] {
        assert!(
            !get_guarded_invocation_identity(&[], Some(&RawCommandInput::Text(bad.into())))
                .binding_known,
            "{bad}"
        );
    }

    let deep = format!(
        "run-tests-guarded.ps1 -FilePath {}pytest{}",
        "(".repeat(35),
        ")".repeat(35)
    );
    assert!(
        !get_guarded_invocation_identity(&[], Some(&RawCommandInput::Text(deep))).binding_known
    );
    let huge = format!("run-tests-guarded.ps1 -FilePath {}", "a".repeat(262_200));
    assert!(
        !get_guarded_invocation_identity(&[], Some(&RawCommandInput::Text(huge))).binding_known
    );

    let argv_bom: Vec<String> = [
        "pwsh",
        "-File",
        "run-tests-guarded.ps1",
        "-FilePath",
        "pytest",
        "--arguments-json",
        "\u{FEFF}[null,true,false,42,\"-q\"]",
        "--working-directory",
        "sub/..",
        "--project-fingerprint",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let bom_id =
        get_guarded_invocation_identity(&argv_bom, Some(&RawCommandInput::Argv(argv_bom.clone())));
    assert!(bom_id.binding_known);
    let bom_fix = get_guarded_binding_finding(
        &bom_id,
        Some(&RawCommandInput::Argv(argv_bom)),
        "/repo",
        "fp9",
    )
    .unwrap();
    assert!(bom_fix.message.contains("fp9"));
    assert_eq!(
        get_guarded_binding_finding(&bom_id, None, "/repo", "fp9")
            .unwrap()
            .kind,
        BindingFindingKind::Deny
    );

    let eq_argv: Vec<String> = [
        "run-tests-guarded.ps1",
        "--file-path=pytest",
        "--project-fingerprint=old",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    let eq_id = get_guarded_invocation_identity(&eq_argv, None);
    assert!(eq_id.binding_known && eq_id.project_fingerprint == "old");

    let bad_argv: Vec<String> = ["pwsh", "-File", "other.ps1", "-FilePath", "pytest"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    assert!(!get_guarded_invocation_identity(&bad_argv, None).binding_known);
}

#[test]
fn local_build_and_command_analysis_remaining_branches() {
    for (prog, args, expect) in [
        ("act", vec![], "ci"),
        ("circleci", vec!["local".into(), "execute".into()], "ci"),
        ("run-ci.ps1", vec![], "ci"),
        (
            "pwsh",
            vec!["-File".into(), "scripts/invoke-ci.ps1".into()],
            "ci",
        ),
        ("python3", vec!["-m".into(), "unittest".into()], "test"),
        ("npm", vec!["exec".into(), "jest".into()], "test"),
        ("go", vec!["vet".into()], ""),
        ("python", vec!["-m".into(), "build".into()], "build"),
        ("go", vec!["install".into()], "build"),
        ("vite", vec!["build".into()], "build"),
        (
            "docker",
            vec!["buildx".into(), "build".into(), ".".into()],
            "build",
        ),
        ("podman", vec!["compose".into(), "build".into()], "build"),
        ("ninja", vec![], "build"),
        ("circleci", vec!["validate".into()], ""),
        ("vite", vec!["dev".into()], ""),
    ] {
        assert_eq!(
            get_local_ci_operation(prog, &args, &[], &[]),
            expect,
            "{prog} {args:?}"
        );
    }

    assert!(
        test_scoped_cargo_clean(&["--dry-run".into()])
            && test_scoped_cargo_clean(&["--package=nhm".into()])
    );
    assert!(!test_scoped_cargo_clean(&[
        "--".into(),
        "--workspace".into()
    ]));
    assert!(!test_scoped_cargo_clean(&[
        "--manifest-path".into(),
        "Cargo.toml".into()
    ]));
    assert!(!test_scoped_cargo_clean(&["-p".into(), "-x".into()]));
    assert!(test_local_ci_context_change(&[
        "GIT_DIR=/tmp/x".into(),
        "echo".into()
    ]));
    assert_eq!(
        expand_semicolon_tokens(&["a;".into(), ";".into()]),
        vec!["a", ";", ";"]
    );

    for cmd in [
        "FOO=\"a b\" cargo test",
        "wsl -d Ubuntu --user root --cd /app -- cargo build",
        "bash -c \"cd sub && cargo test\"",
        "agent-desktop click --headed=true",
        "rustup update stable",
        "rustc +stable main.rs",
        "cargo --config x.toml publish",
        "cargo-zigbuild",
    ] {
        assert!(
            get_local_heavy_build_finding(&tokenize_command(cmd), "/repo", None, false, &[])
                .is_some(),
            "{cmd}"
        );
    }
    for allowed in [
        "cargo --version",
        "cargo --list",
        "cargo package --no-verify",
        "cargo test --help",
        "cargo unknown-subcmd",
        "agent-desktop click -- --headed",
        "npm test --help",
        "bash -c",
    ] {
        assert!(
            get_local_heavy_build_finding(&tokenize_command(allowed), "/repo", None, false, &[])
                .is_none(),
            "{allowed}"
        );
    }

    assert_ne!(
        get_command_fingerprint("\u{0130}", &[]),
        get_command_fingerprint("i", &[])
    );
    assert_ne!(get_safe_run_id("---"), get_safe_run_id("..."));
    for ts in [
        "2026-01-02T03:04:05.123",
        "2026-01-02T03:04:05",
        "2026-01-02 03:04:05.5",
    ] {
        assert!(convert_to_utc_date(Some(&json!(ts))).is_some(), "{ts}");
    }
    assert!(
        convert_to_utc_date(Some(&json!(123))).is_none()
            && convert_to_utc_date(Some(&json!("   "))).is_none()
    );

    let now = Utc::now();
    let obs_leg = json!({"observedUtc": now.to_rfc3339(), "commandFingerprint": "c1", "fingerprint": "p1", "runId": "r1", "runIdControlled": false});
    let res_ok = json!({"startedUtc": now.to_rfc3339(), "endedUtc": now.to_rfc3339(), "commandFingerprint": "c1", "projectFingerprint": "p1", "runId": "other"});
    let res_early = json!({"startedUtc": (now - Duration::from_secs(10)).to_rfc3339(), "endedUtc": now.to_rfc3339(), "commandFingerprint": "c1", "projectFingerprint": "p1"});
    let res_inv = json!({"startedUtc": now.to_rfc3339(), "endedUtc": (now - Duration::from_secs(10)).to_rfc3339(), "commandFingerprint": "c1", "projectFingerprint": "p1"});
    assert!(test_result_matches_observed(
        Some(&res_ok),
        Some(&obs_leg),
        ""
    ));
    assert!(!test_result_matches_observed(None, Some(&obs_leg), ""));
    assert!(!test_result_matches_observed(
        Some(&res_early),
        Some(&obs_leg),
        ""
    ));
    assert!(!test_result_matches_observed(
        Some(&res_inv),
        Some(&obs_leg),
        ""
    ));

    assert!(test_segment_is_guarded(&tokenize_command(
        "run-tests-guarded.ps1 -FilePath pytest"
    )));
    assert!(test_segment_is_guarded(&tokenize_command(
        "nhm-cli run-tests-guarded"
    )));
    assert!(!test_segment_is_guarded(&[]));
    assert_eq!(
        get_recognized_test_command(&tokenize_command("npx jest"), &[])
            .unwrap()
            .label,
        "npx jest"
    );
    assert_eq!(
        get_recognized_test_command(&tokenize_command("npm run test:e2e"), &[])
            .unwrap()
            .label,
        "npm run test:e2e"
    );
    assert!(get_recognized_test_command(&tokenize_command("npm run lint"), &[]).is_none());
    assert_eq!(
        get_recognized_test_command(&tokenize_command("python3 -m pytest"), &[])
            .unwrap()
            .label,
        "python3 -m pytest"
    );
    assert_eq!(
        get_recognized_test_command(&tokenize_command("pwsh -File scripts/test-smoke.ps1"), &[])
            .unwrap()
            .label,
        "pwsh -File test-smoke.ps1"
    );
    assert_eq!(
        get_recognized_test_command(&tokenize_command("scripts/run-tests.ps1 -v"), &[])
            .unwrap()
            .file_path,
        "pwsh"
    );
    assert_eq!(
        get_recognized_test_command(
            &tokenize_command("custom-runner"),
            &["custom-runner".into()]
        )
        .unwrap()
        .label,
        "custom-runner"
    );

    assert_eq!(
        get_command_verdict(
            &tokenize_command("FOO=1 && pytest -q"),
            &[],
            &["pytest".into()]
        )
        .kind,
        CommandVerdictKind::None
    );
    let verdict_raw =
        get_command_verdict(&tokenize_command("MSG=\"hi there\" pytest -q"), &[], &[]);
    assert_eq!(verdict_raw.kind, CommandVerdictKind::Raw);
    assert_eq!(
        verdict_raw.command.unwrap().assignments,
        vec!["MSG=hi there"]
    );

    let bin_cmd = new_guarded_invocation(&GuardedInvocationArgs {
        runner: &GuardedRunner::Binary("nhm.exe".into()),
        file_path: "pytest",
        arguments: &[],
        wall_seconds: 60,
        idle_seconds: 10,
        heartbeat_seconds: 5,
        max_memory_mb: 256,
        max_workers: 2,
        result_path: "r.json",
        run_id: "id1",
        project_fingerprint: "fp1",
        assignment_prefix: &["MSG=a b".into()],
    });
    let prefix = if cfg!(windows) {
        "$env:MSG = 'a b'; "
    } else {
        "MSG='a b' "
    };
    assert!(
        bin_cmd.starts_with(prefix) && bin_cmd.contains("--max-memory-mb 256"),
        "{bin_cmd}"
    );
    let miss_cmd = new_guarded_invocation(&GuardedInvocationArgs {
        runner: &GuardedRunner::Missing,
        file_path: "pytest",
        arguments: &[],
        wall_seconds: 60,
        idle_seconds: 10,
        heartbeat_seconds: 5,
        max_memory_mb: 0,
        max_workers: 0,
        result_path: "r.json",
        run_id: "",
        project_fingerprint: "",
        assignment_prefix: &[],
    });
    assert!(miss_cmd.contains("-File ''") && !miss_cmd.contains("-RunId"));

    let dir = tempdir().unwrap();
    let big = write_file(dir.path(), "big.ps1", vec![b'a'; 1_048_577]);
    assert!(!test_guarded_runner_marker(&big) && !test_guarded_runner_marker(dir.path()));
    let good = write_file(dir.path(), "scripts/Run-Tests-Guarded.ps1", RUNNER_MARKER);
    assert!(test_guarded_runner_marker(&good));
}
