use std::collections::HashSet;
use std::fs;
use std::process::Command;

use nhm_core::paths::normalize_path;
use nhm_core::tokens::tokenize_command;
use nhm_hooks::git_sync_check::extras::get_git_workflow_reminder;
use nhm_hooks::install_location_check::cargo_policy::get_segment_policy_warnings;
use nhm_hooks::mcp_usage_check;
use nhm_hooks::test_run_guard::local_build::{
    get_local_ci_operation, get_local_heavy_build_finding,
};
use nhm_protocol::client::{ClientId, HookInput};
use nhm_protocol::client_override::push_hook_client_override;
use nhm_protocol::task_identity::{get_task_prompt_fingerprint, get_task_scope};
use serde_json::json;
use tempfile::tempdir;

#[test]
fn v109_allows_targeted_local_checks_and_blocks_full_or_bare_clean() {
    let root = "/opt/demo";

    // Allowed Rust fast checks (no consent required).
    for allowed in [
        "cargo clippy --workspace --all-targets -- -D warnings",
        "cargo clippy -p nhm-hooks -- -D warnings",
        "cargo test -p nhm-hooks --lib",
        "cargo test -p nhm-manager --test coverage_w5_ci_review",
        "cargo test --lib my_filter",
        "cargo test -- my_specific_test",
        "cargo clean -p nhm-hooks --dry-run",
    ] {
        let toks = tokenize_command(allowed);
        let hit = get_local_heavy_build_finding(&toks, root, None, false, &[]);
        assert!(hit.is_none(), "expected allowed: {allowed}, got {hit:?}");
    }

    // Still blocked Rust full suites, release builds, bare cargo clean, and +stable.
    for blocked in [
        "cargo test --workspace",
        "cargo test",
        "cargo build --release",
        "cargo bench",
        "cargo clean",
    ] {
        let toks = tokenize_command(blocked);
        let hit = get_local_heavy_build_finding(&toks, root, None, false, &[]);
        assert!(hit.is_some(), "expected blocked: {blocked}");
    }

    // Versionless +stable reminder (no hardcoded 1.100.1).
    let stable_toks = tokenize_command("cargo +stable fmt");
    let stable_hit = get_local_heavy_build_finding(&stable_toks, root, None, false, &[]).unwrap();
    assert_eq!(stable_hit.kind, "rust-stable-channel");
    assert!(!stable_hit.reason.contains("1.100.1"));
    assert!(
        stable_hit
            .reason
            .contains("one installed default Rust toolchain")
    );

    // Allowed fast non-Rust checks vs still-blocked full suites.
    for cmd in [
        ("ruff", vec!["check", "src/"]),
        ("mypy", vec!["src/app.py"]),
        ("oxlint", vec!["src/"]),
        ("tsc", vec!["--noEmit"]),
        ("go", vec!["vet", "./..."]),
        ("go", vec!["test", "./pkg/foo"]),
        ("pytest", vec!["tests/test_one.py"]),
    ] {
        let args: Vec<String> = cmd.1.into_iter().map(str::to_owned).collect();
        let mut toks = vec![cmd.0.to_owned()];
        toks.extend(args.clone());
        assert_eq!(get_local_ci_operation(cmd.0, &args, &toks, &[]), "");
    }
    assert_eq!(
        get_local_ci_operation(
            "pytest",
            &["-q".to_owned()],
            &["pytest".to_owned(), "-q".to_owned()],
            &[]
        ),
        "test"
    );
    assert_eq!(
        get_local_ci_operation(
            "pytest",
            &["--cov=app".to_owned(), "tests/test_one.py".to_owned()],
            &[
                "pytest".to_owned(),
                "--cov=app".to_owned(),
                "tests/test_one.py".to_owned()
            ],
            &[]
        ),
        "test"
    );
}

#[test]
fn v109_blocks_active_project_folder_rename_but_allows_internal_file_rename() {
    let root = "G:/Work/Numera CHA-Solver";
    let mv_root = tokenize_command("mv \"../Numera CHA-Solver\" \"../Numera CHA-Solver$D\"");
    let mut staged = HashSet::new();
    let warnings = get_segment_policy_warnings(&mv_root, root, &mut staged, false);
    assert!(
        warnings.iter().any(|w| w.key == "project-folder-rename"
            && w.message
                .contains("never rename or move the active project folder")),
        "expected rename block, got {warnings:?}"
    );

    let mv_internal = tokenize_command("mv src/old.rs src/new.rs");
    let ok_warnings = get_segment_policy_warnings(&mv_internal, root, &mut staged, false);
    assert!(
        !ok_warnings.iter().any(|w| w.key == "project-folder-rename"),
        "unexpected block: {ok_warnings:?}"
    );
}

#[test]
fn v109_git_push_and_mcp_triggers_surface_snyk_semgrep_and_reverse_skill() {
    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let _ = Command::new("git")
        .args(["init", "-b", "main"])
        .arg(&repo)
        .output();

    let push_inp = HookInput {
        hook_event_name: Some("PreToolUse".to_owned()),
        cwd: Some(repo.to_string_lossy().into_owned()),
        tool_name: Some("Bash".to_owned()),
        tool_input: Some(json!({"command": "git push origin main"})),
        ..Default::default()
    };
    let reminder = get_git_workflow_reminder(&push_inp);
    assert!(reminder.contains("Snyk"), "reminder={reminder}");
    assert!(reminder.contains("Semgrep"), "reminder={reminder}");

    let review_inp = HookInput {
        hook_event_name: Some("UserPromptSubmit".to_owned()),
        cwd: Some(repo.to_string_lossy().into_owned()),
        session_id: Some("v109-s1".to_owned()),
        prompt: Some("Please run a code review before git push".to_owned()),
        ..Default::default()
    };
    let review_out = mcp_usage_check::execute(&review_inp, Some(ClientId::Claude));
    assert!(
        review_out.message.contains("Snyk") && review_out.message.contains("Semgrep"),
        "msg={}",
        review_out.message
    );

    let re_inp = HookInput {
        hook_event_name: Some("UserPromptSubmit".to_owned()),
        cwd: Some(repo.to_string_lossy().into_owned()),
        session_id: Some("v109-s2".to_owned()),
        prompt: Some("Please reverse engineer this firmware binary".to_owned()),
        ..Default::default()
    };
    let re_out = mcp_usage_check::execute(&re_inp, Some(ClientId::Claude));
    assert!(
        re_out.message.contains("reverse-skill"),
        "msg={}",
        re_out.message
    );
}

#[test]
fn v211_cd_same_root_preserves_consent_and_outside_cd_blocks() {
    let dir = tempdir().unwrap();
    let root = normalize_path(&dir.path().to_string_lossy());
    let sub = dir.path().join("crates/app");
    fs::create_dir_all(&sub).unwrap();
    let tx = dir.path().join("tx-v211.jsonl");
    let _cg = push_hook_client_override(Some(ClientId::Claude));
    let prompt = format!("::allow-local-ci \"{root}\" all\nWhy does cargo run fail?");
    fs::write(
        &tx,
        format!(
            "{}\n",
            json!({
                "type": "user",
                "sessionId": "v211-cd-test",
                "cwd": root,
                "message": {"role": "user", "content": prompt}
            })
        ),
    )
    .unwrap();
    let inp = HookInput::from_value(json!({
        "hook_event_name": "PreToolUse",
        "session_id": "v211-cd-test",
        "cwd": root,
        "transcript_path": tx.to_string_lossy(),
    }))
    .unwrap();
    let scope_val = inp.to_value();
    let scope = get_task_scope(Some(&scope_val)).expect("task scope");
    let task_path = std::path::PathBuf::from(&scope.path);
    fs::create_dir_all(task_path.parent().unwrap()).unwrap();
    fs::write(
        &task_path,
        json!({
            "schema": 2,
            "sessionId": "v211-cd-test",
            "client": "claude",
            "taskId": "task-v211",
            "dispatchId": "",
            "promptFingerprint": get_task_prompt_fingerprint(&prompt),
            "phase": "working",
            "blockFingerprints": [],
            "turnIds": []
        })
        .to_string(),
    )
    .unwrap();

    let same_cd = tokenize_command(&format!("cd \"{root}\"; cargo run"));
    assert!(
        get_local_heavy_build_finding(&same_cd, &root, Some(&inp), false, &[]).is_none(),
        "expected same-root cd + cargo run to be allowed with consent"
    );
    let sub_cd = tokenize_command("cd crates/app && cargo run");
    assert!(
        get_local_heavy_build_finding(&sub_cd, &root, Some(&inp), false, &[]).is_none(),
        "expected subdir cd + cargo run to be allowed with consent"
    );
    let outside_cd = tokenize_command("cd \"/other/repo\"; cargo run");
    assert!(
        get_local_heavy_build_finding(&outside_cd, &root, Some(&inp), false, &[]).is_some(),
        "expected outside-root cd + cargo run to stay blocked"
    );

    let guarded_targeted = tokenize_command(
        r#""Numera Hook Maker.exe" run-tests-guarded --file-path "cargo" --arguments-json '["test","-p","nhm-hooks","--lib"]'"#,
    );
    assert!(
        get_local_heavy_build_finding(&guarded_targeted, &root, None, false, &[]).is_none(),
        "expected guarded targeted cargo test to be allowed without consent"
    );
    let guarded_full = tokenize_command(
        r#""Numera Hook Maker.exe" run-tests-guarded --file-path "cargo" --arguments-json '["test","--workspace"]'"#,
    );
    assert!(
        get_local_heavy_build_finding(&guarded_full, &root, None, false, &[]).is_some(),
        "expected guarded workspace cargo test to stay blocked without consent"
    );
    let _ = fs::remove_file(&task_path);
}
