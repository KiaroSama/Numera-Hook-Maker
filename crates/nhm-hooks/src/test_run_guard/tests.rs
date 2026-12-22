use std::collections::HashMap;

use nhm_core::clock::{Duration, Utc};
use nhm_core::process_tree::ProcessSnapshotEntry;
use nhm_core::tokens::tokenize_command;
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use serde_json::json;

use super::blind_wait::{convert_to_literal_seconds, get_blind_wait_finding};
use super::command_analysis::{
    CommandVerdictKind, GuardedInvocationArgs, GuardedRunner, convert_to_utc_date,
    get_command_fingerprint, get_command_verdict, get_recognized_test_command, get_safe_run_id,
    new_guarded_invocation, test_literal_identity_token, test_result_matches_observed,
    test_segment_is_guarded,
};
use super::data_blocks::{
    get_receiving_segment_tokens, remove_inline_data_blocks, remove_power_shell_here_strings,
    split_command_text_lines, test_is_own_hook_script,
};
use super::guards::{
    StateEntry, get_bound_execution_session_id, get_deferring_active_run,
    get_runner_repository_slug, get_runner_segment_program_index, get_runner_stop_finding,
    get_runner_stop_replacement, get_visible_invocation_finding, test_active_marker_owner_live,
    test_runner_image_token, test_runner_service_wildcard, test_token_in,
};
use super::invocation_identity::{
    BindingFindingKind, RawCommandInput, get_guarded_binding_finding,
    get_guarded_invocation_identity,
};
use super::local_build::{
    expand_semicolon_tokens, get_local_ci_operation, get_local_heavy_build_finding,
    test_local_ci_context_change, test_scoped_cargo_clean,
};
use super::{execute, get_list_setting, get_per_run_state_path};

#[test]
fn data_blocks_strip_here_strings_and_non_shell_heredocs_only() {
    let ps_cmd = "Set-Content -Path test.txt -Value @'\npytest -q\n'@\nWrite-Host done";
    let cleaned_ps = remove_power_shell_here_strings(ps_cmd);
    assert!(!cleaned_ps.contains("pytest"));
    assert!(cleaned_ps.contains("Write-Host done"));

    let cat_cmd = "cat <<'EOF' > notes.txt\ncargo test\nEOF\necho ok";
    let cleaned_cat = remove_inline_data_blocks(cat_cmd);
    assert!(!cleaned_cat.contains("cargo test"));
    assert!(cleaned_cat.contains("echo ok"));

    let bash_cmd = "sudo -u root bash <<'SH'\npytest -q\nSH";
    let kept_bash = remove_inline_data_blocks(bash_cmd);
    assert!(kept_bash.contains("pytest -q"));

    assert_eq!(split_command_text_lines("a\r\nb\nc\rd").len(), 4);
    assert_eq!(
        get_receiving_segment_tokens("echo hi && bash"),
        vec!["echo".to_owned(), "hi".to_owned()]
            .into_iter()
            .skip(2)
            .chain(std::iter::once("bash".to_owned()))
            .collect::<Vec<_>>()
    );
}

#[test]
fn own_hook_scripts_excluded_from_test_recognition() {
    assert!(test_is_own_hook_script(
        "hooks/Test-Completion-Check/Test-Completion-Check.ps1"
    ));
    assert!(test_is_own_hook_script(
        r"C:\repo\.claude\hooks\Test-Plan-Check\Test-Plan-Check.ps1"
    ));
    assert!(!test_is_own_hook_script("scripts/Test-Wizard.ps1"));
    assert!(!test_is_own_hook_script("tests/Test-Foo/Other.ps1"));
}

#[test]
fn blind_wait_detection_respects_boundaries_and_bounds() {
    assert_eq!(convert_to_literal_seconds("5m", 1.0), 300);
    assert_eq!(convert_to_literal_seconds("abc", 1.0), -1);

    let sleep_tokens = tokenize_command("sleep 60");
    assert!(get_blind_wait_finding(&sleep_tokens, 30).is_some());

    let short_tokens = tokenize_command("Start-Sleep -Milliseconds 200");
    assert!(get_blind_wait_finding(&short_tokens, 30).is_none());

    let gnu_timeout = tokenize_command("timeout 300 pytest -q");
    assert!(get_blind_wait_finding(&gnu_timeout, 30).is_none());

    let win_timeout = tokenize_command("timeout /t 45");
    assert!(get_blind_wait_finding(&win_timeout, 30).is_some());

    let py_sleep = tokenize_command(r#"python -c "import time; time.sleep(120)""#);
    assert!(get_blind_wait_finding(&py_sleep, 30).is_some());
}

#[test]
fn command_verdict_and_guarded_recognition() {
    let raw_tokens = tokenize_command(r#"CI="1" pytest -q"#);
    let verdict = get_command_verdict(&raw_tokens, &[], &[]);
    assert_eq!(verdict.kind, CommandVerdictKind::Raw);
    if let Some(cmd) = verdict.command {
        assert_eq!(cmd.label, "pytest");
        assert_eq!(cmd.assignments, vec!["CI=1".to_owned()]);
    }

    let guarded_ps = tokenize_command(
        r#"pwsh -NoLogo -NoProfile -File scripts\Run-Tests-Guarded.ps1 -FilePath pytest"#,
    );
    assert!(test_segment_is_guarded(&guarded_ps));
    assert_eq!(
        get_command_verdict(&guarded_ps, &[], &[]).kind,
        CommandVerdictKind::Guarded
    );

    let guarded_bin =
        tokenize_command(r#""Numera Hook Maker.exe" run-tests-guarded --file-path pytest"#);
    assert!(test_segment_is_guarded(&guarded_bin));

    let own_hook = tokenize_command(r#"pwsh -File hooks\Test-Run-Guard\Test-Run-Guard.ps1"#);
    assert!(get_recognized_test_command(&own_hook, &[]).is_none());

    assert_ne!(get_safe_run_id("AB-12_cd"), get_safe_run_id("AB12cd"));
    assert!(test_literal_identity_token("abc_123-XYZ.1"));
    assert!(!test_literal_identity_token("$RUNID"));

    let fp1 = get_command_fingerprint("PWSH", &["-File".to_owned(), "x.ps1".to_owned()]);
    let fp2 = get_command_fingerprint("pwsh", &["-File".to_owned(), "x.ps1".to_owned()]);
    assert_eq!(fp1, fp2);
    assert_eq!(fp1.len(), 32);
}

#[test]
fn guarded_invocation_identity_and_correction() {
    let raw = r#"pwsh -NoLogo -NoProfile -File "scripts\Run-Tests-Guarded.ps1" -FilePath "pytest" -ArgumentsJson '["-q"]' -RunId run123 -ProjectFingerprint oldfp12345"#;
    let tokens = tokenize_command(raw);
    let id = get_guarded_invocation_identity(&tokens, Some(&RawCommandInput::Text(raw.to_owned())));
    assert!(id.binding_known);
    assert_eq!(id.run_id, "run123");
    assert_eq!(id.project_fingerprint, "oldfp12345");
    assert_eq!(
        id.command_fingerprint,
        get_command_fingerprint("pytest", &["-q".to_owned()])
    );

    let root = if cfg!(windows) {
        r"C:\repo\demo"
    } else {
        "/repo/demo"
    };
    let finding = get_guarded_binding_finding(
        &id,
        Some(&RawCommandInput::Text(raw.to_owned())),
        root,
        "newfp99999",
    );
    assert!(finding.is_some());
    if let Some(f) = finding {
        assert_eq!(f.kind, BindingFindingKind::Deny);
        assert!(f.message.contains("-ProjectFingerprint newfp99999"));
        assert!(!f.message.contains("oldfp12345"));
    }

    let dynamic_raw =
        r#"pwsh -File scripts\Run-Tests-Guarded.ps1 -FilePath $EXE -ProjectFingerprint oldfp"#;
    let dyn_tokens = tokenize_command(dynamic_raw);
    let dyn_id = get_guarded_invocation_identity(
        &dyn_tokens,
        Some(&RawCommandInput::Text(dynamic_raw.to_owned())),
    );
    assert!(!dyn_id.binding_known);
}

#[test]
fn local_build_guard_catches_non_bypassable_and_scoping() {
    let bare_clean = tokenize_command("cargo clean");
    let clean_hit = get_local_heavy_build_finding(&bare_clean, "/repo", None, false, &[]);
    assert!(
        clean_hit
            .as_ref()
            .is_some_and(|h| !h.allow_bypass && h.kind == "bare-cargo-clean")
    );

    let scoped_clean = tokenize_command("cargo clean --workspace --dry-run");
    assert!(test_scoped_cargo_clean(&scoped_clean[2..]));
    assert!(get_local_heavy_build_finding(&scoped_clean, "/repo", None, false, &[]).is_none());

    let stable_cargo = tokenize_command("cargo +stable check");
    let stable_hit = get_local_heavy_build_finding(&stable_cargo, "/repo", None, false, &[]);
    assert!(
        stable_hit
            .as_ref()
            .is_some_and(|h| !h.allow_bypass && h.kind == "rust-stable-channel")
    );

    let fmt_check = tokenize_command("cargo fmt --check");
    assert!(get_local_heavy_build_finding(&fmt_check, "/repo", None, false, &[]).is_none());

    let headed = tokenize_command("agent-desktop click --headed");
    let headed_hit = get_local_heavy_build_finding(&headed, "/repo", None, false, &[]);
    assert!(
        headed_hit
            .as_ref()
            .is_some_and(|h| !h.allow_bypass && h.kind == "desktop-headed")
    );

    assert_eq!(
        get_local_ci_operation("npm", &["run".to_owned(), "test:unit".to_owned()], &[], &[]),
        "test"
    );
    assert_eq!(
        get_local_ci_operation("npm", &["run".to_owned(), "build".to_owned()], &[], &[]),
        "build"
    );
    assert!(test_local_ci_context_change(&tokenize_command("cd other")));
    assert_eq!(
        expand_semicolon_tokens(&["echo".to_owned(), "hi;".to_owned()]),
        vec!["echo".to_owned(), "hi".to_owned(), ";".to_owned()]
    );
}

#[test]
fn runner_stop_visibility_and_active_owner_checks() {
    assert!(test_runner_image_token("Runner.Listener.exe"));
    assert!(test_runner_image_token("Runner*"));
    assert!(test_runner_service_wildcard("actions.runner.*"));
    assert_eq!(
        get_runner_repository_slug(r"G:\Projects\Numera Hook Maker"),
        "numera-hook-maker"
    );
    assert_eq!(
        get_runner_segment_program_index(&tokenize_command(
            "wsl -d Ubuntu -- pkill Runner.Listener"
        )),
        4
    );
    assert!(get_runner_stop_replacement("/repo/demo", true).contains("/srv/ci/runners/demo/"));

    let kill_tokens = tokenize_command("taskkill /IM Runner.Listener.exe /F");
    let stop_hit = get_runner_stop_finding(&kill_tokens, r"C:\repo\demo");
    assert!(stop_hit.is_some_and(|s| s.deny));

    let vis_tokens = tokenize_command("wt pwsh -File Run-Tests.ps1");
    let vis = get_visible_invocation_finding(&vis_tokens);
    assert!(vis.is_some_and(|v| v.inner_tokens.is_some()));
    assert!(test_token_in("'--headed'", &["--headed"]));

    let now = Utc::now();
    let doc = json!({
        "ownerPid": 4242,
        "ownerProcessStartUtc": now.to_rfc3339(),
        "runId": "r1",
        "projectFingerprint": "pf1",
        "commandFingerprint": "cf1",
    });
    let snap = vec![ProcessSnapshotEntry {
        process_id: 4242,
        parent_process_id: 1,
        creation_date: Some(now),
        name: String::new(),
        executable_path: String::new(),
        command_line: String::new(),
    }];
    assert!(test_active_marker_owner_live(&doc, &snap));

    let entries = vec![StateEntry {
        doc: doc.clone(),
        path: "active.json".to_owned(),
        age_minutes: 0.1,
        mtime_utc: Some(now),
    }];
    assert!(get_deferring_active_run(&entries, "r1", "", "", None, &snap).is_some());
    assert!(
        get_bound_execution_session_id(&json!({
            "session_id": "s1",
            "tool_input": { "session_id": "exec-1", "client_session_id": "s2" }
        }))
        .is_empty()
    );
}

#[test]
fn result_matching_and_execute_smoke() {
    let now = Utc::now();
    let obs = json!({
        "observedUtc": (now - Duration::from_secs(5)).to_rfc3339(),
        "commandFingerprint": "cmd123",
        "projectFingerprint": "proj123",
        "runId": "run1",
        "runIdControlled": true,
    });
    let res = json!({
        "startedUtc": now.to_rfc3339(),
        "endedUtc": (now + Duration::from_secs(2)).to_rfc3339(),
        "commandFingerprint": "cmd123",
        "projectFingerprint": "proj123",
        "runId": "run1",
    });
    assert!(test_result_matches_observed(
        Some(&res),
        Some(&obs),
        "proj123"
    ));
    assert!(!test_result_matches_observed(
        Some(&res),
        Some(&obs),
        "other"
    ));
    assert!(convert_to_utc_date(Some(&json!("2026-12-17T00:00:00Z"))).is_some());

    let mut cfg = HashMap::new();
    cfg.insert("K".to_owned(), " a , , b ".to_owned());
    assert_eq!(
        get_list_setting(&cfg, "K"),
        vec!["a".to_owned(), "b".to_owned()]
    );

    let state_p = get_per_run_state_path(
        std::path::Path::new("state"),
        "observed",
        "abc1234567",
        "RUN-123",
    );
    assert!(state_p.to_string_lossy().ends_with(&format!(
        "TestRunGuard-observed-abc1234567-id-{}.json",
        nhm_core::hash::sha256_hex(b"RUN-123")
    )));

    let bin_cmd = new_guarded_invocation(&GuardedInvocationArgs {
        runner: &GuardedRunner::Binary("Numera Hook Maker.exe".to_owned()),
        file_path: "pytest",
        arguments: &["-q".to_owned()],
        wall_seconds: 1800,
        idle_seconds: 300,
        heartbeat_seconds: 10,
        max_memory_mb: 0,
        max_workers: 4,
        result_path: "res.json",
        run_id: "run1",
        project_fingerprint: "fp1",
        assignment_prefix: &["CI=1".to_owned()],
    });
    assert!(bin_cmd.contains("run-tests-guarded"));
    assert!(bin_cmd.contains("--max-workers 4"));

    let non_tool_event = HookInput {
        hook_event_name: Some("Stop".to_owned()),
        ..Default::default()
    };
    let out = execute(&non_tool_event, Some(ClientId::Claude));
    assert_eq!(out.kind, HookResultKind::Silent);

    let blind_sleep_input = HookInput {
        hook_event_name: Some("PreToolUse".to_owned()),
        tool_input: Some(json!({ "command": "sleep 60" })),
        ..Default::default()
    };
    let sleep_out = execute(&blind_sleep_input, Some(ClientId::Codex));
    assert_eq!(sleep_out.kind, HookResultKind::Deny);
}
