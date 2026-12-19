use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration as StdDuration, SystemTime};
use std::{env, fs};

use chrono::{Duration, Utc};
use nhm_core::hash::short_hash;
use nhm_core::paths::normalize_path;
use nhm_core::process_tree::{ProcessSnapshotEntry, get_process_snapshot};
use nhm_core::tokens::tokenize_command;
use nhm_hooks::test_run_guard::{
    GuardedRunner, StateEntry, execute, find_guarded_runner, get_bound_execution_session_id,
    get_command_fingerprint, get_deferring_active_run, get_per_run_state_path,
    get_runner_repository_slug, get_runner_segment_program_index, get_runner_stop_finding,
    get_runner_stop_replacement, get_visible_invocation_finding, test_active_marker_owner_live,
    test_runner_image_token, test_runner_service_wildcard, test_token_in, write_observed_record,
};
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use nhm_protocol::client_override::push_hook_client_override;
use nhm_protocol::task_identity::{get_task_prompt_fingerprint, get_task_scope};
use serde_json::{Value, json};
use tempfile::tempdir;

const RUNNER_MARKER: &str = "# HookMaker-Guarded-Runner-Contract\n";

fn write_file(root: &Path, rel: &str, body: impl AsRef<[u8]>) -> PathBuf {
    let path = root.join(rel);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, body).unwrap();
    path
}

fn spawn_isolated(test_name: &str, sentinel: &str, sandbox: &Path, extra_env: &[(&str, &str)]) {
    let mut cmd = Command::new(env::current_exe().unwrap());
    cmd.args(["--exact", test_name, "--nocapture"])
        .env(sentinel, sandbox)
        .env("HOME", sandbox.join("home"))
        .env("USERPROFILE", sandbox.join("home"))
        .env("LOCALAPPDATA", sandbox.join("localdata"))
        .env("APPDATA", sandbox.join("appdata"))
        .env("XDG_DATA_HOME", sandbox.join("xdgdata"))
        .env("HOOKMAKER_STATE_DIR", sandbox.join("hmstate"))
        .env("HOOKMAKER_ROOT", sandbox.join("hmroot"))
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .env_remove("CLAUDE_PROJECT_DIR")
        .env_remove("ALLOW_AGENT_DESKTOP_HEADED");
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

fn project_key(root: &str) -> String {
    short_hash(&normalize_path(root).to_lowercase())
}

fn state_dir_for(sandbox: &Path) -> PathBuf {
    sandbox.join("localdata").join("HookMaker").join("state")
}

fn mk_proj(sandbox: &Path, name: &str) -> (String, String) {
    let p = sandbox.join(name);
    fs::create_dir_all(&p).unwrap();
    let root = normalize_path(&p.to_string_lossy());
    let pk = project_key(&root);
    (root, pk)
}

fn ev_input(event: &str, cwd: Option<String>, tool_input: Option<Value>) -> HookInput {
    HookInput {
        hook_event_name: Some(event.into()),
        cwd,
        tool_input,
        ..Default::default()
    }
}

fn run_pre(cwd: &str, cmd: &str, client: Option<ClientId>) -> HookOutput {
    let inp = ev_input(
        "PreToolUse",
        Some(cwd.into()),
        Some(json!({"command": cmd})),
    );
    execute(&inp, client)
}

fn run_post(cwd: &str, cmd: &str) -> HookOutput {
    let inp = ev_input(
        "PostToolUse",
        Some(cwd.into()),
        Some(json!({"command": cmd})),
    );
    execute(&inp, Some(ClientId::Claude))
}

fn run_pre_consented(
    sandbox: &Path,
    scope_root: &str,
    input_cwd: Option<String>,
    cmd: &str,
    session_id: &str,
    client: Option<ClientId>,
) -> HookOutput {
    let _cg = push_hook_client_override(Some(ClientId::Claude));
    let prompt = format!("::allow-local-ci \"{scope_root}\" all");
    let tx = sandbox.join(format!("tx-{session_id}.jsonl"));
    let rec = json!({
        "type": "user",
        "sessionId": session_id,
        "cwd": scope_root,
        "message": {"role": "user", "content": prompt},
    });
    fs::write(&tx, format!("{rec}\n")).unwrap();
    let scope_inp = HookInput {
        hook_event_name: Some("PreToolUse".into()),
        session_id: Some(session_id.into()),
        cwd: Some(scope_root.into()),
        transcript_path: Some(tx.to_string_lossy().into_owned()),
        ..Default::default()
    };
    let scope_val = scope_inp.to_value();
    let scope = get_task_scope(Some(&scope_val)).expect("task scope available");
    let task_path = PathBuf::from(&scope.path);
    fs::create_dir_all(task_path.parent().unwrap()).unwrap();
    let task_doc = json!({
        "schema": 2,
        "sessionId": session_id,
        "client": "claude",
        "taskId": format!("task-{session_id}"),
        "dispatchId": "",
        "promptFingerprint": get_task_prompt_fingerprint(&prompt),
        "phase": "working",
        "blockFingerprints": [],
        "turnIds": [],
    });
    fs::write(&task_path, task_doc.to_string()).unwrap();
    let inp = HookInput {
        hook_event_name: Some("PreToolUse".into()),
        session_id: Some(session_id.into()),
        cwd: input_cwd,
        transcript_path: Some(tx.to_string_lossy().into_owned()),
        tool_input: Some(json!({"command": cmd})),
        ..Default::default()
    };
    let out = execute(&inp, client);
    let _ = fs::remove_file(&task_path);
    out
}

#[test]
fn mod_execute_pre_tool_use_normal_and_input_variants() {
    const CHILD: &str = "NHM_W2_TRG_PRE";
    if let Some(sb) = env::var_os(CHILD) {
        let sandbox = Path::new(&sb);
        let (root, _) = mk_proj(sandbox, "proj_plain");
        let empty_ev = execute(&HookInput::default(), None);
        assert_eq!(
            (empty_ev.kind, empty_ev.event_name.as_str()),
            (HookResultKind::Silent, "PreToolUse")
        );
        let other = execute(
            &ev_input("SessionStart", None, None),
            Some(ClientId::Claude),
        );
        assert_eq!(
            (other.kind, other.event_name.as_str()),
            (HookResultKind::Silent, "SessionStart")
        );
        for payload in [
            None,
            Some(json!({"command": "   "})),
            Some(json!({"command": [null, ""]})),
            Some(json!({"command": 42})),
            Some(json!({"cmd": "echo ok"})),
            Some(json!({"command": ["echo", 7, true, false, null]})),
        ] {
            let inp = ev_input("PreToolUse", Some(root.clone()), payload);
            assert_eq!(
                execute(&inp, Some(ClientId::Codex)).kind,
                HookResultKind::Silent
            );
        }
        for (cmd, cond) in [
            ("cargo clean", "bare-cargo-clean"),
            ("cargo +stable check", "rust-stable-channel"),
            ("agent-desktop click --headed", "desktop-headed"),
            ("taskkill /IM Runner.Listener.exe /F", "data-loss"),
        ] {
            let out = run_pre(&root, cmd, Some(ClientId::Claude));
            assert_eq!(
                (out.kind, out.condition.as_str()),
                (HookResultKind::Deny, cond),
                "{cmd}"
            );
        }
        let gh = run_pre(&root, "gh run list; sleep 60", Some(ClientId::Claude));
        assert!(gh.kind == HookResultKind::Deny && gh.reason.contains("-WaitForCi"));
        let local_t = run_pre(&root, "cargo test --workspace", Some(ClientId::Claude));
        assert_eq!(local_t.condition, "local-ci-consent");
        assert!(
            local_t.reason.contains("LOCAL CI POLICY")
                && local_t.reason.contains("Allowed local checks")
                && local_t.reason.contains("never bare cargo clean")
        );

        let wsl_down = run_pre(&root, "wsl --shutdown", Some(ClientId::Claude));
        assert!(
            wsl_down.kind == HookResultKind::Advisory
                && wsl_down.message.contains("wsl --shutdown")
        );
        let vis = run_pre(&root, "wt pwsh -File Run-Tests.ps1", Some(ClientId::Claude));
        assert!(
            vis.kind == HookResultKind::Deny && vis.reason.contains("All task processes hidden")
        );
        assert_eq!(
            run_pre(&root, "wt echo hi", Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        let missing = run_pre_consented(
            sandbox,
            &root,
            Some(root.clone()),
            "pytest -q",
            "pre-miss",
            None,
        );
        assert!(
            missing.kind == HookResultKind::Advisory
                && missing.message.contains("guarded runner absent")
        );

        let exe_name = if cfg!(windows) {
            "Numera Hook Maker.exe"
        } else {
            "Numera Hook Maker"
        };
        let bin_proj = sandbox.join("bin_proj");
        write_file(&bin_proj, &format!("bin/{exe_name}"), b"stub");
        assert!(matches!(
            find_guarded_runner(&bin_proj.to_string_lossy()),
            GuardedRunner::Binary(_)
        ));
        let proj_g = sandbox.join("proj_guarded");
        write_file(&proj_g, "scripts/Run-Tests-Guarded.ps1", RUNNER_MARKER);
        assert!(matches!(
            find_guarded_runner(&proj_g.to_string_lossy()),
            GuardedRunner::Script(_)
        ));
        let root_g = normalize_path(&proj_g.to_string_lossy());
        let pk_g = project_key(&root_g);
        write_file(
            &sandbox.join("hmroot"),
            "hooks/Test-Run-Guard/.env",
            "TEST_GUARD_MAX_WORKERS=2\nTEST_GUARD_MAX_MEMORY_MB=512\n",
        );

        let redir = run_pre_consented(
            sandbox,
            &root_g,
            Some(root_g.clone()),
            "pytest -q > out.txt",
            "pre-redir",
            Some(ClientId::Claude),
        );
        assert!(
            redir.kind == HookResultKind::Deny
                && redir.reason.contains("Workers=2")
                && redir.reason.contains("-MaxMemoryMB 512")
                && redir.reason.contains("Text UTF-8:")
        );
        let devnull = run_pre_consented(
            sandbox,
            &root_g,
            Some(root_g.clone()),
            "pytest -q > /dev/null",
            "pre-devnull",
            Some(ClientId::Claude),
        );
        assert!(devnull.kind == HookResultKind::Deny && !devnull.reason.contains("Text UTF-8:"));
        let tee = run_pre_consented(
            sandbox,
            &root_g,
            Some(root_g.clone()),
            "pytest -q | tee out.log",
            "pre-tee",
            Some(ClientId::Claude),
        );
        assert!(tee.kind == HookResultKind::Deny && tee.reason.contains("Text UTF-8:"));

        let g_unk = run_pre_consented(
            sandbox,
            &root_g,
            Some(root_g.clone()),
            "pwsh -File scripts/Run-Tests-Guarded.ps1 -FilePath $EXE",
            "pre-gunk",
            Some(ClientId::Claude),
        );
        assert!(
            g_unk.kind == HookResultKind::Advisory && g_unk.message.contains("UNKNOWN binding")
        );
        let g_stale = run_pre_consented(
            sandbox,
            &root_g,
            Some(root_g.clone()),
            "pwsh -File scripts/Run-Tests-Guarded.ps1 -FilePath pytest -ProjectFingerprint oldfp",
            "pre-gstale",
            Some(ClientId::Claude),
        );
        assert!(
            g_stale.kind == HookResultKind::Deny
                && g_stale.reason.contains("stale -ProjectFingerprint")
        );
        let ok_cmd = format!(
            "pwsh -File scripts/Run-Tests-Guarded.ps1 -FilePath pytest -RunId runok1 -ProjectFingerprint {pk_g}"
        );
        assert_eq!(
            run_pre_consented(
                sandbox,
                &root_g,
                Some(root_g.clone()),
                &ok_cmd,
                "pre-gok",
                Some(ClientId::Claude),
            )
            .kind,
            HookResultKind::Silent
        );
        assert!(
            get_per_run_state_path(&state_dir_for(sandbox), "observed", &pk_g, "runok1").is_file()
        );
        let uuid_cmd = format!(
            "pwsh -File scripts/Run-Tests-Guarded.ps1 -FilePath pytest -ProjectFingerprint {pk_g}"
        );
        assert_eq!(
            run_pre_consented(
                sandbox,
                &root_g,
                Some(root_g.clone()),
                &uuid_cmd,
                "pre-guuid",
                Some(ClientId::Claude),
            )
            .kind,
            HookResultKind::Silent
        );
        return;
    }
    let dir = tempdir().unwrap();
    spawn_isolated(
        "mod_execute_pre_tool_use_normal_and_input_variants",
        CHILD,
        dir.path(),
        &[],
    );
}

#[test]
fn mod_execute_advisory_config_note_and_env_cwd_fallback() {
    const CHILD: &str = "NHM_W2_TRG_ADV";
    if let Some(sb) = env::var_os(CHILD) {
        let sandbox = Path::new(&sb);
        let (root, _) = mk_proj(sandbox, "proj_adv");
        write_file(
            &sandbox.join("hmroot"),
            "hooks/Test-Run-Guard/.env",
            "TEST_GUARD_ADVISORY_ONLY=1\nTEST_GUARD_WALL_TIMEOUT_SECONDS=bad\n",
        );
        let cfg_pre = run_pre(&root, "echo hi", Some(ClientId::Claude));
        assert!(
            cfg_pre.kind == HookResultKind::Advisory && cfg_pre.message.contains("Guard config:")
        );
        assert_eq!(
            run_pre(&root, "echo hi", Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        let proj2 = sandbox.join("proj_adv2");
        write_file(&proj2, "scripts/Run-Tests-Guarded.ps1", RUNNER_MARKER);
        let root2 = normalize_path(&proj2.to_string_lossy());
        let post_cfg = run_post(&root2, "echo hi");
        assert!(
            post_cfg.kind == HookResultKind::Advisory && post_cfg.message.contains("Guard config:")
        );
        for (idx, cmd) in [
            "sleep 60",
            "taskkill /IM Runner.Listener.exe /F",
            "wt pwsh -File Run-Tests.ps1",
            "pytest -q",
            "pwsh -File scripts/Run-Tests-Guarded.ps1 -FilePath pytest -ProjectFingerprint oldfp",
        ]
        .into_iter()
        .enumerate()
        {
            assert_eq!(
                run_pre_consented(
                    sandbox,
                    &root2,
                    Some(root2.clone()),
                    cmd,
                    &format!("adv-{idx}"),
                    Some(ClientId::Claude),
                )
                .kind,
                HookResultKind::Advisory,
                "{cmd}"
            );
        }

        let proj3 = sandbox.join("proj_adv3");
        write_file(&proj3, "scripts/Run-Tests-Guarded.ps1", RUNNER_MARKER);
        let env_inp = ev_input("PreToolUse", None, Some(json!({"command": "echo hi"})));
        let env_cfg = execute(&env_inp, Some(ClientId::Claude));
        assert!(
            env_cfg.kind == HookResultKind::Advisory && env_cfg.message.contains("Guard config:")
        );

        let proj4 = sandbox.join("proj_adv4");
        write_file(&proj4, "scripts/Run-Tests-Guarded.ps1", RUNNER_MARKER);
        let root4 = normalize_path(&proj4.to_string_lossy());
        let pk4 = project_key(&root4);
        let g_cmd4 = format!(
            "pwsh -File scripts/Run-Tests-Guarded.ps1 -FilePath pytest -ProjectFingerprint {pk4}"
        );
        let g_cfg = run_pre_consented(
            sandbox,
            &root4,
            Some(root4.clone()),
            &g_cmd4,
            "adv-guarded",
            Some(ClientId::Claude),
        );
        assert!(g_cfg.kind == HookResultKind::Advisory && g_cfg.message.contains("Guard config:"));
        return;
    }
    let dir = tempdir().unwrap();
    let proj3 = dir.path().join("proj_adv3");
    fs::create_dir_all(&proj3).unwrap();
    let proj3_str = proj3.to_string_lossy().into_owned();
    spawn_isolated(
        "mod_execute_advisory_config_note_and_env_cwd_fallback",
        CHILD,
        dir.path(),
        &[("CLAUDE_PROJECT_DIR", &proj3_str)],
    );
}

#[test]
fn mod_execute_repo_unavailable_normal_and_advisory() {
    const CHILD: &str = "NHM_W2_TRG_GITUNAV";
    if let Some(sb) = env::var_os(CHILD) {
        let sandbox = Path::new(&sb);
        let (root, _) = mk_proj(sandbox, "proj_unav");
        let deny = run_pre_consented(
            sandbox,
            &root,
            Some(root.clone()),
            "pytest -q",
            "unav-deny",
            Some(ClientId::Claude),
        );
        assert_eq!(deny.kind, HookResultKind::Deny);
        assert!(
            deny.reason.contains("repository UNKNOWN")
                && deny.reason.contains("repositoryRoutingOverride")
        );

        write_file(
            &sandbox.join("hmroot"),
            "hooks/Test-Run-Guard/.env",
            "TEST_GUARD_ADVISORY_ONLY=1\n",
        );
        let adv = run_pre_consented(
            sandbox,
            &root,
            Some(root.clone()),
            "pytest -q",
            "unav-adv",
            Some(ClientId::Claude),
        );
        assert!(adv.kind == HookResultKind::Advisory && adv.message.contains("repository UNKNOWN"));
        return;
    }
    let dir = tempdir().unwrap();
    spawn_isolated(
        "mod_execute_repo_unavailable_normal_and_advisory",
        CHILD,
        dir.path(),
        &[("GIT_DIR", "/nonexistent-routing-override")],
    );
}

#[test]
fn post_tool_use_covers_correlation_deferral_stale_and_outcomes() {
    const CHILD: &str = "NHM_W2_TRG_POST";
    if let Some(sb) = env::var_os(CHILD) {
        let sandbox = Path::new(&sb);
        let sd = state_dir_for(sandbox);
        fs::create_dir_all(&sd).unwrap();
        let now = Utc::now();
        let cmd_fp = get_command_fingerprint("pytest", &["-q".into()]);

        let (r1, _) = mk_proj(sandbox, "p1");
        let out1 = run_post(&r1, "pwsh -File scripts/Run-Tests-Guarded.ps1 -FilePath $X");
        assert!(out1.kind == HookResultKind::Advisory && out1.message.contains("argv/exe UNKNOWN"));

        let (r2, _) = mk_proj(sandbox, "p2");
        let out2 = run_post(&r2, "pytest -q");
        assert!(
            out2.kind == HookResultKind::Advisory
                && out2.message.contains("guarded receipt absent")
        );
        assert_eq!(run_post(&r2, "pytest -q").kind, HookResultKind::Silent);

        // Live active owner deferral + dedup.
        let (r3, pk3) = mk_proj(sandbox, "p3");
        let snap = get_process_snapshot(5).expect("snapshot available");
        let me = snap
            .iter()
            .find(|p| p.process_id == std::process::id())
            .expect("self in snapshot");
        let my_start = me.creation_date.expect("creation_date present");
        let active_doc = json!({
            "ownerPid": me.process_id, "ownerProcessStartUtc": my_start.to_rfc3339(),
            "runId": "runact1", "projectFingerprint": pk3, "commandFingerprint": cmd_fp,
        });
        fs::write(
            get_per_run_state_path(&sd, "active", &pk3, "runact1"),
            active_doc.to_string(),
        )
        .unwrap();
        let obs3 = get_per_run_state_path(&sd, "observed", &pk3, "runact1");
        write_observed_record(&obs3, &r3, true, "runact1", true, &cmd_fp, &pk3);
        let out3 = run_post(&r3, "pytest -q");
        assert!(out3.kind == HookResultKind::Advisory && out3.message.contains("STILL EXECUTING"));
        assert_eq!(run_post(&r3, "pytest -q").kind, HookResultKind::Silent);

        // Same-command fallback result with mismatched runId -> UNPROVEN.
        let (r4, pk4) = mk_proj(sandbox, "p4");
        let obs4 = get_per_run_state_path(&sd, "observed", &pk4, "robs");
        write_observed_record(&obs4, &r4, true, "robs", true, &cmd_fp, &pk4);
        let mismatch = json!({
            "runId": "rother", "commandFingerprint": cmd_fp, "projectFingerprint": pk4,
            "startedUtc": now.to_rfc3339(), "endedUtc": (now + Duration::seconds(1)).to_rfc3339(),
            "overall": "passed", "exitCode": 0,
        });
        fs::write(
            get_per_run_state_path(&sd, "result", &pk4, "rother"),
            mismatch.to_string(),
        )
        .unwrap();
        let g4 = format!(
            "pwsh -File scripts/Run-Tests-Guarded.ps1 -FilePath pytest -ArgumentsJson '[\"-q\"]' -RunId robs -ProjectFingerprint {pk4}"
        );
        let out4 = run_post(&r4, &g4);
        assert!(
            out4.kind == HookResultKind::Advisory
                && out4.message.contains("differs; outcome UNPROVEN")
        );

        // Stale receipt (>60m old) via File::set_modified.
        let (r5, pk5) = mk_proj(sandbox, "p5");
        let res5 = get_per_run_state_path(&sd, "result", &pk5, "rstale");
        fs::write(
            &res5,
            json!({"runId": "rstale", "overall": "passed", "exitCode": 0}).to_string(),
        )
        .unwrap();
        let old_time = SystemTime::now() - StdDuration::from_secs(75 * 60);
        fs::OpenOptions::new()
            .write(true)
            .open(&res5)
            .unwrap()
            .set_modified(old_time)
            .unwrap();
        let out5 = run_post(&r5, "pytest -q");
        assert!(out5.kind == HookResultKind::Advisory && out5.message.contains("stale receipt ("));

        // Terminated with empty fields + leaked array variants + dedup.
        let (r6, pk6) = mk_proj(sandbox, "p6");
        let term = json!({
            "runId": "rterm", "overall": "terminated", "elapsedSeconds": 12,
            "leakedProcessIds": [null, "", "1234", 5678], "peakMemoryMB": 64.0, "peakTreeSize": 3,
            "startedUtc": now.to_rfc3339(), "endedUtc": now.to_rfc3339(),
        });
        fs::write(
            get_per_run_state_path(&sd, "result", &pk6, "rterm"),
            term.to_string(),
        )
        .unwrap();
        let out6 = run_post(&r6, "pytest -q");
        assert!(
            out6.message.contains("reason: unknown (no detail)")
                && out6.message.contains("No progress.")
        );
        assert!(
            out6.message.contains("1234, 5678") && out6.message.contains("peak process tree 3")
        );
        assert_eq!(run_post(&r6, "pytest -q").kind, HookResultKind::Silent);

        // Non-zero exit, legacy observed `fingerprint` fallback, and clean pass -> Silent.
        let (r7, pk7) = mk_proj(sandbox, "p7");
        let leg_obs = json!({"observedUtc": now.to_rfc3339(), "commandFingerprint": cmd_fp, "fingerprint": pk7, "runId": "r7", "runIdControlled": false});
        fs::write(
            get_per_run_state_path(&sd, "observed", &pk7, "r7"),
            leg_obs.to_string(),
        )
        .unwrap();
        let fail_res = json!({"runId": "r7", "commandFingerprint": cmd_fp, "projectFingerprint": pk7, "startedUtc": now.to_rfc3339(), "endedUtc": now.to_rfc3339(), "overall": "failed", "exitCode": 7, "elapsedSeconds": 3, "lastProgress": "boom"});
        fs::write(
            get_per_run_state_path(&sd, "result", &pk7, "r7"),
            fail_res.to_string(),
        )
        .unwrap();
        let out7 = run_post(&r7, "pytest -q");
        assert!(out7.message.contains("Exit=7;") && out7.message.contains("Last output: boom"));

        let (r8, pk8) = mk_proj(sandbox, "p8");
        fs::write(
            get_per_run_state_path(&sd, "result", &pk8, "rpass"),
            json!({"runId": "rpass", "overall": "passed", "exitCode": 0}).to_string(),
        )
        .unwrap();
        assert_eq!(run_post(&r8, "pytest -q").kind, HookResultKind::Silent);
        return;
    }
    let dir = tempdir().unwrap();
    spawn_isolated(
        "post_tool_use_covers_correlation_deferral_stale_and_outcomes",
        CHILD,
        dir.path(),
        &[],
    );
}

#[test]
fn guards_unit_branches_are_thoroughly_exercised() {
    let now = Utc::now();
    let snap = vec![
        ProcessSnapshotEntry {
            process_id: 500,
            parent_process_id: 1,
            creation_date: Some(now),
            name: "p".into(),
            executable_path: String::new(),
            command_line: String::new(),
        },
        ProcessSnapshotEntry {
            process_id: 501,
            parent_process_id: 1,
            creation_date: None,
            name: "p2".into(),
            executable_path: String::new(),
            command_line: String::new(),
        },
    ];
    let ts = now.to_rfc3339();
    assert!(test_active_marker_owner_live(
        &json!({"pid": "500", "ownerProcessStartUtc": ts}),
        &snap
    ));
    for dead in [
        json!({"ownerPid": 0, "ownerProcessStartUtc": ts}),
        json!({"ownerPid": "bad", "ownerProcessStartUtc": ts}),
        json!({"ownerPid": 500}),
        json!({"ownerPid": 999, "ownerProcessStartUtc": ts}),
        json!({"ownerPid": 501, "ownerProcessStartUtc": ts}),
        json!({"ownerPid": 500, "ownerProcessStartUtc": (now - Duration::seconds(5)).to_rfc3339()}),
    ] {
        assert!(!test_active_marker_owner_live(&dead, &snap), "{dead}");
    }
    #[cfg(not(windows))]
    if let Some(live) = get_process_snapshot(5)
        && let Some(me) = live.iter().find(|e| e.process_id == std::process::id())
        && let Some(start) = me.creation_date
    {
        let bad_exe = json!({"ownerPid": me.process_id, "ownerProcessStartUtc": start.to_rfc3339(), "ownerExecutablePath": "/definitely/not/me"});
        assert!(!test_active_marker_owner_live(&bad_exe, &live));
    }

    let entries = vec![StateEntry {
        doc: json!({"ownerPid": 500, "ownerProcessStartUtc": ts, "runId": "R1", "projectFingerprint": "PF", "commandFingerprint": "CF"}),
        path: "a.json".into(),
        age_minutes: 0.1,
        mtime_utc: Some(now),
    }];
    assert!(get_deferring_active_run(&entries, "r1", "", "", None, &snap).is_some());
    assert!(
        get_deferring_active_run(&entries, "", "", "", Some(&json!({"runId": "R1"})), &snap)
            .is_some()
    );
    assert!(get_deferring_active_run(&entries, "", "cf", "pf", None, &snap).is_some());
    assert!(get_deferring_active_run(&entries, "", "", "pf", None, &snap).is_none());
    assert!(get_deferring_active_run(&entries, "r1", "", "", None, &[]).is_none());

    assert_eq!(get_bound_execution_session_id(&json!({})), "");
    assert_eq!(
        get_bound_execution_session_id(&json!({"session_id": "s1"})),
        ""
    );
    assert_eq!(
        get_bound_execution_session_id(
            &json!({"session_id": "s1", "tool_input": {"session_id": "", "sessionId": "exec-2", "client_session_id": "s1"}})
        ),
        "exec-2"
    );
    assert_eq!(
        get_bound_execution_session_id(
            &json!({"session_id": "s1", "tool_input": {"session_id": 99}})
        ),
        "99"
    );

    assert!(test_token_in("\"--headed\"", &["--headed"]) && !test_token_in("quiet", &["--headed"]));
    assert!(get_visible_invocation_finding(&[]).is_none());
    for silent in [
        "Start-Process pytest -Wait",
        "Start-Process pytest -NoNewWindow",
        "Start-Process pytest -WindowStyle Hidden",
    ] {
        assert!(
            get_visible_invocation_finding(&tokenize_command(silent)).is_none(),
            "{silent}"
        );
    }
    let sp = get_visible_invocation_finding(&tokenize_command(
        "Start-Process -FilePath pytest -ArgumentList '-q'",
    ))
    .unwrap();
    assert_eq!(sp.inner_tokens.unwrap().len(), 2);
    for vis in [
        "node --no-headless test.js",
        "cmd.exe /k start",
        "powershell.exe -NoExit",
    ] {
        assert!(
            get_visible_invocation_finding(&tokenize_command(vis)).is_some(),
            "{vis}"
        );
    }

    assert!(
        test_runner_image_token("other,Runner.Worker.exe") && test_runner_image_token("runner?*")
    );
    assert!(!test_runner_image_token("   "));
    assert!(
        test_runner_service_wildcard("actions.runner.foo?")
            && !test_runner_service_wildcard("actions.runner.exact")
    );
    assert_eq!(
        get_runner_segment_program_index(&tokenize_command(
            "& sudo -u root -x wsl -d Ubuntu --cd /a -- echo"
        )),
        11
    );
    assert_eq!(
        get_runner_segment_program_index(&tokenize_command("wsl -d Ubuntu")),
        0
    );
    assert_eq!(get_runner_segment_program_index(&tokenize_command("&")), -1);
    assert_eq!(get_runner_repository_slug("/opt/--My Repo--///"), "my-repo");
    assert!(get_runner_stop_replacement("", false).contains(".ci-runner-win\\*"));
    assert!(get_runner_stop_replacement(r"C:\a[b]*?'c", false).contains("`["));

    for cmd in [
        "stop-process -Name Runner*",
        "get-process Runner* | spps",
        "pkill -f runner.listener",
        "killall run.sh",
        "stop-service actions.runner.*",
        "get-service actions.runner.* | restart-service",
        "sc stop actions.runner.*",
        "net stop actions.runner.*",
        "systemctl kill actions.runner.*",
    ] {
        assert!(
            get_runner_stop_finding(&tokenize_command(cmd), "/opt/demo").is_some_and(|f| f.deny),
            "{cmd}"
        );
    }
    assert!(
        get_runner_stop_finding(
            &tokenize_command("pkill -f /srv/ci/runners/demo/run.sh"),
            "/opt/demo"
        )
        .is_none()
    );
    assert!(
        get_runner_stop_finding(&tokenize_command("wsl --terminate Ubuntu"), "/opt/demo")
            .is_some_and(|f| !f.deny)
    );
}
