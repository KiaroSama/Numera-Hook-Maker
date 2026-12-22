use std::collections::HashMap;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use nhm_core::clock::{Duration, Utc};
use nhm_core::hash::short_hash;
use nhm_hooks::ci_status_check::{
    api::{
        CiRuntimeCtx, dotnet_to_lower_invariant, is_pos_int, is_sha_hex, json_id_or_str, json_str,
        match_github_url_slug, read_ci_workload_collection, run_command_bounded, run_command_raw,
        run_command_raw_text,
    },
    blocker::{
        CiBlockContext, EmptyRunsTarget, ExternalBlockerTarget, ExternalRecheckOutcome,
        ExternalRecheckTarget, emit_external_blocker_context, handle_empty_runs_branch,
        recheck_external_blocker,
    },
    cli::invoke_ci_wait_command,
    execute,
    wait_state::{
        WaitAction, WaitTerminalTarget, get_ci_wait_path, save_ci_state, try_resolve_wait_terminal,
        update_ci_wait_receipt,
    },
    workload_eval::CiRunSnapshot,
};
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use serde_json::json;

const REPO: &str = "Acme/Fixture";

fn write(root: &Path, rel: &str, body: impl AsRef<[u8]>) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

fn git(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(cwd)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", cwd.join("unused-git-cfg"))
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.autocrlf=false",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn setup_pushed_repo(dir: &Path, name: &str, files: &[(&str, &str)]) -> (PathBuf, String) {
    let work = dir.join(name);
    fs::create_dir_all(&work).unwrap();
    git(&work, &["init", "-b", "main", "--object-format=sha1"]);
    git(
        &work,
        &[
            "remote",
            "add",
            "origin",
            &format!("https://github.com/{REPO}.git"),
        ],
    );
    for (rel, body) in files {
        write(&work, rel, body);
    }
    git(&work, &["add", "."]);
    git(&work, &["commit", "-m", "init"]);
    let sha = git(&work, &["rev-parse", "HEAD"]);
    git(&work, &["update-ref", "refs/remotes/origin/main", &sha]);
    git(&work, &["config", "branch.main.remote", "origin"]);
    git(&work, &["config", "branch.main.merge", "refs/heads/main"]);
    (work, sha)
}

fn state_dir_for(sandbox: &Path) -> PathBuf {
    sandbox.join("localdata").join("HookMaker").join("state")
}

fn state_key_for(cwd: &str) -> String {
    short_hash(&format!(
        "{}|{}",
        dotnet_to_lower_invariant(cwd),
        dotnet_to_lower_invariant(REPO)
    ))
}

fn run_isolated(test_name: &str, sentinel: &str, root: &Path, extra_env: &[(&str, &Path)]) {
    fs::create_dir_all(root.join("tmp")).unwrap();
    let mut cmd = Command::new(env::current_exe().unwrap());
    cmd.args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(sentinel, root)
        .env("LOCALAPPDATA", root.join("localdata"))
        .env("APPDATA", root.join("appdata"))
        .env("XDG_DATA_HOME", root.join("xdgdata"))
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("TMPDIR", root.join("tmp"))
        .env("TEMP", root.join("tmp"))
        .env("TMP", root.join("tmp"))
        .env("HOOKMAKER_ROOT", root.join("hmroot"))
        .env("HOOKMAKER_STATE_DIR", state_dir_for(root))
        .env("NHM_CLIENT", "claude");
    for (k, v) in extra_env {
        if *k == "EXTRA_BIN" {
            let old = env::var_os("PATH").unwrap_or_default();
            let joined =
                env::join_paths(std::iter::once(v.to_path_buf()).chain(env::split_paths(&old)))
                    .unwrap();
            cmd.env("PATH", joined);
        } else {
            cmd.env(k, v);
        }
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn empty_snap(fp: &str) -> CiRunSnapshot {
    CiRunSnapshot {
        runs: Vec::new(),
        auxiliary_runs: Vec::new(),
        pending_runs: Vec::new(),
        approval_runs: Vec::new(),
        failed_runs: Vec::new(),
        infra_runs: Vec::new(),
        billing_runs: Vec::new(),
        fingerprint: fp.to_owned(),
        all_success: false,
        provenance: None,
        checks_complete: true,
        commit_checks_safe: true,
        workload_reason: String::new(),
        private_dual_proof: false,
    }
}

fn make_ctx(state_dir: &Path, cwd: &str, sid: &str) -> CiRuntimeCtx {
    let input = HookInput::from_value(json!({"session_id": sid})).unwrap();
    CiRuntimeCtx::new(30, &state_dir.to_string_lossy(), cwd, REPO, &input)
}

#[test]
fn execute_handles_wait_receipt_external_blocker_and_cached_state_cross_platform() {
    const CHILD: &str = "NHM_COV_W2_CI_STATE";
    if let Some(sandbox) = child_root::resolve(CHILD) {
        let s = Path::new(&sandbox);
        fs::create_dir_all(s.join("tmp")).unwrap();
        let state = state_dir_for(s);
        fs::create_dir_all(&state).unwrap();

        let (work, sha) = setup_pushed_repo(s, "repo", &[("README.md", "hello\n")]);
        let cwd = work.to_string_lossy().into_owned();
        let key = state_key_for(&cwd);
        let wait_path = get_ci_wait_path(&state, REPO, &sha);
        let ext_path = state.join(format!("CiStatusCheck-External-{key}.txt"));
        let state_path = state.join(format!("CiStatusCheck-{key}.txt"));

        let stop_input = HookInput::from_value(json!({
            "hook_event_name": "Stop",
            "cwd": cwd,
            "session_id": "sess-w2-state"
        }))
        .unwrap();

        // Corrupt wait receipt -> Silent.
        fs::write(&wait_path, "{broken").unwrap();
        assert_eq!(
            execute(&stop_input, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Expired pending wait receipt -> Observe resolves to deadline Advisory.
        let first = Utc::now() - Duration::from_mins(40);
        let due = first + Duration::from_mins(30);
        fs::write(
            &wait_path,
            json!({
                "schema": 1,
                "sha": sha,
                "firstUtc": first.to_rfc3339(),
                "deadlineUtc": due.to_rfc3339(),
                "outcome": "pending",
                "ownerPid": 0,
                "ownerStartedUtc": "",
                "heartbeatUtc": "",
                "continued": false,
                "reporter": ""
            })
            .to_string(),
        )
        .unwrap();
        let deadline_out = execute(&stop_input, Some(ClientId::Claude));
        assert_eq!(deadline_out.kind, HookResultKind::Advisory);
        assert!(
            deadline_out.message.contains("deadline"),
            "{}",
            deadline_out.message
        );
        let _ = fs::remove_file(&wait_path);

        // Owner-lost pending wait receipt (current PID with wrong start time).
        let now_first = Utc::now() - Duration::from_mins(2);
        fs::write(
            &wait_path,
            json!({
                "schema": 1,
                "sha": sha,
                "firstUtc": now_first.to_rfc3339(),
                "deadlineUtc": (now_first + Duration::from_mins(30)).to_rfc3339(),
                "outcome": "pending",
                "ownerPid": std::process::id(),
                "ownerStartedUtc": (now_first - Duration::from_hours(5)).to_rfc3339(),
                "heartbeatUtc": Utc::now().to_rfc3339(),
                "continued": false,
                "reporter": ""
            })
            .to_string(),
        )
        .unwrap();
        let lost_out = execute(&stop_input, Some(ClientId::Claude));
        assert_eq!(lost_out.kind, HookResultKind::Advisory);
        assert!(
            lost_out.message.contains("watcher lost"),
            "{}",
            lost_out.message
        );
        let _ = fs::remove_file(&wait_path);

        // Recent external blocker -> Advisory once, then Silent deduplicated.
        let now_iso = Utc::now().to_rfc3339();
        fs::write(
            &ext_path,
            format!(
                "{sha}\n{REPO}\ngithub-outage\nstatus page outage\n{now_iso}\nfp1\n{now_iso}\n"
            ),
        )
        .unwrap();
        let ext_out = execute(&stop_input, Some(ClientId::Claude));
        assert_eq!(ext_out.kind, HookResultKind::Advisory);
        assert!(
            ext_out.message.contains("external blocker"),
            "{}",
            ext_out.message
        );
        assert_eq!(
            execute(&stop_input, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Mismatched external blocker is cleaned up, then failed state within cooldown blocks.
        fs::write(&ext_path, "invalid\n").unwrap();
        fs::write(&state_path, format!("{sha}\nfailed\n{now_iso}\n")).unwrap();
        let failed_out = execute(&stop_input, Some(ClientId::Claude));
        assert_eq!(failed_out.kind, HookResultKind::Advisory);
        assert!(
            failed_out.message.contains("failed"),
            "{}",
            failed_out.message
        );
        assert!(!ext_path.exists());

        // Clear state and verify pending state with unavailable gh returns Block or Silent.
        fs::write(&state_path, format!("{sha}\npending\n{now_iso}\n")).unwrap();
        let pend_out = execute(&stop_input, Some(ClientId::Claude));
        assert!(
            matches!(
                pend_out.kind,
                HookResultKind::Block | HookResultKind::Advisory
            ),
            "{:?}: {}",
            pend_out.kind,
            pend_out.message
        );
        return;
    }
    let dir = tempfile::TempDir::new().unwrap();
    run_isolated(
        "execute_handles_wait_receipt_external_blocker_and_cached_state_cross_platform",
        CHILD,
        dir.path(),
        &[],
    );
}

#[test]
fn cli_wait_deadline_wait_terminal_and_api_helpers_cross_platform() {
    let dir = tempfile::TempDir::new().unwrap();
    let state = dir.path().join("state");
    fs::create_dir_all(&state).unwrap();
    let (work, sha) = setup_pushed_repo(dir.path(), "repo", &[("README.md", "hi\n")]);
    let cwd = work.to_string_lossy().into_owned();
    let policy = dir.path().join("policy.json");

    // Pre-create wait receipt whose deadline is 2s from now -> secs < 5 triggers deadline without gh.
    let wait_path = get_ci_wait_path(&state, REPO, &sha);
    let first = Utc::now() - Duration::from_secs(30 * 60 - 2);
    let due = first + Duration::from_mins(30);
    fs::write(
        &wait_path,
        json!({
            "schema": 1,
            "sha": sha,
            "firstUtc": first.to_rfc3339(),
            "deadlineUtc": due.to_rfc3339(),
            "outcome": "pending",
            "ownerPid": 0,
            "ownerStartedUtc": "",
            "heartbeatUtc": "",
            "continued": false,
            "reporter": ""
        })
        .to_string(),
    )
    .unwrap();
    let (code, msg) = invoke_ci_wait_command(&cwd, &sha, &state, &policy).unwrap_err();
    assert_eq!(code, 1);
    assert!(msg.contains("deadline"), "{msg}");

    // Wait terminal resolution when receipt is already closed with different outcome.
    let state_path = state.join("state.txt");
    let mut ctx = make_ctx(&state, &cwd, "sess-wt");
    assert!(!save_ci_state(
        &state_path,
        &sha,
        REPO,
        "verified",
        "ci-green",
        None
    ));
    assert!(save_ci_state(
        &state_path,
        &sha,
        REPO,
        "verified",
        "no-ci",
        None
    ));
    let wt = WaitTerminalTarget {
        wait_path: &wait_path,
        state_path: &state_path,
        cwd: &cwd,
        sha: &sha,
        repo_slug: REPO,
        remote_branch: "main",
        outcome: "success",
        snapshot: None,
    };
    assert!(try_resolve_wait_terminal(&mut ctx, &wt, "Stop", Some(ClientId::Claude)).is_none());

    // Claim + close transition directly through update_ci_wait_receipt.
    let wp2 = get_ci_wait_path(&state, "Other/Repo", &sha);
    let pid_u32 = std::process::id();
    let started = nhm_core::process_tree::get_process_snapshot(5)
        .and_then(|snap| {
            snap.into_iter()
                .find(|e| e.process_id == pid_u32)
                .and_then(|e| e.creation_date)
        })
        .unwrap_or_else(Utc::now);
    let claimed = update_ci_wait_receipt(
        &wp2,
        &sha,
        WaitAction::Claim {
            owner_pid: i64::from(pid_u32),
            owner_started: started,
        },
    );
    assert!(claimed.ok && claimed.admitted);
    let closed = update_ci_wait_receipt(
        &wp2,
        &sha,
        WaitAction::Close {
            owner_pid: i64::from(pid_u32),
            owner_started: Some(started),
            outcome: "failed",
        },
    );
    assert!(closed.ok && closed.admitted);
    assert_eq!(closed.receipt.unwrap().outcome, "failed");

    // API helper coverage.
    assert_eq!(
        dotnet_to_lower_invariant("AB\u{0130}\u{017F}"),
        "ab\u{0130}\u{017F}"
    );
    assert!(is_pos_int("42"));
    assert!(!is_pos_int("0"));
    assert!(!is_pos_int("01"));
    assert!(!is_pos_int(""));
    assert!(is_sha_hex(&sha));
    assert!(is_sha_hex(&"a".repeat(64)));
    assert!(!is_sha_hex("xyz"));
    assert!(match_github_url_slug(
        "https://github.com/Acme/Fixture.git",
        REPO
    ));
    assert!(match_github_url_slug(
        "git@github.com:Acme/Fixture.git",
        REPO
    ));
    assert!(match_github_url_slug(
        "ssh://git@github.com/Acme/Fixture",
        REPO
    ));
    assert!(!match_github_url_slug(
        "https://gitlab.com/Acme/Fixture.git",
        REPO
    ));
    assert_eq!(json_str(Some(&json!(true))), "True");
    assert_eq!(json_str(Some(&json!(false))), "False");
    assert_eq!(json_str(Some(&json!(99))), "99");
    assert_eq!(json_id_or_str(Some(&json!(true))), "");
    assert_eq!(json_id_or_str(Some(&json!(7))), "7");
    let (nok, ncode, _) = run_command_bounded("nonexistent-nhm-cmd-xyz", &[], None, 1, &[]);
    assert!(!nok && ncode == 127);
    let (rok, rcode, rlines) = run_command_raw("git", &["--version"], None, 5);
    assert!(rok && rcode == 0 && !rlines.is_empty());
    let (tok, tcode, ttext) = run_command_raw_text("git", &["--version"], None, 5);
    assert!(tok && tcode == 0 && ttext.contains("git"));
    assert!(
        read_ci_workload_collection(
            &mut ctx,
            "repos/Acme/Fixture/actions/runs?page=1&per_page=50",
            "workflow_runs",
            "id",
            ""
        )
        .is_none()
    );
    assert!(
        read_ci_workload_collection(
            &mut ctx,
            "repos/Acme/Fixture/actions/runs?per_page=25",
            "workflow_runs",
            "id",
            ""
        )
        .is_none()
    );
}

#[test]
fn blocker_empty_runs_and_recheck_branches_cross_platform() {
    const CHILD: &str = "NHM_COV_W2_CI_BLOCKER";
    let Some(sandbox) = child_root::resolve(CHILD) else {
        let dir = tempfile::TempDir::new().unwrap();
        run_isolated(
            "blocker_empty_runs_and_recheck_branches_cross_platform",
            CHILD,
            dir.path(),
            &[],
        );
        return;
    };
    let sandbox_path = Path::new(&sandbox);
    let state = state_dir_for(sandbox_path);
    fs::create_dir_all(&state).unwrap();
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let sha7 = &sha[..7];
    let config = HashMap::new();
    let input = HookInput::from_value(json!({"session_id": "sess-blk", "hook_event_name": "Stop"}))
        .unwrap();

    // No workflows -> silent no-ci.
    let no_wf = sandbox_path.join("no-wf");
    fs::create_dir_all(&no_wf).unwrap();
    let no_wf_str = no_wf.to_string_lossy().into_owned();
    let state_path = state.join("s.txt");
    let wait_path = state.join("w.json");
    let ext_path = state.join("ext.txt");
    let notice_path = state.join("notice.txt");
    let policy_path = state.join("policy.json");
    let mut ctx = make_ctx(&state, &no_wf_str, "sess-blk");
    let bctx = CiBlockContext {
        wait_path: &wait_path,
        state_path: &state_path,
        cwd: &no_wf_str,
        sha,
        repo_slug: REPO,
        remote_branch: "main",
        config: &config,
        event_name: "Stop",
        client: Some(ClientId::Claude),
    };
    let snap = empty_snap("fp-empty");
    let empty_target = EmptyRunsTarget {
        branch: "main",
        tracking_ref: "origin/main",
        runtime_policy_path: &policy_path,
        snapshot: &snap,
        sha7,
    };
    let out_no_wf = handle_empty_runs_branch(&input, &mut ctx, &bctx, &empty_target).unwrap();
    assert_eq!(out_no_wf.kind, HookResultKind::Silent);
    assert!(fs::read_to_string(&state_path).unwrap().contains("no-ci"));

    // Security-only workflow -> unproven Block.
    let sec_wf = sandbox_path.join("sec-wf");
    write(
        &sec_wf,
        ".github/workflows/codeql.yml",
        "name: CodeQL\non: push\npermissions: {}\njobs:\n  analyze:\n    runs-on: ubuntu-latest\n    timeout-minutes: 15\n    permissions:\n      contents: read\n      security-events: write\n    steps:\n      - uses: actions/checkout@v4\n      - uses: github/codeql-action/init@v3\n        with:\n          languages: python\n          build-mode: none\n      - uses: github/codeql-action/analyze@v3\n",
    );
    let sec_str = sec_wf.to_string_lossy().into_owned();
    ctx.git_cache.insert(
        format!("{sec_str}|for-each-ref\x1f--format=%(refname:short)|%(upstream:remotename)|%(upstream:remoteref)|%(upstream:short)|%(objectname)\x1frefs/heads/main"),
        vec![format!("main|origin|refs/heads/main|origin/main|{sha}")],
    );
    ctx.git_cache.insert(
        format!("{sec_str}|remote\x1fget-url\x1forigin"),
        vec![format!("https://github.com/{REPO}.git")],
    );
    ctx.git_cache.insert(
        format!("{sec_str}|log\x1f-1\x1f--format=%B\x1f{sha}"),
        vec!["feat: code change".to_owned()],
    );
    let bctx_sec = CiBlockContext {
        cwd: &sec_str,
        ..bctx
    };
    let sec_input = HookInput::from_value(
        json!({"session_id": "sess-blk-sec", "hook_event_name": "Stop", "cwd": sec_str}),
    )
    .unwrap();
    let out_sec = handle_empty_runs_branch(&sec_input, &mut ctx, &bctx_sec, &empty_target).unwrap();
    assert_eq!(out_sec.kind, HookResultKind::Advisory);
    assert!(
        out_sec.message.contains("security-only"),
        "{}",
        out_sec.message
    );

    // Manual compliant workflow -> pending Block ("final dispatch missing").
    let man_wf = sandbox_path.join("man-wf");
    let man_yaml = "name: CI\non: [workflow_dispatch]\njobs:\n  build:\n    name: Build\n    runs-on: ubuntu-24.04\n    steps:\n      - name: Test\n        run: cargo test\n";
    write(&man_wf, ".github/workflows/ci.yml", man_yaml);
    let man_str = man_wf.to_string_lossy().into_owned();
    ctx.git_cache.insert(
        format!("{man_str}|for-each-ref\x1f--format=%(refname:short)|%(upstream:remotename)|%(upstream:remoteref)|%(upstream:short)|%(objectname)\x1frefs/heads/main"),
        vec![format!("main|origin|refs/heads/main|origin/main|{sha}")],
    );
    ctx.git_cache.insert(
        format!("{man_str}|remote\x1fget-url\x1forigin"),
        vec![format!("https://github.com/{REPO}.git")],
    );
    ctx.git_cache.insert(
        format!("{man_str}|log\x1f-1\x1f--format=%B\x1f{sha}"),
        vec!["feat: code change".to_owned()],
    );
    ctx.api_cache
        .insert(format!("repos/{REPO}"), json!({"private": false}));
    ctx.git_cache.insert(
        format!("{man_str}|ls-tree\x1f-r\x1f--name-only\x1f{sha}\x1f--\x1f.github/workflows"),
        vec![".github/workflows/ci.yml".to_owned()],
    );
    ctx.git_cache.insert(
        format!("{man_str}|show\x1f{sha}:.github/workflows/ci.yml"),
        man_yaml.trim_end().lines().map(str::to_owned).collect(),
    );
    let bctx_man = CiBlockContext {
        cwd: &man_str,
        ..bctx
    };
    let man_input = HookInput::from_value(
        json!({"session_id": "sess-blk-man", "hook_event_name": "Stop", "cwd": man_str}),
    )
    .unwrap();
    let out_man = handle_empty_runs_branch(&man_input, &mut ctx, &bctx_man, &empty_target).unwrap();
    assert_eq!(out_man.kind, HookResultKind::Advisory);
    assert!(
        out_man.message.contains("final dispatch missing"),
        "{}",
        out_man.message
    );

    // emit_external_blocker_context dedupe + expired recheck cleanup.
    let target = ExternalBlockerTarget {
        notice_path: &notice_path,
        state_dir: &state,
        classification: "github-outage",
        attempt: "fixture-attempt",
        reason: "Upstream incident confirmed",
        sha7,
        sha,
        repo_slug: REPO,
        event_name: "Stop",
        client: Some(ClientId::Claude),
    };
    let first_ctx = emit_external_blocker_context(&input, &mut ctx, &target);
    assert_eq!(first_ctx.kind, HookResultKind::Advisory);
    let dup_ctx = emit_external_blocker_context(&input, &mut ctx, &target);
    assert_eq!(dup_ctx.kind, HookResultKind::Silent);

    let settings = nhm_hooks::ci_status_check::api::CiSettings::from_env(&HashMap::new());
    let old = (Utc::now() - Duration::from_hours(48)).to_rfc3339();
    fs::write(
        &ext_path,
        format!("{sha}\n{REPO}\ngithub-outage\nold outage\n{old}\nfp\n{old}\n"),
    )
    .unwrap();
    let recheck = recheck_external_blocker(
        &input,
        &mut ctx,
        &bctx,
        &ExternalRecheckTarget {
            external_state_path: &ext_path,
            notice_path: &notice_path,
            state_dir: &state,
            settings: &settings,
            branch: "main",
            runtime_policy_path: &policy_path,
            sha7,
        },
    );
    assert!(matches!(recheck, ExternalRecheckOutcome::Prefetched(None)));
    assert!(!ext_path.exists());
}

#[path = "coverage_w2_ci/status_gh.rs"]
mod status_gh;

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
