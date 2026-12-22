use std::fs;
use std::path::Path;

use nhm_core::clock::{Duration, Utc};
use nhm_hooks::ci_status_check::{
    cli::{invoke_ci_wait_command, report_external_blocker},
    execute,
    wait_state::get_ci_wait_path,
};
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use serde_json::{Value, json};

use super::{REPO, run_isolated, setup_pushed_repo, state_dir_for, state_key_for};

fn install_fake_gh(bin: &Path) {
    fs::create_dir_all(bin).unwrap();
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = r#"#!/bin/sh
dir="$NHM_FAKE_GH_DIR"
if [ "$1" = "auth" ] && [ "$2" = "status" ]; then
  rc=0
  [ -f "$dir/auth_rc" ] && rc=$(cat "$dir/auth_rc")
  exit "$rc"
fi
if [ "$1" = "api" ]; then
  ep="$2"
  if [ "$3" = "--jq" ] && [ "$4" = ".commit.sha" ]; then
    if [ -f "$dir/tip_call" ] && [ -f "$dir/tip2" ]; then
      cat "$dir/tip2"
      rc=0
      [ -f "$dir/tip2_rc" ] && rc=$(cat "$dir/tip2_rc")
      exit "$rc"
    fi
    : > "$dir/tip_call"
    if [ -f "$dir/tip" ]; then
      cat "$dir/tip"
      rc=0
      [ -f "$dir/tip_rc" ] && rc=$(cat "$dir/tip_rc")
      exit "$rc"
    fi
    exit 1
  fi
  key=$(printf '%s' "$ep" | tr '/?=&:' '_____')
  if [ -f "$dir/$key.json" ]; then
    cat "$dir/$key.json"
    exit 0
  fi
  exit 1
fi
exit 1
"#;
        let p = bin.join("gh");
        fs::write(&p, script).unwrap();
        let mut perms = fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&p, perms).unwrap();
    }
    #[cfg(windows)]
    {
        let code = r#"
use std::{env, fs, path::Path, process};
fn rc_of(p: &Path) -> i32 {
    fs::read_to_string(p).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0)
}
fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let d_s = env::var("NHM_FAKE_GH_DIR").unwrap_or_default();
    let d = Path::new(&d_s);
    if args.get(0).map(String::as_str) == Some("auth") && args.get(1).map(String::as_str) == Some("status") {
        process::exit(rc_of(&d.join("auth_rc")));
    }
    if args.get(0).map(String::as_str) == Some("api") {
        let ep = args.get(1).map(String::as_str).unwrap_or("");
        if args.get(2).map(String::as_str) == Some("--jq") && args.get(3).map(String::as_str) == Some(".commit.sha") {
            let tip_call = d.join("tip_call");
            let tip2 = d.join("tip2");
            if tip_call.exists() && tip2.is_file() {
                print!("{}", fs::read_to_string(&tip2).unwrap_or_default());
                process::exit(rc_of(&d.join("tip2_rc")));
            }
            let _ = fs::write(&tip_call, "");
            let tip = d.join("tip");
            if tip.is_file() {
                print!("{}", fs::read_to_string(&tip).unwrap_or_default());
                process::exit(rc_of(&d.join("tip_rc")));
            }
            process::exit(1);
        }
        let key: String = ep.chars().map(|c| if "/?=&:".contains(c) { '_' } else { c }).collect();
        let jf = d.join(format!("{key}.json"));
        if jf.is_file() {
            print!("{}", fs::read_to_string(&jf).unwrap_or_default());
            process::exit(0);
        }
        process::exit(1);
    }
    process::exit(1);
}
"#;
        let src = bin.join("gh_shim.rs");
        fs::write(&src, code).unwrap();
        let rustc = "rustc";
        let st = std::process::Command::new(rustc)
            .args(["-C", "debuginfo=0", "-o"])
            .arg(bin.join("gh.exe"))
            .arg(&src)
            .status()
            .unwrap();
        assert!(st.success(), "compiling fake gh.exe failed");
    }
}

fn gh_key(ep: &str) -> String {
    ep.chars()
        .map(|c| match c {
            '/' | '?' | '=' | '&' | ':' => '_',
            other => other,
        })
        .collect::<String>()
        + ".json"
}

fn put_api(dir: &Path, ep: &str, val: &Value) {
    fs::write(dir.join(gh_key(ep)), val.to_string()).unwrap();
}

fn clear_dir(dir: &Path) {
    for e in fs::read_dir(dir).unwrap().flatten() {
        let _ = fs::remove_file(e.path());
    }
}

fn run_obj(sha: &str, id: i64, status: &str, concl: &str) -> Value {
    json!({
        "id": id,
        "workflow_id": 10,
        "check_suite_id": id + 1000,
        "run_attempt": 1,
        "name": "CI",
        "path": ".github/workflows/ci.yml",
        "event": "workflow_dispatch",
        "head_branch": "main",
        "head_sha": sha,
        "status": status,
        "conclusion": concl,
        "head_repository": {"full_name": REPO},
        "repository": {"full_name": REPO}
    })
}

fn seed_empty_checks(gh: &Path, sha: &str) {
    put_api(
        gh,
        &format!("repos/{REPO}/commits/{sha}/check-runs?filter=latest&per_page=100"),
        &json!({"total_count": 0, "check_runs": []}),
    );
    put_api(
        gh,
        &format!("repos/{REPO}/commits/{sha}/status?per_page=100"),
        &json!({"total_count": 0, "sha": sha, "statuses": []}),
    );
}

const SCAN_WF: &str = "name: Gitleaks\non: [push]\njobs:\n  scan:\n    name: Gitleaks secret scan\n    runs-on: ubuntu-24.04\n    steps:\n      - name: Scan\n        run: echo ok\n";

fn seed_green_public(gh: &Path, sha: &str, run_id: i64, check_id: i64) {
    let done_at = (Utc::now() - Duration::from_secs(60)).to_rfc3339();
    let scan_id = run_id + 10000;
    let scan_check_id = check_id + 10000;
    let mut scan = run_obj(sha, scan_id, "completed", "success");
    scan["path"] = json!(".github/workflows/gitleaks.yml");
    scan["workflow_id"] = json!(20);
    scan["event"] = json!("push");
    scan["name"] = json!("Gitleaks");
    put_api(
        gh,
        &format!("repos/{REPO}/actions/runs?head_sha={sha}&per_page=50"),
        &json!({"total_count": 2, "workflow_runs": [run_obj(sha, run_id, "completed", "success"), scan]}),
    );
    put_api(
        gh,
        &format!("repos/{REPO}/actions/runs/{scan_id}/attempts/1/jobs?per_page=100"),
        &json!({
            "total_count": 1, "jobs":[{"id":201,"run_id":scan_id,"run_attempt":1,"head_sha":sha,
            "name":"Gitleaks secret scan","status":"completed","conclusion":"success","labels":["ubuntu-24.04"],
            "check_run_url":format!("https://api.github.com/repos/{REPO}/check-runs/{scan_check_id}"),
            "completed_at":done_at,"steps":[{"number":1,"name":"Scan","status":"completed","conclusion":"success","completed_at":done_at}]}]
        }),
    );
    put_api(
        gh,
        &format!("repos/{REPO}/actions/runs/{run_id}/attempts/1/jobs?per_page=100"),
        &json!({
            "total_count": 1,
            "jobs": [{
                "id": 200,
                "run_id": run_id,
                "run_attempt": 1,
                "head_sha": sha,
                "name": "Build",
                "status": "completed",
                "conclusion": "success",
                "labels": ["ubuntu-24.04"],
                "check_run_url": format!("https://api.github.com/repos/{REPO}/check-runs/{check_id}"),
                "completed_at": done_at,
                "steps": [{
                    "number": 1,
                    "name": "Run tests",
                    "status": "completed",
                    "conclusion": "success",
                    "completed_at": done_at
                }]
            }]
        }),
    );
    put_api(
        gh,
        &format!("repos/{REPO}/commits/{sha}/check-runs?filter=latest&per_page=100"),
        &json!({
            "total_count": 2,
            "check_runs": [{"id":scan_check_id,"name":"Gitleaks secret scan","head_sha":sha,"status":"completed","conclusion":"success","completed_at":done_at},{
                "id": check_id,
                "name": "Build",
                "head_sha": sha,
                "status": "completed",
                "conclusion": "success",
                "completed_at": done_at
            }]
        }),
    );
    put_api(
        gh,
        &format!("repos/{REPO}/commits/{sha}/status?per_page=100"),
        &json!({"total_count": 0, "sha": sha, "statuses": []}),
    );
    put_api(
        gh,
        &format!("repos/{REPO}"),
        &json!({"full_name": REPO, "private": false, "visibility": "public"}),
    );
}

#[test]
fn execute_covers_all_end_to_end_gh_outcomes() {
    const CHILD: &str = "NHM_COV_W2_CI_EXEC_GH";
    if let Some(sandbox) = child_root::resolve(CHILD) {
        let s = Path::new(&sandbox);
        let gh = s.join("gh-data");
        let state = state_dir_for(s);
        fs::create_dir_all(&gh).unwrap();
        fs::create_dir_all(&state).unwrap();
        fs::create_dir_all(s.join("tmp")).unwrap();

        let wf = "name: CI\non: [workflow_dispatch]\njobs:\n  build:\n    name: Build\n    runs-on: ubuntu-24.04\n    steps:\n      - name: Run tests\n        run: echo ok\n";
        let (work, sha) = setup_pushed_repo(
            s,
            "repo",
            &[
                (".github/workflows/ci.yml", wf),
                (".github/workflows/gitleaks.yml", SCAN_WF),
                (
                    "Cargo.toml",
                    "[package]\nname = \"fx\"\nversion = \"0.1.0\"\n",
                ),
            ],
        );
        let cwd = work.to_string_lossy().into_owned();
        let key = state_key_for(&cwd);
        let wait_path = get_ci_wait_path(&state, REPO, &sha);
        let state_path = state.join(format!("CiStatusCheck-{key}.txt"));
        let ext_path = state.join(format!("CiStatusCheck-External-{key}.txt"));
        let stop_input = HookInput::from_value(json!({
            "hook_event_name": "Stop",
            "cwd": cwd,
            "session_id": "sess-gh-exec"
        }))
        .unwrap();
        let runs_ep = format!("repos/{REPO}/actions/runs?head_sha={sha}&per_page=50");

        // 1. pending_runs -> Block (watch-pending).
        put_api(
            &gh,
            &runs_ep,
            &json!({"total_count": 1, "workflow_runs": [run_obj(&sha, 100, "in_progress", "")]}),
        );
        seed_empty_checks(&gh, &sha);
        let out_pend = execute(&stop_input, Some(ClientId::Claude));
        assert_eq!(out_pend.kind, HookResultKind::Advisory);
        assert!(
            out_pend.message.contains("wait-for-ci"),
            "{}",
            out_pend.message
        );
        let _ = fs::remove_file(&wait_path);
        let _ = fs::remove_file(&state_path);

        // 2. approval_runs -> Advisory (approval-required).
        clear_dir(&gh);
        put_api(
            &gh,
            &runs_ep,
            &json!({"total_count": 1, "workflow_runs": [run_obj(&sha, 101, "waiting", "")]}),
        );
        seed_empty_checks(&gh, &sha);
        let out_app = execute(&stop_input, Some(ClientId::Claude));
        assert_eq!(out_app.kind, HookResultKind::Advisory);
        assert!(
            out_app.message.contains("approval required"),
            "{}",
            out_app.message
        );
        let _ = fs::remove_file(&wait_path);
        let _ = fs::remove_file(&state_path);

        // 3. failed_runs -> Block (FAILED:).
        clear_dir(&gh);
        put_api(
            &gh,
            &runs_ep,
            &json!({"total_count": 1, "workflow_runs": [run_obj(&sha, 102, "completed", "failure")]}),
        );
        seed_empty_checks(&gh, &sha);
        put_api(
            &gh,
            &format!("repos/{REPO}/commits/{sha}/check-runs?per_page=100&page=1"),
            &json!({"total_count": 0, "check_runs": []}),
        );
        let out_fail = execute(&stop_input, Some(ClientId::Claude));
        assert_eq!(out_fail.kind, HookResultKind::Advisory);
        assert!(out_fail.message.contains("FAILED:"), "{}", out_fail.message);
        let _ = fs::remove_file(&wait_path);
        let _ = fs::remove_file(&state_path);

        // 4. infra_runs -> Block (Abnormal:).
        clear_dir(&gh);
        put_api(
            &gh,
            &runs_ep,
            &json!({"total_count": 1, "workflow_runs": [run_obj(&sha, 103, "completed", "cancelled")]}),
        );
        seed_empty_checks(&gh, &sha);
        let out_infra = execute(&stop_input, Some(ClientId::Claude));
        assert_eq!(out_infra.kind, HookResultKind::Advisory);
        assert!(
            out_infra.message.contains("Abnormal:"),
            "{}",
            out_infra.message
        );
        let _ = fs::remove_file(&wait_path);
        let _ = fs::remove_file(&state_path);

        // 5. billing_runs -> Advisory (account-billing) and writes external state file.
        clear_dir(&gh);
        put_api(
            &gh,
            &runs_ep,
            &json!({"total_count": 1, "workflow_runs": [run_obj(&sha, 104, "completed", "failure")]}),
        );
        seed_empty_checks(&gh, &sha);
        put_api(
            &gh,
            &format!("repos/{REPO}/commits/{sha}/check-runs?per_page=100&page=1"),
            &json!({"total_count": 1, "check_runs": [{"id":500,"head_sha":sha,"check_suite":{"id":1104},"output":{"annotations_count":1},"conclusion":"failure"}]}),
        );
        put_api(
            &gh,
            &format!("repos/{REPO}/check-runs/500/annotations?per_page=100&page=1"),
            &json!([{"annotation_level": "failure", "message": "Your payments have failed"}]),
        );
        let out_bill = execute(&stop_input, Some(ClientId::Claude));
        assert_eq!(out_bill.kind, HookResultKind::Advisory);
        assert!(
            out_bill.message.contains("account-billing"),
            "{}",
            out_bill.message
        );
        assert!(ext_path.is_file());
        let _ = fs::remove_file(&ext_path);
        let _ = fs::remove_file(&wait_path);
        let _ = fs::remove_file(&state_path);

        // 6. private repo without enrollment -> Block (workload_reason).
        clear_dir(&gh);
        seed_green_public(&gh, &sha, 105, 501);
        put_api(
            &gh,
            &format!("repos/{REPO}"),
            &json!({"full_name": REPO, "private": true, "visibility": "private"}),
        );
        let out_priv = execute(&stop_input, Some(ClientId::Claude));
        assert_eq!(out_priv.kind, HookResultKind::Advisory);
        assert!(
            out_priv.message.contains("Private CI UNVERIFIED"),
            "{}",
            out_priv.message
        );
        let _ = fs::remove_file(&wait_path);
        let _ = fs::remove_file(&state_path);

        // 7. public green -> visibility reminder Advisory, then coverage Advisory, then Silent.
        clear_dir(&gh);
        seed_green_public(&gh, &sha, 106, 502);
        let g1 = execute(&stop_input, Some(ClientId::Claude));
        assert_eq!(g1.kind, HookResultKind::Advisory);
        let g2 = execute(&stop_input, Some(ClientId::Claude));
        assert_eq!(g2.kind, HookResultKind::Advisory);
        assert!(g2.message.contains("CI coverage"), "{}", g2.message);
        let g3 = execute(&stop_input, Some(ClientId::Claude));
        assert_eq!(g3.kind, HookResultKind::Silent);

        // 8. Gitleaks workflow skip defect -> Block.
        let (gl_work, gl_sha) = setup_pushed_repo(
            s,
            "gl-repo",
            &[(
                ".github/workflows/gitleaks.yml",
                "name: Gitleaks\non: [push]\njobs:\n  scan:\n    if: false\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo ok\n",
            )],
        );
        clear_dir(&gh);
        put_api(
            &gh,
            &format!("repos/{REPO}/actions/runs?head_sha={gl_sha}&per_page=50"),
            &json!({"total_count": 0, "workflow_runs": []}),
        );
        seed_empty_checks(&gh, &gl_sha);
        let gl_in = HookInput::from_value(json!({
            "hook_event_name": "Stop",
            "cwd": gl_work,
            "session_id": "sess-gl"
        }))
        .unwrap();
        let out_gl = execute(&gl_in, Some(ClientId::Claude));
        assert_eq!(out_gl.kind, HookResultKind::Block);
        assert!(
            out_gl.message.contains("Gitleaks workflow defect"),
            "{}",
            out_gl.message
        );

        // 9. Empty runs with manual workflow -> Block (final dispatch missing).
        let (man_work, man_sha) =
            setup_pushed_repo(s, "man-repo", &[(".github/workflows/ci.yml", wf)]);
        clear_dir(&gh);
        put_api(
            &gh,
            &format!("repos/{REPO}/actions/runs?head_sha={man_sha}&per_page=50"),
            &json!({"total_count": 0, "workflow_runs": []}),
        );
        seed_empty_checks(&gh, &man_sha);
        let man_in = HookInput::from_value(json!({
            "hook_event_name": "Stop",
            "cwd": man_work,
            "session_id": "sess-man"
        }))
        .unwrap();
        let out_man = execute(&man_in, Some(ClientId::Claude));
        assert_eq!(out_man.kind, HookResultKind::Advisory);
        assert!(
            out_man.message.contains("final dispatch missing")
                || out_man
                    .message
                    .contains("attach one silent background watcher"),
            "{}",
            out_man.message
        );
        return;
    }
    let dir = tempfile::TempDir::new().unwrap();
    let bin = dir.path().join("bin");
    let gh = dir.path().join("gh-data");
    install_fake_gh(&bin);
    fs::create_dir_all(&gh).unwrap();
    run_isolated(
        "status_gh::execute_covers_all_end_to_end_gh_outcomes",
        CHILD,
        dir.path(),
        &[("EXTRA_BIN", &bin), ("NHM_FAKE_GH_DIR", &gh)],
    );
}

#[test]
fn cli_wait_and_report_external_blocker_cover_full_gh_paths() {
    const CHILD: &str = "NHM_COV_W2_CI_CLI_GH";
    if let Some(sandbox) = child_root::resolve(CHILD) {
        let s = Path::new(&sandbox);
        let gh = s.join("gh-data");
        let state = state_dir_for(s);
        let policy = s.join("policy.json");
        fs::create_dir_all(&gh).unwrap();
        fs::create_dir_all(&state).unwrap();
        fs::create_dir_all(s.join("tmp")).unwrap();
        let wf = "name: CI\non: [workflow_dispatch]\njobs:\n  build:\n    name: Build\n    runs-on: ubuntu-24.04\n    steps:\n      - name: Run tests\n        run: echo ok\n";
        let (work, sha) = setup_pushed_repo(
            s,
            "repo",
            &[
                (".github/workflows/ci.yml", wf),
                (".github/workflows/gitleaks.yml", SCAN_WF),
            ],
        );
        let cwd = work.to_string_lossy().into_owned();
        let wp = get_ci_wait_path(&state, REPO, &sha);
        let other_sha = "1111111111111111111111111111111111111111";

        // tip empty -> unverified.
        let (_, m1) = invoke_ci_wait_command(&cwd, &sha, &state, &policy).unwrap_err();
        assert!(m1.contains("UNVERIFIED"), "{m1}");
        let _ = fs::remove_file(&wp);

        // tip moved -> tip-moved.
        clear_dir(&gh);
        fs::write(gh.join("tip"), other_sha).unwrap();
        let (_, m2) = invoke_ci_wait_command(&cwd, &sha, &state, &policy).unwrap_err();
        assert!(m2.contains("remote tip moved"), "{m2}");
        let _ = fs::remove_file(&wp);

        // tip ok, success run, tip2 empty -> unverified.
        clear_dir(&gh);
        fs::write(gh.join("tip"), &sha).unwrap();
        fs::write(gh.join("tip2"), "").unwrap();
        seed_green_public(&gh, &sha, 200, 600);
        let (_, m3) = invoke_ci_wait_command(&cwd, &sha, &state, &policy).unwrap_err();
        assert!(m3.contains("UNVERIFIED"), "{m3}");
        let _ = fs::remove_file(&wp);

        // tip ok, success run, tip2 moved -> tip-moved.
        clear_dir(&gh);
        fs::write(gh.join("tip"), &sha).unwrap();
        fs::write(gh.join("tip2"), other_sha).unwrap();
        seed_green_public(&gh, &sha, 201, 601);
        let (_, m4) = invoke_ci_wait_command(&cwd, &sha, &state, &policy).unwrap_err();
        assert!(m4.contains("remote tip moved"), "{m4}");
        let _ = fs::remove_file(&wp);

        // tip ok, success run, tip2 ok -> Ok!
        clear_dir(&gh);
        fs::write(gh.join("tip"), &sha).unwrap();
        fs::write(gh.join("tip2"), &sha).unwrap();
        seed_green_public(&gh, &sha, 202, 602);
        let ok_msg = invoke_ci_wait_command(&cwd, &sha, &state, &policy).unwrap();
        assert!(!ok_msg.is_empty());

        // report_external_blocker paths.
        clear_dir(&gh);
        fs::write(gh.join("auth_rc"), "1").unwrap();
        let e_unauth = report_external_blocker(
            &cwd,
            "github-outage",
            "status outage details",
            &state,
            &policy,
        )
        .unwrap_err();
        assert!(e_unauth.contains("UNKNOWN"), "{e_unauth}");

        clear_dir(&gh);
        seed_green_public(&gh, &sha, 203, 603);
        let e_green = report_external_blocker(
            &cwd,
            "github-outage",
            "status outage details",
            &state,
            &policy,
        )
        .unwrap_err();
        assert!(e_green.contains("unnecessary"), "{e_green}");

        clear_dir(&gh);
        put_api(
            &gh,
            &format!("repos/{REPO}/actions/runs?head_sha={sha}&per_page=50"),
            &json!({"total_count": 1, "workflow_runs": [run_obj(&sha, 204, "completed", "failure")]}),
        );
        seed_empty_checks(&gh, &sha);
        put_api(
            &gh,
            &format!("repos/{REPO}/commits/{sha}/check-runs?per_page=100&page=1"),
            &json!({"total_count": 0, "check_runs": []}),
        );
        let e_fail = report_external_blocker(
            &cwd,
            "github-outage",
            "status outage details",
            &state,
            &policy,
        )
        .unwrap_err();
        assert!(e_fail.contains("COMPLETED failure"), "{e_fail}");

        clear_dir(&gh);
        put_api(
            &gh,
            &format!("repos/{REPO}/actions/runs?head_sha={sha}&per_page=50"),
            &json!({"total_count": 0, "workflow_runs": []}),
        );
        seed_empty_checks(&gh, &sha);
        let e_bill = report_external_blocker(
            &cwd,
            "account-billing",
            "spending limit reached",
            &state,
            &policy,
        )
        .unwrap_err();
        assert!(e_bill.contains("Complete exact-SHA"), "{e_bill}");

        let missing = report_external_blocker(
            &cwd,
            "github-outage",
            "verified upstream github outage",
            &state,
            &policy,
        )
        .unwrap_err();
        assert!(missing.contains("Complete exact-SHA"));
        put_api(
            &gh,
            &format!("repos/{REPO}/actions/runs?head_sha={sha}&per_page=50"),
            &json!({"total_count":1,"workflow_runs":[run_obj(&sha,205,"completed","cancelled")]}),
        );
        let ok_ext = report_external_blocker(
            &cwd,
            "other-external",
            "Verified cancellation of infrastructure attempt.",
            &state,
            &policy,
        )
        .unwrap();
        assert!(ok_ext.contains("EXTERNAL CI blocker"), "{ok_ext}");
        return;
    }
    let dir = tempfile::TempDir::new().unwrap();
    let bin = dir.path().join("bin");
    let gh = dir.path().join("gh-data");
    install_fake_gh(&bin);
    fs::create_dir_all(&gh).unwrap();
    run_isolated(
        "status_gh::cli_wait_and_report_external_blocker_cover_full_gh_paths",
        CHILD,
        dir.path(),
        &[("EXTRA_BIN", &bin), ("NHM_FAKE_GH_DIR", &gh)],
    );
}

use super::child_root;
