use std::fs;
use std::path::Path;

use chrono::Utc;
use nhm_hooks::ci_status_check::{
    api::CiRuntimeCtx,
    runner_alive::{
        eval_windows_runner_procs, get_ci_local_runner_inventory, get_ci_runner_retirement_advice,
        get_live_project_runner, get_runner_repository_slug_for_root, test_ci_runner_local_config,
    },
};
use nhm_protocol::client::HookInput;
use serde_json::{Value, json};
use tempfile::TempDir;

const REPO: &str = "Acme/Fixture";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const PARENT: &str = "1111111111111111111111111111111111111111";
const BLOB: &str = "fedcba9876543210fedcba9876543210fedcba98";

fn write(root: &Path, rel: &str, body: impl AsRef<[u8]>) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

fn authed_ctx(dir: &TempDir, cwd: &str, sid: &str) -> CiRuntimeCtx {
    let state = dir.path().join("state");
    fs::create_dir_all(&state).unwrap();
    let input = HookInput::from_value(json!({"session_id": sid})).unwrap();
    let c = CiRuntimeCtx::new(30, &state.to_string_lossy(), cwd, REPO, &input);
    let auth_path = state.join(format!("CiStatusCheck-Auth-{}.json", c.auth_project_key));
    fs::write(
        auth_path,
        json!({"schema": 1, "sessionId": sid, "ok": true, "checkedUtc": Utc::now().to_rfc3339()})
            .to_string(),
    )
    .unwrap();
    c
}

fn cache_git(c: &mut CiRuntimeCtx, cwd: &str, args: &[&str], lines: &[&str]) {
    c.git_cache.insert(
        format!("{cwd}|{}", args.join("\x1f")),
        lines.iter().map(|s| (*s).to_owned()).collect(),
    );
}

fn cache_api(c: &mut CiRuntimeCtx, ep: &str, val: Value) {
    c.api_cache.insert(ep.to_owned(), val);
}

fn lines(text: &str) -> Vec<String> {
    text.lines().map(str::to_owned).collect()
}

#[test]
fn runner_alive_helpers_and_windows_layout_cross_platform() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().to_string_lossy().into_owned();

    // Config validation edge cases.
    assert!(test_ci_runner_local_config(
        &json!({
            "agentName": "win_01.a-b",
            "agentId": "42",
            "gitHubUrl": "https://github.com/acme/fixture",
            "workFolder": "_work"
        }),
        REPO,
        "actions.runner.acme-fixture.win_01.a-b"
    ));
    assert!(!test_ci_runner_local_config(
        &json!({
            "agentName": "a".repeat(101),
            "agentId": 1,
            "gitHubUrl": "https://github.com/Acme/Fixture",
            "workFolder": "_work"
        }),
        REPO,
        &format!("actions.runner.Acme-Fixture.{}", "a".repeat(101))
    ));
    assert!(!test_ci_runner_local_config(
        &json!({
            "agentName": "w1",
            "agentId": 1,
            "gitHubUrl": "https://github.com/Acme/Fixture",
            "workFolder": "other"
        }),
        REPO,
        "actions.runner.Acme-Fixture.w1"
    ));
    assert_eq!(
        get_runner_repository_slug_for_root("///---My__Repo!!---///"),
        "my__repo"
    );

    // Windows runner proc evaluation edge cases.
    let folder = Path::new(r"C:\r*a?b'c`d\[1]\.ci-runner-win");
    let eval = eval_windows_runner_procs(
        folder,
        &[
            (9, "Runner.Listener".to_owned(), String::new()),
            (8, "Runner.Listener".to_owned(), r"C:\short".to_owned()),
            (
                33,
                "Runner.Listener".to_owned(),
                r"C:\r*a?b'c`d\[1]\.ci-runner-win\bin\Runner.Listener.exe".to_owned(),
            ),
            (
                12,
                "Runner.Service".to_owned(),
                r"C:\r*a?b'c`d\[1]\.ci-runner-win\bin\RunnerService.exe".to_owned(),
            ),
        ],
    );
    assert!(eval.checked);
    assert_eq!(eval.pids, vec![12, 33]);
    assert!(eval.stop.contains("`*"));
    assert!(eval.stop.contains("`?"));
    assert!(eval.stop.contains("''"));
    assert!(eval.stop.contains("``"));

    // Physical .ci-runner-win layout exercises inventory lines 105-138.
    let win_root = dir.path().join(".ci-runner-win");
    write(
        &win_root,
        ".service",
        "actions.runner.Acme-Fixture.win-01\n",
    );
    write(
        &win_root,
        ".runner",
        json!({
            "agentName": "win-01",
            "agentId": 7,
            "gitHubUrl": "https://github.com/Acme/Fixture",
            "workFolder": "_work"
        })
        .to_string(),
    );
    write(&win_root, "bin/RunnerService.exe", b"stub");
    fs::create_dir_all(win_root.join("_work")).unwrap();
    // On Linux sc.exe is absent; on Windows service does not exist -> empty without panic.
    let _inv = get_ci_local_runner_inventory(&root, REPO);
    // Oversized .service skips reading.
    write(&win_root, ".service", "x".repeat(600));
    let _inv2 = get_ci_local_runner_inventory(&root, REPO);

    // Windows directory present triggers get_process_snapshot branch.
    let _live = get_live_project_runner(&root);

    // Retirement advice negative branches.
    let mut c = authed_ctx(&dir, &root, "sess-ret-neg");
    assert!(
        get_ci_runner_retirement_advice(&mut c, &root, REPO, SHA, "main", None, true).is_empty()
    );
    cache_api(
        &mut c,
        &format!("repos/{REPO}/actions/runners?per_page=100"),
        json!({"total_count": 0}),
    );
    assert!(
        get_ci_runner_retirement_advice(
            &mut c,
            &root,
            REPO,
            SHA,
            "main",
            Some(&json!({"sha": SHA, "repository": REPO})),
            true
        )
        .is_empty()
    );
}

#[path = "coverage_w2_ci/workload_docs.rs"]
mod workload_docs;

mod unix_wsl {
    use super::*;
    use nhm_hooks::ci_status_check::runner_alive::{
        get_runner_left_running_text, invoke_runner_left_running_gate,
    };
    use nhm_protocol::client::{ClientId, HookResultKind};
    use std::collections::HashMap;
    use std::env;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    use std::process::Command;

    fn run_isolated(
        test_name: &str,
        sentinel: &str,
        root: &Path,
        extra_bin: &Path,
        wsl_dir: &Path,
    ) {
        fs::create_dir_all(root.join("tmp")).unwrap();
        let old = env::var_os("PATH").unwrap_or_default();
        let joined =
            env::join_paths(std::iter::once(extra_bin.to_path_buf()).chain(env::split_paths(&old)))
                .unwrap();
        let out = Command::new(env::current_exe().unwrap())
            .args(["--exact", test_name, "--nocapture"])
            .env(sentinel, root)
            .env("PATH", joined)
            .env("NHM_FAKE_WSL_DIR", wsl_dir)
            .env("LOCALAPPDATA", root.join("localdata"))
            .env("APPDATA", root.join("appdata"))
            .env("XDG_DATA_HOME", root.join("xdgdata"))
            .env("HOME", root.join("home"))
            .env("USERPROFILE", root.join("home"))
            .env("TMPDIR", root.join("tmp"))
            .env("TEMP", root.join("tmp"))
            .env("TMP", root.join("tmp"))
            .env("HOOKMAKER_ROOT", root.join("hmroot"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{test_name} failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[cfg(unix)]
    fn install_fake_wsl(bin: &Path) {
        fs::create_dir_all(bin).unwrap();
        let script = r#"#!/bin/sh
dir="$NHM_FAKE_WSL_DIR"
if [ "$1" = "--list" ] && [ "$2" = "--running" ] && [ "$3" = "--quiet" ]; then
  [ -f "$dir/list_rc" ] && rc=$(cat "$dir/list_rc") || rc=0
  [ -f "$dir/distros" ] && cat "$dir/distros"
  exit "$rc"
fi
if [ "$1" = "-d" ]; then
  shift 2
  [ "$1" = "-e" ] && shift
  cmd="$1"
  shift
  case "$cmd" in
    realpath)
      [ -f "$dir/realpath_rc" ] && rc=$(cat "$dir/realpath_rc") || rc=0
      if [ -f "$dir/realpath_out" ]; then
        cat "$dir/realpath_out"
      else
        shift 2
        for a in "$@"; do printf '%s\n' "$a"; done
      fi
      exit "$rc"
      ;;
    head)
      target="$4"
      case "$target" in
        */.runner) [ -f "$dir/runner_json" ] && cat "$dir/runner_json" && exit 0 ;;
        */.service) [ -f "$dir/service_txt" ] && cat "$dir/service_txt" && exit 0 ;;
      esac
      exit 1
      ;;
    systemctl)
      [ -f "$dir/systemctl_rc" ] && rc=$(cat "$dir/systemctl_rc") || rc=0
      [ -f "$dir/systemctl_out" ] && cat "$dir/systemctl_out"
      exit "$rc"
      ;;
    pgrep)
      pat="$2"
      case "$pat" in
        *Runner.Worker*)
          [ -f "$dir/busy_rc" ] && rc=$(cat "$dir/busy_rc") || rc=1
          [ -f "$dir/busy_out" ] && cat "$dir/busy_out"
          exit "$rc"
          ;;
        *unsvc*)
          [ -f "$dir/inv_pgrep_rc" ] && rc=$(cat "$dir/inv_pgrep_rc") || rc=1
          [ -f "$dir/inv_pgrep_out" ] && cat "$dir/inv_pgrep_out"
          exit "$rc"
          ;;
        *)
          [ -f "$dir/idle_rc" ] && rc=$(cat "$dir/idle_rc") || rc=1
          [ -f "$dir/idle_out" ] && cat "$dir/idle_out"
          exit "$rc"
          ;;
      esac
      ;;
  esac
fi
exit 1
"#;
        let p = bin.join("wsl.exe");
        fs::write(&p, script).unwrap();
        let mut perms = fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&p, perms).unwrap();
    }

    #[cfg(windows)]
    fn install_fake_wsl(bin: &Path) {
        fs::create_dir_all(bin).unwrap();
        let src = bin.join("fake_wsl.rs");
        let exe = bin.join("wsl.exe");
        fs::write(
            &src,
            r#"use std::{env, fs, path::Path, process::exit};
fn read_opt(dir: &Path, name: &str) -> Option<String> { fs::read_to_string(dir.join(name)).ok() }
fn read_rc(dir: &Path, name: &str, default: i32) -> i32 { read_opt(dir, name).and_then(|s| s.trim().parse().ok()).unwrap_or(default) }
fn emit(dir: &Path, name: &str) { if let Some(s) = read_opt(dir, name) { print!("{s}"); } }
fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let dir_s = env::var("NHM_FAKE_WSL_DIR").unwrap_or_default();
    let dir = Path::new(&dir_s);
    if args.len() >= 3 && args[0] == "--list" && args[1] == "--running" && args[2] == "--quiet" {
        emit(dir, "distros");
        exit(read_rc(dir, "list_rc", 0));
    }
    if args.len() >= 4 && args[0] == "-d" {
        let mut idx = 2;
        if args.get(idx).map(String::as_str) == Some("-e") { idx += 1; }
        let cmd = args.get(idx).map(String::as_str).unwrap_or("");
        let rest = &args[idx + 1..];
        match cmd {
            "realpath" => {
                if let Some(s) = read_opt(dir, "realpath_out") { print!("{s}"); }
                else if rest.len() > 2 { for a in &rest[2..] { println!("{a}"); } }
                exit(read_rc(dir, "realpath_rc", 0));
            }
            "head" => {
                let target = rest.get(3).map(String::as_str).unwrap_or("");
                if target.ends_with("/.runner") && read_opt(dir, "runner_json").is_some() { emit(dir, "runner_json"); exit(0); }
                if target.ends_with("/.service") && read_opt(dir, "service_txt").is_some() { emit(dir, "service_txt"); exit(0); }
                exit(1);
            }
            "systemctl" => { emit(dir, "systemctl_out"); exit(read_rc(dir, "systemctl_rc", 0)); }
            "pgrep" => {
                let pat = rest.get(1).map(String::as_str).unwrap_or("");
                if pat.contains("Runner.Worker") { emit(dir, "busy_out"); exit(read_rc(dir, "busy_rc", 1)); }
                if pat.contains("unsvc") { emit(dir, "inv_pgrep_out"); exit(read_rc(dir, "inv_pgrep_rc", 1)); }
                emit(dir, "idle_out");
                exit(read_rc(dir, "idle_rc", 1));
            }
            _ => {}
        }
    }
    exit(1);
}
"#,
        )
        .unwrap();
        let st = Command::new("rustc")
            .args(["-C", "debuginfo=0", "-o"])
            .arg(&exe)
            .arg(&src)
            .status()
            .unwrap();
        assert!(st.success(), "compile fake_wsl.exe failed");
    }

    #[cfg(unix)]
    fn install_fake_gh_tip(bin: &Path, tip: &str) {
        let p = bin.join("gh");
        fs::write(&p, format!("#!/bin/sh\necho '{tip}'\n")).unwrap();
        let mut perms = fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&p, perms).unwrap();
    }

    #[cfg(windows)]
    fn install_fake_gh_tip(bin: &Path, tip: &str) {
        let src = bin.join("fake_gh.rs");
        let exe = bin.join("gh.exe");
        fs::write(&src, format!("fn main() {{ println!(\"{tip}\"); }}\n")).unwrap();
        let st = Command::new("rustc")
            .args(["-C", "debuginfo=0", "-o"])
            .arg(&exe)
            .arg(&src)
            .status()
            .unwrap();
        assert!(st.success(), "compile fake_gh.exe failed");
    }

    fn seed_valid_wsl_inventory(wsl: &Path) {
        let lroot = "/srv/ci/runners/fixture";
        fs::write(wsl.join("distros"), "Ubuntu\n").unwrap();
        fs::write(
            wsl.join("runner_json"),
            json!({
                "agentName": "linux-01",
                "agentId": 7,
                "gitHubUrl": "https://github.com/Acme/Fixture",
                "workFolder": "_work"
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            wsl.join("service_txt"),
            "actions.runner.Acme-Fixture.linux-01.service\n",
        )
        .unwrap();
        fs::write(
            wsl.join("systemctl_out"),
            format!(
                "LoadState=loaded\nActiveState=inactive\nMainPID=0\nWorkingDirectory={lroot}\nExecStart={{ path={lroot}/runsvc.sh ; argv[]={lroot}/runsvc.sh ; }}\n"
            ),
        )
        .unwrap();
        fs::write(wsl.join("inv_pgrep_rc"), "1").unwrap();
    }

    #[test]
    fn wsl_inventory_and_retirement_advice_cover_happy_and_negative_branches() {
        const CHILD: &str = "NHM_COV_W2_CI_WSL_INV";
        if let Some(sandbox) = env::var_os(CHILD) {
            let s = Path::new(&sandbox);
            let wsl = s.join("wsl-data");
            let root_dir = s.join("repo");
            fs::create_dir_all(&wsl).unwrap();
            fs::create_dir_all(&root_dir).unwrap();
            let root = root_dir.to_string_lossy().into_owned();

            // Happy path inventory.
            seed_valid_wsl_inventory(&wsl);
            let inv = get_ci_local_runner_inventory(&root, REPO);
            assert_eq!(inv.len(), 1);
            assert_eq!(inv[0].os, "Linux");
            assert_eq!(inv[0].distro, "Ubuntu");
            assert!(inv[0].idle && inv[0].owned);

            // Retirement advice happy path.
            let prov = json!({"sha": SHA, "repository": REPO});
            let tmp = TempDir::new().unwrap();
            let mut ctx = authed_ctx(&tmp, &root, "sess-ret-ok");
            cache_api(
                &mut ctx,
                &format!("repos/{REPO}/actions/runners?per_page=100"),
                json!({
                    "total_count": 1,
                    "runners": [{
                        "id": 7,
                        "name": "linux-01",
                        "os": "Linux",
                        "status": "offline",
                        "busy": false,
                        "labels": [{"name": "self-hosted"}, {"name": "linux"}]
                    }]
                }),
            );
            let advice = get_ci_runner_retirement_advice(
                &mut ctx,
                &root,
                REPO,
                SHA,
                "main",
                Some(&prov),
                true,
            );
            assert!(
                advice.contains("Retirement candidates: ID 7 WSL Ubuntu"),
                "{advice}"
            );

            // Negative: managed label (sengi) excluded.
            cache_api(
                &mut ctx,
                &format!("repos/{REPO}/actions/runners?per_page=100"),
                json!({
                    "total_count": 1,
                    "runners": [{
                        "id": 7, "name": "linux-01", "os": "Linux", "status": "offline", "busy": false,
                        "labels": [{"name": "self-hosted"}, {"name": "sengi-ubuntu"}]
                    }]
                }),
            );
            assert!(
                get_ci_runner_retirement_advice(
                    &mut ctx,
                    &root,
                    REPO,
                    SHA,
                    "main",
                    Some(&prov),
                    true
                )
                .is_empty()
            );

            // Negative: busy / online / missing busy bool.
            cache_api(
                &mut ctx,
                &format!("repos/{REPO}/actions/runners?per_page=100"),
                json!({
                    "total_count": 1,
                    "runners": [{
                        "id": 7, "name": "linux-01", "os": "Linux", "status": "online", "busy": true,
                        "labels": [{"name": "self-hosted"}]
                    }]
                }),
            );
            assert!(
                get_ci_runner_retirement_advice(
                    &mut ctx,
                    &root,
                    REPO,
                    SHA,
                    "main",
                    Some(&prov),
                    true
                )
                .is_empty()
            );

            // Negative inventory: active systemd service, pgrep running, >8 distros, realpath mismatch, bad service suffix.
            fs::write(wsl.join("inv_pgrep_rc"), "0").unwrap();
            fs::write(wsl.join("inv_pgrep_out"), "123\n").unwrap();
            assert!(get_ci_local_runner_inventory(&root, REPO).is_empty());
            fs::write(wsl.join("inv_pgrep_rc"), "1").unwrap();
            fs::write(wsl.join("inv_pgrep_out"), "").unwrap();
            fs::write(
                wsl.join("service_txt"),
                "actions.runner.Acme-Fixture.linux-01\n",
            )
            .unwrap();
            assert!(get_ci_local_runner_inventory(&root, REPO).is_empty());
            fs::write(wsl.join("realpath_out"), "/wrong\n").unwrap();
            assert!(get_ci_local_runner_inventory(&root, REPO).is_empty());
            fs::write(wsl.join("distros"), "d1\nd2\nd3\nd4\nd5\nd6\nd7\nd8\nd9\n").unwrap();
            assert!(get_ci_local_runner_inventory(&root, REPO).is_empty());
            return;
        }
        let dir = TempDir::new().unwrap();
        let bin = dir.path().join("bin");
        let wsl = dir.path().join("wsl-data");
        install_fake_wsl(&bin);
        install_fake_gh_tip(&bin, SHA);
        fs::create_dir_all(&wsl).unwrap();
        run_isolated(
            "unix_wsl::wsl_inventory_and_retirement_advice_cover_happy_and_negative_branches",
            CHILD,
            dir.path(),
            &bin,
            &wsl,
        );
    }

    #[test]
    fn wsl_live_project_runner_and_gate_cover_idle_busy_and_unverified() {
        const CHILD: &str = "NHM_COV_W2_CI_WSL_LIVE";
        if let Some(sandbox) = env::var_os(CHILD) {
            let s = Path::new(&sandbox);
            let wsl = s.join("wsl-data");
            let proj = s.join("my-repo");
            let state = s.join("state");
            fs::create_dir_all(&wsl).unwrap();
            fs::create_dir_all(&state).unwrap();
            write(
                &proj,
                ".github/workflows/ci.yml",
                "name: CI\non: [workflow_dispatch]\njobs:\n  test:\n    runs-on: [self-hosted, linux]\n    steps:\n      - run: echo ok\n",
            );
            let root = proj.to_string_lossy().into_owned();

            // No running distros -> checked, empty.
            fs::write(wsl.join("distros"), "").unwrap();
            let none = get_live_project_runner(&root);
            assert!(none.checked && none.pids.is_empty());

            // Busy Runner.Worker -> checked, empty.
            fs::write(wsl.join("distros"), "Ubuntu\n").unwrap();
            fs::write(wsl.join("busy_rc"), "0").unwrap();
            fs::write(wsl.join("busy_out"), "555\n").unwrap();
            let busy = get_live_project_runner(&root);
            assert!(busy.checked && busy.pids.is_empty());

            // Idle runner PIDs -> sorted, stop command, gate blocks once then dedupes.
            fs::write(wsl.join("busy_rc"), "1").unwrap();
            fs::write(wsl.join("busy_out"), "").unwrap();
            fs::write(wsl.join("idle_rc"), "0").unwrap();
            fs::write(wsl.join("idle_out"), "205\n102\n").unwrap();
            let idle = get_live_project_runner(&root);
            assert!(idle.checked);
            assert_eq!(idle.pids, vec![102, 205]);
            assert!(
                idle.stop.contains("pkill -f '/srv/ci/runners/my-repo/'"),
                "{}",
                idle.stop
            );
            assert!(get_runner_left_running_text(&root).contains("pid 102, 205"));

            let input = HookInput::from_value(json!({"session_id": "sess-idle"})).unwrap();
            let first = invoke_runner_left_running_gate(
                &input,
                &root,
                SHA,
                &state,
                &HashMap::new(),
                "Stop",
                Some(ClientId::Claude),
            )
            .unwrap();
            assert_eq!(first.kind, HookResultKind::Block);
            assert!(first.message.contains("pid 102, 205"), "{}", first.message);
            assert!(
                invoke_runner_left_running_gate(
                    &input,
                    &root,
                    SHA,
                    &state,
                    &HashMap::new(),
                    "Stop",
                    Some(ClientId::Claude),
                )
                .is_none()
            );

            // pgrep error (rc 2) -> unverified.
            fs::write(wsl.join("busy_rc"), "2").unwrap();
            let err = get_live_project_runner(&root);
            assert!(!err.checked);

            // wsl failure -> unverified.
            fs::write(wsl.join("list_rc"), "1").unwrap();
            let fail = get_live_project_runner(&root);
            assert!(!fail.checked);
            return;
        }
        let dir = TempDir::new().unwrap();
        let bin = dir.path().join("bin");
        let wsl = dir.path().join("wsl-data");
        install_fake_wsl(&bin);
        fs::create_dir_all(&wsl).unwrap();
        run_isolated(
            "unix_wsl::wsl_live_project_runner_and_gate_cover_idle_busy_and_unverified",
            CHILD,
            dir.path(),
            &bin,
            &wsl,
        );
    }
}
