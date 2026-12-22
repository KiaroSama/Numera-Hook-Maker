use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde_json::json;
use tempfile::TempDir;

use super::{
    eval_windows_runner_procs, get_ci_local_runner_inventory, get_ci_runner_retirement_advice,
    get_live_project_runner, get_runner_left_running_text, get_runner_repository_slug_for_root,
    invoke_runner_left_running_gate, normalize_windows_runner_path, test_ci_runner_local_config,
    test_ci_runner_physical_path,
};
use crate::ci_status_check::api::CiRuntimeCtx;
use nhm_protocol::client::{ClientId, HookInput};

const REPO: &str = "Acme/Fixture";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";

fn make_ctx(dir: &TempDir) -> CiRuntimeCtx {
    let input = HookInput::from_value(json!({"session_id": "sess-run"})).unwrap();
    CiRuntimeCtx::new(30, &dir.path().to_string_lossy(), "repo", REPO, &input)
}

#[test]
fn runner_path_normalization_slug_and_config_validation() {
    assert_eq!(
        normalize_windows_runner_path(r#"  "G:\repo\.ci-runner-win\bin\RunnerService.exe"  "#),
        "G:/repo/.ci-runner-win/bin/RunnerService.exe"
    );
    assert_eq!(
        get_runner_repository_slug_for_root("/srv/projects/My App (2026)///"),
        "my-app-2026"
    );
    assert_eq!(
        get_runner_repository_slug_for_root(r"G:\Code\Alpha_Beta.rs\"),
        "alpha_beta.rs"
    );

    let cfg = json!({
        "agentName": "win-01",
        "agentId": 7,
        "gitHubUrl": "https://github.com/Acme/Fixture",
        "workFolder": "_work"
    });
    assert!(test_ci_runner_local_config(
        &cfg,
        REPO,
        "actions.runner.Acme-Fixture.win-01"
    ));
    assert!(!test_ci_runner_local_config(
        &cfg,
        REPO,
        "actions.runner.Acme-Fixture.wrong"
    ));
    assert!(!test_ci_runner_local_config(
        &json!({"agentName": "bad name", "agentId": 7, "gitHubUrl": "https://github.com/Acme/Fixture", "workFolder": "_work"}),
        REPO,
        "actions.runner.Acme-Fixture.bad name"
    ));
    assert!(!test_ci_runner_local_config(
        &json!({"agentName": "win-01", "agentId": 0, "gitHubUrl": "https://github.com/Acme/Fixture", "workFolder": "_work"}),
        REPO,
        "actions.runner.Acme-Fixture.win-01"
    ));
}

#[test]
fn physical_path_rejects_type_mismatch_and_missing_paths() {
    let dir = TempDir::new().unwrap();
    let file = dir.path().join("runner.cfg");
    let sub = dir.path().join("_work");
    fs::write(&file, "{}").unwrap();
    fs::create_dir_all(&sub).unwrap();

    assert!(test_ci_runner_physical_path(&file, true));
    assert!(!test_ci_runner_physical_path(&file, false));
    assert!(test_ci_runner_physical_path(&sub, false));
    assert!(!test_ci_runner_physical_path(&sub, true));
    assert!(!test_ci_runner_physical_path(
        &dir.path().join("missing"),
        true
    ));

    #[cfg(unix)]
    {
        let link = dir.path().join("link.cfg");
        if std::os::unix::fs::symlink(&file, &link).is_ok() {
            assert!(!test_ci_runner_physical_path(&link, true));
        }
    }
}

#[test]
fn eval_windows_runner_procs_handles_idle_busy_and_escaping() {
    let folder = Path::new(r"G:\repo [1]\.ci-runner-win");
    let idle = eval_windows_runner_procs(
        folder,
        &[
            (
                20,
                "Runner.Listener".to_owned(),
                r"G:\repo [1]\.ci-runner-win\bin\Runner.Listener.exe".to_owned(),
            ),
            (
                10,
                "Runner.Service".to_owned(),
                r"g:\repo [1]\.ci-runner-win\bin\RunnerService.exe".to_owned(),
            ),
            (
                30,
                "Runner.Listener".to_owned(),
                r"G:\other\.ci-runner-win\bin\Runner.Listener.exe".to_owned(),
            ),
        ],
    );
    assert!(idle.checked);
    assert_eq!(idle.pids, vec![10, 20]);
    assert!(idle.stop.contains("`[1`]"));

    let busy = eval_windows_runner_procs(
        folder,
        &[
            (
                10,
                "Runner.Listener".to_owned(),
                r"G:\repo [1]\.ci-runner-win\bin\Runner.Listener.exe".to_owned(),
            ),
            (
                11,
                "Runner.Worker".to_owned(),
                r"G:\repo [1]\.ci-runner-win\bin\Runner.Worker.exe".to_owned(),
            ),
        ],
    );
    assert!(busy.checked);
    assert!(busy.pids.is_empty());
    assert!(busy.stop.is_empty());

    let dir = TempDir::new().unwrap();
    let root = dir.path().to_string_lossy().into_owned();
    let live = get_live_project_runner(&root);
    assert!(!live.checked);
    assert!(get_runner_left_running_text(&root).is_empty());
    let input = HookInput::from_value(json!({"session_id": "sess-run"})).unwrap();
    assert!(
        invoke_runner_left_running_gate(
            &input,
            &root,
            SHA,
            dir.path(),
            &HashMap::new(),
            "Stop",
            Some(ClientId::Claude)
        )
        .is_none()
    );
}

#[test]
fn retirement_advice_returns_empty_on_unproven_missing_or_empty_inventory() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().to_string_lossy().into_owned();
    let prov = json!({"sha": SHA, "repository": REPO});

    let mut c = make_ctx(&dir);
    assert!(
        get_ci_runner_retirement_advice(&mut c, &root, REPO, SHA, "main", Some(&prov), false)
            .is_empty()
    );
    assert!(
        get_ci_runner_retirement_advice(&mut c, &root, REPO, "other", "main", Some(&prov), true)
            .is_empty()
    );
    assert!(
        get_ci_runner_retirement_advice(
            &mut c,
            &root,
            "other/repo",
            SHA,
            "main",
            Some(&prov),
            true
        )
        .is_empty()
    );

    c.api_cache.insert(
        format!("repos/{REPO}/actions/runners?per_page=100"),
        json!({"total_count": 0, "runners": []}),
    );
    assert!(
        get_ci_runner_retirement_advice(&mut c, &root, REPO, SHA, "main", Some(&prov), true)
            .is_empty()
    );
}

#[test]
fn wsl_inventory_retirement_and_live_runner_cross_platform() {
    use std::env;
    use std::process::Command;

    const CHILD: &str = "NHM_COV_WSL_CROSS";
    if let Some(sandbox) = child_root::resolve(CHILD) {
        let s = Path::new(&sandbox);
        let wsl = s.join("wsl-data");
        let repo_dir = s.join("repo");
        let proj = s.join("my-repo");
        let state = s.join("state");
        fs::create_dir_all(&wsl).unwrap();
        fs::create_dir_all(&repo_dir).unwrap();
        fs::create_dir_all(proj.join(".github/workflows")).unwrap();
        fs::create_dir_all(&state).unwrap();
        fs::write(
            proj.join(".github/workflows/ci.yml"),
            "name: CI\non: [workflow_dispatch]\njobs:\n  test:\n    runs-on: [self-hosted, linux]\n    steps:\n      - run: echo ok\n",
        )
        .unwrap();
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

        let root = repo_dir.to_string_lossy().into_owned();
        let inv = get_ci_local_runner_inventory(&root, REPO);
        assert_eq!(inv.len(), 1);
        assert_eq!(inv[0].os, "Linux");
        assert!(inv[0].idle && inv[0].owned);

        let prov = json!({"sha": SHA, "repository": REPO});
        let tmp = TempDir::new().unwrap();
        let mut c = make_ctx(&tmp);
        c.api_cache.insert(
            format!("repos/{REPO}/actions/runners?per_page=100"),
            json!({
                "total_count": 1,
                "runners": [{
                    "id": 7, "name": "linux-01", "os": "Linux", "status": "offline", "busy": false,
                    "labels": [{"name": "self-hosted"}, {"name": "linux"}]
                }]
            }),
        );
        let advice =
            get_ci_runner_retirement_advice(&mut c, &root, REPO, SHA, "main", Some(&prov), true);
        assert!(
            advice.contains("Retirement candidates: ID 7 WSL Ubuntu"),
            "{advice}"
        );

        // Managed label & busy/online excluded.
        c.api_cache.insert(
            format!("repos/{REPO}/actions/runners?per_page=100"),
            json!({
                "total_count": 1,
                "runners": [{
                    "id": 7, "name": "linux-01", "os": "Linux", "status": "offline", "busy": false,
                    "labels": [{"name": "self-hosted"}, {"name": "sengi-ubuntu"}]
                }]
            }),
        );
        assert!(
            get_ci_runner_retirement_advice(&mut c, &root, REPO, SHA, "main", Some(&prov), true)
                .is_empty()
        );
        c.api_cache.insert(
            format!("repos/{REPO}/actions/runners?per_page=100"),
            json!({
                "total_count": 1,
                "runners": [{
                    "id": 7, "name": "linux-01", "os": "Linux", "status": "online", "busy": true,
                    "labels": [{"name": "self-hosted"}]
                }]
            }),
        );
        assert!(
            get_ci_runner_retirement_advice(&mut c, &root, REPO, SHA, "main", Some(&prov), true)
                .is_empty()
        );

        // Negative inventory paths.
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

        // Live project runner paths.
        let proot = proj.to_string_lossy().into_owned();
        fs::write(wsl.join("distros"), "").unwrap();
        let none = get_live_project_runner(&proot);
        assert!(none.checked && none.pids.is_empty());
        fs::write(wsl.join("distros"), "Ubuntu\n").unwrap();
        fs::write(wsl.join("busy_rc"), "0").unwrap();
        fs::write(wsl.join("busy_out"), "555\n").unwrap();
        let busy = get_live_project_runner(&proot);
        assert!(busy.checked && busy.pids.is_empty());
        fs::write(wsl.join("busy_rc"), "1").unwrap();
        fs::write(wsl.join("busy_out"), "").unwrap();
        fs::write(wsl.join("idle_rc"), "0").unwrap();
        fs::write(wsl.join("idle_out"), "205\n102\n").unwrap();
        let idle = get_live_project_runner(&proot);
        assert!(idle.checked && idle.pids == vec![102, 205]);
        assert!(get_runner_left_running_text(&proot).contains("pid 102, 205"));
        let inp = HookInput::from_value(json!({"session_id": "sess-wsl-x"})).unwrap();
        let gate1 = invoke_runner_left_running_gate(
            &inp,
            &proot,
            SHA,
            &state,
            &HashMap::new(),
            "Stop",
            Some(ClientId::Claude),
        )
        .unwrap();
        assert_eq!(gate1.kind, nhm_protocol::client::HookResultKind::Block);
        assert!(
            invoke_runner_left_running_gate(
                &inp,
                &proot,
                SHA,
                &state,
                &HashMap::new(),
                "Stop",
                Some(ClientId::Claude),
            )
            .is_none()
        );
        fs::write(wsl.join("busy_rc"), "2").unwrap();
        assert!(!get_live_project_runner(&proot).checked);
        fs::write(wsl.join("list_rc"), "1").unwrap();
        assert!(!get_live_project_runner(&proot).checked);
        return;
    }

    let dir = TempDir::new().unwrap();
    let bin = dir.path().join("bin");
    let wsl = dir.path().join("wsl-data");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&wsl).unwrap();

    #[cfg(unix)]
    let (wsl_bin, gh_ok) = {
        use std::os::unix::fs::PermissionsExt;
        let wp = bin.join("fake_wsl");
        fs::write(
            &wp,
            r#"#!/bin/sh
dir="$NHM_FAKE_WSL_DIR"
if [ "$1" = "--list" ] && [ "$2" = "--running" ] && [ "$3" = "--quiet" ]; then
  [ -f "$dir/list_rc" ] && rc=$(cat "$dir/list_rc") || rc=0
  [ -f "$dir/distros" ] && cat "$dir/distros"
  exit "$rc"
fi
if [ "$1" = "-d" ]; then
  shift 2; [ "$1" = "-e" ] && shift; cmd="$1"; shift
  case "$cmd" in
    realpath)
      [ -f "$dir/realpath_rc" ] && rc=$(cat "$dir/realpath_rc") || rc=0
      if [ -f "$dir/realpath_out" ]; then cat "$dir/realpath_out"
      else shift 2; for a in "$@"; do printf '%s\n' "$a"; done; fi
      exit "$rc" ;;
    head)
      case "$4" in
        */.runner) [ -f "$dir/runner_json" ] && cat "$dir/runner_json" && exit 0 ;;
        */.service) [ -f "$dir/service_txt" ] && cat "$dir/service_txt" && exit 0 ;;
      esac; exit 1 ;;
    systemctl)
      [ -f "$dir/systemctl_rc" ] && rc=$(cat "$dir/systemctl_rc") || rc=0
      [ -f "$dir/systemctl_out" ] && cat "$dir/systemctl_out"; exit "$rc" ;;
    pgrep)
      case "$2" in
        *Runner.Worker*) [ -f "$dir/busy_rc" ] && rc=$(cat "$dir/busy_rc") || rc=1; [ -f "$dir/busy_out" ] && cat "$dir/busy_out"; exit "$rc" ;;
        *unsvc*) [ -f "$dir/inv_pgrep_rc" ] && rc=$(cat "$dir/inv_pgrep_rc") || rc=1; [ -f "$dir/inv_pgrep_out" ] && cat "$dir/inv_pgrep_out"; exit "$rc" ;;
        *) [ -f "$dir/idle_rc" ] && rc=$(cat "$dir/idle_rc") || rc=1; [ -f "$dir/idle_out" ] && cat "$dir/idle_out"; exit "$rc" ;;
      esac ;;
  esac
fi
exit 1
"#,
        )
        .unwrap();
        let mut p = fs::metadata(&wp).unwrap().permissions();
        p.set_mode(0o755);
        fs::set_permissions(&wp, p).unwrap();
        let gp = bin.join("gh");
        fs::write(&gp, format!("#!/bin/sh\necho '{SHA}'\n")).unwrap();
        let mut gp_p = fs::metadata(&gp).unwrap().permissions();
        gp_p.set_mode(0o755);
        fs::set_permissions(&gp, gp_p).unwrap();
        (wp, true)
    };

    #[cfg(windows)]
    let (wsl_bin, gh_ok) = {
        let wsrc = bin.join("fake_wsl.rs");
        let wexe = bin.join("fake_wsl.exe");
        fs::write(
            &wsrc,
            r#"use std::{env, fs, path::Path, process::exit};
fn opt(d: &Path, n: &str) -> Option<String> { fs::read_to_string(d.join(n)).ok() }
fn rc(d: &Path, n: &str, def: i32) -> i32 { opt(d, n).and_then(|s| s.trim().parse().ok()).unwrap_or(def) }
fn emit(d: &Path, n: &str) { if let Some(s) = opt(d, n) { print!("{s}"); } }
fn main() {
    let a: Vec<String> = env::args().skip(1).collect();
    let ds = env::var("NHM_FAKE_WSL_DIR").unwrap_or_default();
    let d = Path::new(&ds);
    if a.len() >= 3 && a[0] == "--list" && a[1] == "--running" && a[2] == "--quiet" {
        emit(d, "distros"); exit(rc(d, "list_rc", 0));
    }
    if a.len() >= 4 && a[0] == "-d" {
        let i = if a.get(2).map(String::as_str) == Some("-e") { 3 } else { 2 };
        let cmd = a.get(i).map(String::as_str).unwrap_or("");
        let rest = &a[i + 1..];
        match cmd {
            "realpath" => {
                if let Some(s) = opt(d, "realpath_out") { print!("{s}"); }
                else if rest.len() > 2 { for x in &rest[2..] { println!("{x}"); } }
                exit(rc(d, "realpath_rc", 0));
            }
            "head" => {
                let t = rest.get(3).map(String::as_str).unwrap_or("");
                if t.ends_with("/.runner") && opt(d, "runner_json").is_some() { emit(d, "runner_json"); exit(0); }
                if t.ends_with("/.service") && opt(d, "service_txt").is_some() { emit(d, "service_txt"); exit(0); }
                exit(1);
            }
            "systemctl" => { emit(d, "systemctl_out"); exit(rc(d, "systemctl_rc", 0)); }
            "pgrep" => {
                let p = rest.get(1).map(String::as_str).unwrap_or("");
                if p.contains("Runner.Worker") { emit(d, "busy_out"); exit(rc(d, "busy_rc", 1)); }
                if p.contains("unsvc") { emit(d, "inv_pgrep_out"); exit(rc(d, "inv_pgrep_rc", 1)); }
                emit(d, "idle_out"); exit(rc(d, "idle_rc", 1));
            }
            _ => {}
        }
    }
    exit(1);
}
"#,
        )
        .unwrap();
        let st1 = Command::new("rustc")
            .args(["-C", "debuginfo=0", "-o"])
            .arg(&wexe)
            .arg(&wsrc)
            .status()
            .unwrap();
        assert!(st1.success(), "compile fake_wsl.exe failed");
        let gsrc = bin.join("fake_gh.rs");
        let gexe = bin.join("gh.exe");
        fs::write(&gsrc, format!("fn main() {{ println!(\"{SHA}\"); }}\n")).unwrap();
        let st2 = Command::new("rustc")
            .args(["-C", "debuginfo=0", "-o"])
            .arg(&gexe)
            .arg(&gsrc)
            .status()
            .unwrap();
        (wexe, st2.success())
    };
    assert!(gh_ok);

    let old = env::var_os("PATH").unwrap_or_default();
    let joined = env::join_paths(std::iter::once(bin).chain(env::split_paths(&old))).unwrap();
    fs::create_dir_all(dir.path().join("tmp")).unwrap();
    let out = Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "ci_status_check::runner_alive::coverage_ci_runner_alive::wsl_inventory_retirement_and_live_runner_cross_platform",
            "--nocapture",
        ])
        .current_dir(dir.path())
        .env(CHILD, dir.path())
        .env("NHM_TEST_WSL_BIN", wsl_bin)
        .env("NHM_FAKE_WSL_DIR", &wsl)
        .env("PATH", joined)
        .env("LOCALAPPDATA", dir.path().join("localdata"))
        .env("APPDATA", dir.path().join("appdata"))
        .env("XDG_DATA_HOME", dir.path().join("xdgdata"))
        .env("HOME", dir.path().join("home"))
        .env("USERPROFILE", dir.path().join("home"))
        .env("TMPDIR", dir.path().join("tmp"))
        .env("TEMP", dir.path().join("tmp"))
        .env("TMP", dir.path().join("tmp"))
        .env("HOOKMAKER_ROOT", dir.path().join("hmroot"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "wsl_cross failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn windows_runner_service_stopped_and_clear_covers_all_sc_branches() {
    use std::env;
    use std::process::Command;

    const CHILD: &str = "NHM_COV_SC_CROSS";
    if let Some(sandbox) = child_root::resolve(CHILD) {
        let s = Path::new(&sandbox);
        let sc_dir = s.join("sc-data");
        fs::create_dir_all(&sc_dir).unwrap();
        let win_root = s.join("win-runner");
        let exe_path = win_root.join("bin").join("RunnerService.exe");
        let svc = "actions.runner.Acme-Fixture.win-01";

        // query fails -> false
        fs::write(sc_dir.join("query_rc"), "1").unwrap();
        assert!(!super::is_windows_runner_service_stopped_and_clear(
            svc, &win_root, &exe_path
        ));

        // query succeeds, running (not STOPPED) -> false
        fs::write(sc_dir.join("query_rc"), "0").unwrap();
        fs::write(
            sc_dir.join("query_out"),
            format!("SERVICE_NAME: {svc}\nSTATE : 4 RUNNING\n"),
        )
        .unwrap();
        assert!(!super::is_windows_runner_service_stopped_and_clear(
            svc, &win_root, &exe_path
        ));

        // query stopped, qc fails -> false
        fs::write(
            sc_dir.join("query_out"),
            format!("SERVICE_NAME: {svc}\nSTATE : 1 STOPPED\n"),
        )
        .unwrap();
        fs::write(sc_dir.join("qc_rc"), "1").unwrap();
        assert!(!super::is_windows_runner_service_stopped_and_clear(
            svc, &win_root, &exe_path
        ));

        // qc succeeds, mismatched path -> false
        fs::write(sc_dir.join("qc_rc"), "0").unwrap();
        fs::write(
            sc_dir.join("qc_out"),
            "BINARY_PATH_NAME : \"C:\\other\\RunnerService.exe\"\n",
        )
        .unwrap();
        assert!(!super::is_windows_runner_service_stopped_and_clear(
            svc, &win_root, &exe_path
        ));

        // qc succeeds, matching path -> checks process snapshot (returns bool cleanly)
        fs::write(
            sc_dir.join("qc_out"),
            format!("BINARY_PATH_NAME : \"{}\"\n", exe_path.to_string_lossy()),
        )
        .unwrap();
        let _ok = super::is_windows_runner_service_stopped_and_clear(svc, &win_root, &exe_path);
        return;
    }

    let dir = TempDir::new().unwrap();
    let bin = dir.path().join("bin");
    let sc_dir = dir.path().join("sc-data");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&sc_dir).unwrap();

    #[cfg(unix)]
    let sc_bin = {
        use std::os::unix::fs::PermissionsExt;
        let p = bin.join("fake_sc");
        fs::write(
            &p,
            "#!/bin/sh\nd=\"$NHM_FAKE_SC_DIR\"\nif [ \"$1\" = \"query\" ]; then [ -f \"$d/query_out\" ] && cat \"$d/query_out\"; [ -f \"$d/query_rc\" ] && exit $(cat \"$d/query_rc\"); exit 0; fi\nif [ \"$1\" = \"qc\" ]; then [ -f \"$d/qc_out\" ] && cat \"$d/qc_out\"; [ -f \"$d/qc_rc\" ] && exit $(cat \"$d/qc_rc\"); exit 0; fi\nexit 1\n",
        )
        .unwrap();
        let mut perms = fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&p, perms).unwrap();
        p
    };
    #[cfg(windows)]
    let sc_bin = {
        let src = bin.join("fake_sc.rs");
        let exe = bin.join("fake_sc.exe");
        fs::write(
            &src,
            r#"use std::{env, fs, path::Path, process::exit};
fn main() {
    let a: Vec<String> = env::args().skip(1).collect();
    let ds = env::var("NHM_FAKE_SC_DIR").unwrap_or_default();
    let d = Path::new(&ds);
    let key = a.first().map(String::as_str).unwrap_or("");
    if key == "query" || key == "qc" {
        if let Ok(s) = fs::read_to_string(d.join(format!("{key}_out"))) { print!("{s}"); }
        let rc = fs::read_to_string(d.join(format!("{key}_rc"))).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
        exit(rc);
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
        assert!(st.success(), "compile fake_sc.exe failed");
        exe
    };

    let out = Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "ci_status_check::runner_alive::coverage_ci_runner_alive::windows_runner_service_stopped_and_clear_covers_all_sc_branches",
            "--nocapture",
        ])
        .current_dir(dir.path())
        .env(CHILD, dir.path())
        .env("NHM_TEST_SC_BIN", sc_bin)
        .env("NHM_FAKE_SC_DIR", &sc_dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "sc_cross failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[path = "../../../nhm-core/tests/support/child_root.rs"]
mod child_root;

#[test]
fn regression_ci165_runner_unicode() {
    let folder = Path::new(r"G:\short");
    let idle = eval_windows_runner_procs(
        folder,
        &[
            (
                1,
                "Runner.Listener".to_owned(),
                r"G:\abcde🙂/Runner.Listener.exe".to_owned(),
            ),
            (
                2,
                "Runner.Listener".to_owned(),
                r"G:\SHORT\Runner.Listener.exe".to_owned(),
            ),
            (
                3,
                "Runner.Listener".to_owned(),
                r"G:\shorter\Runner.Listener.exe".to_owned(),
            ),
        ],
    );
    assert_eq!(idle.pids, vec![2]);
}
