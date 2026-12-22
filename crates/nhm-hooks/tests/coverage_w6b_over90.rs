use std::env;
use std::fs::{self, File};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, SystemTime};

use nhm_hooks::ai_memory_check;
use nhm_hooks::install_location_check::recognizers::get_install_findings;
use nhm_hooks::install_location_check::{self, get_install_advisories};
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use serde_json::json;
use tempfile::tempdir;

fn run_child(test_name: &str, sentinel: &str, root: &Path) {
    let out = Command::new(env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(sentinel, root)
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("LOCALAPPDATA", root.join("localdata"))
        .env("APPDATA", root.join("appdata"))
        .env("XDG_DATA_HOME", root.join("xdgdata"))
        .env("HOOKMAKER_ROOT", root.join("tool"))
        .env("SystemDrive", "C:")
        .env("ProgramFiles", r"C:\Program Files")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn w6b_ai_memory_stale_other_files_cooldown_and_fresh() {
    const CHILD: &str = "NHM_W6B_AI_MEMORY";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = PathBuf::from(sb);
        let proj = root.join("proj");
        let ai_dir = proj.join(".ai");
        let env_file = root.join("tool/hooks/Ai-Memory-Check/.env");
        fs::create_dir_all(&ai_dir).unwrap();
        fs::create_dir_all(env_file.parent().unwrap()).unwrap();
        fs::write(&env_file, "COOLDOWN_MINUTES=5\nHOOK_ENFORCEMENT=advisory\n").unwrap();
        let cwd = proj.to_string_lossy().into_owned();
        let stop = HookInput::from_value(json!({
            "hook_event_name": "Stop",
            "cwd": cwd,
            "session_id": "w6b-ai-1",
        }))
        .unwrap();

        // Only .ai/ exists, no project work files -> Silent.
        assert_eq!(
            ai_memory_check::execute(&stop, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        let git_ok = Command::new("git")
            .args(["init", "-q", "-b", "main"])
            .current_dir(&proj)
            .status()
            .unwrap();
        assert!(git_ok.success());
        let src = proj.join("work.rs");
        let mem = ai_dir.join("memory.md");
        fs::write(&src, "fn main() {}\n").unwrap();
        fs::write(&mem, "# Memory\n").unwrap();
        fs::write(ai_dir.join("LESSON.md"), "# Lesson\n").unwrap();
        let old_time = SystemTime::now() - Duration::from_secs(600);
        File::options()
            .write(true)
            .open(&mem)
            .unwrap()
            .set_modified(old_time)
            .unwrap();

        let out1 = ai_memory_check::execute(&stop, Some(ClientId::Claude));
        assert_eq!(out1.kind, HookResultKind::Advisory);
        assert!(
            out1.message
                .contains("older than the latest project changes")
        );
        assert!(
            out1.message
                .contains("Other files currently in .ai/: LESSON.md")
        );

        // Second call hits cooldown -> Silent.
        assert_eq!(
            ai_memory_check::execute(&stop, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Fresh memory.md with cleared cooldown state -> Silent.
        let state_dir = root.join("localdata/HookMaker/state");
        if state_dir.is_dir() {
            for e in fs::read_dir(&state_dir).unwrap().flatten() {
                if e.file_name()
                    .to_string_lossy()
                    .starts_with("AiMemoryCheck-")
                {
                    let _ = fs::remove_file(e.path());
                }
            }
        }
        File::options()
            .write(true)
            .open(&mem)
            .unwrap()
            .set_modified(SystemTime::now())
            .unwrap();
        assert_eq!(
            ai_memory_check::execute(&stop, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        return;
    }
    let dir = tempdir().unwrap();
    run_child(
        "w6b_ai_memory_stale_other_files_cooldown_and_fresh",
        CHILD,
        dir.path(),
    );
}

#[test]
fn w6b_install_location_cuda_python_pip_and_execute_edges() {
    const CHILD: &str = "NHM_W6B_INSTALL_LOC";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = PathBuf::from(sb);
        let proj = root.join("proj");
        let state = root.join("localdata/HookMaker/state");
        let env_file = root.join("tool/hooks/Install-Location-Check/.env");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&state).unwrap();
        fs::create_dir_all(env_file.parent().unwrap()).unwrap();
        fs::write(&env_file, "# comment\n\nQUERY_TIMEOUT_SECONDS=4\n").unwrap();
        let cwd = proj.to_string_lossy().into_owned();

        let s = |v: &str| v.to_owned();
        let cuda_toks = vec![s("cuda_12.8.0_windows.exe"), s("-s")];
        let mut stale = Vec::new();
        let cuda_f = get_install_findings(&cuda_toks, &cuda_toks, &cwd, &mut stale);
        assert_eq!(cuda_f.len(), 1);
        assert!(
            cuda_f[0]
                .advice
                .as_deref()
                .is_some_and(|a| a.contains("CUDA -s forces system drive"))
        );

        for py_exe in [
            "python-3.13.0-amd64.exe",
            "python-3.13.0-arm64.exe",
            "python-3.13.0.exe",
        ] {
            let toks = vec![s(py_exe)];
            let mut st = Vec::new();
            let found = get_install_findings(&toks, &toks, &cwd, &mut st);
            assert_eq!(found.len(), 1, "exe={py_exe}");
            assert!(found[0].target.is_some(), "exe={py_exe}");
        }

        let pip_empty = vec![s("python"), s("-m"), s("pip"), s("install")];
        assert!(get_install_findings(&pip_empty, &pip_empty, &cwd, &mut Vec::new()).is_empty());

        let ext_py = root.join("ExternalPy").join("Scripts").join("python.exe");
        let ext_py_s = ext_py.to_string_lossy().into_owned();
        let pip_ext = vec![ext_py_s, s("-m"), s("pip"), s("install"), s("requests")];
        let ext_f = get_install_findings(&pip_ext, &pip_ext, &cwd, &mut Vec::new());
        assert_eq!(ext_f.len(), 1);

        let ext_py_root = root.join("ExternalPy").join("python.exe");
        let pip_user = vec![
            ext_py_root.to_string_lossy().into_owned(),
            s("-m"),
            s("pip"),
            s("install"),
            s("--user"),
            s("requests"),
        ];
        let user_f = get_install_findings(&pip_user, &pip_user, &cwd, &mut Vec::new());
        assert_eq!(user_f.len(), 1);

        let pip_in_proj = vec![
            s("./.venv/Scripts/python.exe"),
            s("-m"),
            s("pip"),
            s("install"),
            s("requests"),
        ];
        assert!(get_install_findings(&pip_in_proj, &pip_in_proj, &cwd, &mut Vec::new()).is_empty());

        let adv = get_install_advisories(&cuda_toks, &cwd, "w6b-\u{0130}d", &state, false, 4);
        if cfg!(windows) {
            assert_eq!(adv.len(), 1);
            assert!(adv[0].contains("CUDA -s forces system drive"));
            assert!(
                get_install_advisories(&cuda_toks, &cwd, "w6b-\u{0130}d", &state, false, 4)
                    .is_empty()
            );
        }

        let no_input = HookInput::from_value(json!({
            "hook_event_name": "PreToolUse",
            "cwd": cwd,
            "session_id": "w6b-no-in",
        }))
        .unwrap();
        assert_eq!(
            install_location_check::execute(&no_input, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        let arr_input = HookInput::from_value(json!({
            "hook_event_name": "PreToolUse",
            "cwd": "",
            "session_id": "",
            "tool_input": { "cmd": ["echo", 1, true, null] },
        }))
        .unwrap();
        let _ = install_location_check::execute(&arr_input, Some(ClientId::Claude));

        let empty_arr = HookInput::from_value(json!({
            "hook_event_name": "PreToolUse",
            "cwd": "",
            "session_id": "",
            "tool_input": { "cmd": [] },
        }))
        .unwrap();
        assert_eq!(
            install_location_check::execute(&empty_arr, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        return;
    }
    let dir = tempdir().unwrap();
    run_child(
        "w6b_install_location_cuda_python_pip_and_execute_edges",
        CHILD,
        dir.path(),
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
