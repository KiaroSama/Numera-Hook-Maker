use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use tempfile::TempDir;

pub struct NhlOutput {
    pub code: i32,
    pub stdout: String,
    pub stderr: String,
}

impl NhlOutput {
    pub fn stdout_json(&self) -> Option<Value> {
        serde_json::from_str(self.stdout.trim()).ok()
    }
}

pub struct IsolatedEnv {
    pub _temp: TempDir,
    pub root: PathBuf,
    pub local_app_data: PathBuf,
    pub state_dir: PathBuf,
    pub home_dir: PathBuf,
    pub tool_root: PathBuf,
    pub project: PathBuf,
}

impl IsolatedEnv {
    pub fn new() -> Self {
        let temp = TempDir::new().expect("create temp dir");
        let root = temp.path().to_path_buf();
        let local_app_data = root.join("localappdata");
        let home_dir = root.join("home");
        let tool_root = root.join("tool_root");
        let state_dir = tool_root.join("state");
        let bin_dir = tool_root.join("bin");
        let project = root.join("project");
        for d in [
            &local_app_data,
            &state_dir,
            &home_dir,
            &tool_root,
            &bin_dir,
            &project,
        ] {
            fs::create_dir_all(d).expect("create isolated dir");
        }
        let target_exe = if cfg!(windows) {
            bin_dir.join("Numera Hook Maker.exe")
        } else {
            bin_dir.join("Numera Hook Maker")
        };
        let _ = fs::copy(Self::bin_path(), &target_exe);
        Self {
            _temp: temp,
            root,
            local_app_data,
            state_dir,
            home_dir,
            tool_root,
            project,
        }
    }

    pub fn bin_path() -> &'static str {
        env!("CARGO_BIN_EXE_numera-hook-maker")
    }

    pub fn run(&self, args: &[&str], stdin_data: &str, cwd: Option<&Path>) -> NhlOutput {
        self.run_with_env(args, stdin_data, cwd, &BTreeMap::new())
    }

    pub fn run_with_env(
        &self,
        args: &[&str],
        stdin_data: &str,
        cwd: Option<&Path>,
        extra: &BTreeMap<&str, &str>,
    ) -> NhlOutput {
        let mut cmd = Command::new(Self::bin_path());
        cmd.args(args)
            .current_dir(cwd.unwrap_or(&self.project))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .env("LOCALAPPDATA", &self.local_app_data)
            .env("HOOKMAKER_STATE_DIR", &self.state_dir)
            .env("HOME", &self.home_dir)
            .env("USERPROFILE", &self.home_dir)
            .env("NHM_CLIENT", "claude");
        for (k, v) in extra {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().expect("spawn numera-hook-maker binary");
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(stdin_data.as_bytes());
        }
        let out = child.wait_with_output().expect("wait binary");
        NhlOutput {
            code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        }
    }
}

pub fn init_git_repo(dir: &Path) {
    fs::create_dir_all(dir).expect("repo dir");
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("git");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["init", "-b", "main"]);
    run_git(&["config", "user.name", "KiaroSama"]);
    run_git(&["config", "user.email", "Kiaro.Sama.Dev@gmail.com"]);
}

pub fn git_commit_all(dir: &Path, message: &str) {
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .output()
            .expect("git commit");
        assert!(
            out.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };
    run_git(&["add", "-A"]);
    run_git(&["commit", "-m", message]);
}
