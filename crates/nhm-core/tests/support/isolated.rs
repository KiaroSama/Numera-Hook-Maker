//! Keep parent test state separate from the child process and verify its test filter.
use std::{env, path::Path, process::Command};

pub fn command(test: &str, marker: &str, root: &Path) -> Command {
    let executable = env::current_exe().expect("Cargo test binary");
    let stem = executable
        .file_stem()
        .and_then(|s| s.to_str())
        .expect("test binary name");
    assert!(executable.is_absolute() && stem.split('-').next() == Some(env!("CARGO_CRATE_NAME")));
    let mut cmd = Command::new(executable);
    cmd.args(["--exact", test, "--nocapture"])
        .current_dir(root)
        .env(marker, root)
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("LOCALAPPDATA", root.join("localdata"))
        .env("APPDATA", root.join("appdata"))
        .env("XDG_DATA_HOME", root.join("xdgdata"));
    cmd
}

pub fn run(mut cmd: Command, vars: &[(&str, &str)]) {
    let out = cmd.envs(vars.iter().copied()).output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "child test failed or missing: {stdout} {}",
        String::from_utf8_lossy(&out.stderr)
    );
}
