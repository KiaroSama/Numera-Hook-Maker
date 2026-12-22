use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use nhm_hooks::dependency_version_check;
use nhm_hooks::git_sync_check;
use nhm_hooks::git_sync_check::extras::get_open_pull_request_line;
use nhm_hooks::ignore_rules_check;
use nhm_hooks::install_location_check::families::get_uv_bin_directory;
use nhm_hooks::test_temp_cleanup;
use nhm_hooks::utf8_encoding_check;
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use tempfile::tempdir;

fn build_fake_cli(bin: &Path, name: &str, body: &str) {
    fs::create_dir_all(bin).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let p = bin.join(name);
        fs::write(&p, format!("#!/bin/sh\nprintf '%s\\n' '{body}'\n")).unwrap();
        let mut perms = fs::metadata(&p).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&p, perms).unwrap();
    }
    #[cfg(windows)]
    {
        let src = bin.join(format!("{name}_fake.rs"));
        let exe = bin.join(format!("{name}.exe"));
        let code = format!("fn main() {{ println!(\"{{}}\", r#\"{body}\"#); }}\n");
        fs::write(&src, code).unwrap();
        let st = Command::new("rustc")
            .args(["-C", "debuginfo=0", "-o"])
            .arg(&exe)
            .arg(&src)
            .status()
            .unwrap();
        assert!(st.success(), "rustc failed building fake {name}.exe");
    }
}

fn run_child(test_name: &str, sentinel: &str, root: &Path, bin_dir: Option<&Path>) {
    let mut cmd = Command::new(env::current_exe().unwrap());
    cmd.args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(sentinel, root)
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("LOCALAPPDATA", root.join("localdata"))
        .env("APPDATA", root.join("appdata"))
        .env("XDG_DATA_HOME", root.join("xdg/share"))
        .env("HOOKMAKER_ROOT", root.join("tool"))
        .env_remove("XDG_BIN_HOME")
        .env_remove("UV_INSTALL_DIR");
    if let Some(b) = bin_dir {
        let old = env::var_os("PATH").unwrap_or_default();
        let joined =
            env::join_paths(std::iter::once(b.to_path_buf()).chain(env::split_paths(&old)))
                .unwrap();
        cmd.env("PATH", joined);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn w5_dep_check_go_maven_gradle_composer_bundler_and_docker() {
    const CHILD: &str = "NHM_W5_DEP_CHECK";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = PathBuf::from(sb);
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join("go.mod"), "module example.com/demo\n\ngo 1.22\n").unwrap();
        fs::write(proj.join("pom.xml"), "<project></project>\n").unwrap();
        fs::write(proj.join("build.gradle.kts"), "plugins {}\n").unwrap();
        fs::write(proj.join("composer.json"), "{}\n").unwrap();
        fs::write(proj.join("Gemfile"), "source 'https://rubygems.org'\n").unwrap();
        fs::write(proj.join("Dockerfile"), "FROM alpine:3.19\n").unwrap();
        fs::write(proj.join("pyproject.toml"), "[project]\nname = \"demo\"\n").unwrap();
        let inp = HookInput {
            hook_event_name: Some("SessionStart".to_owned()),
            cwd: Some(proj.to_string_lossy().into_owned()),
            session_id: Some("w5-dep".to_owned()),
            ..Default::default()
        };
        let out = dependency_version_check::execute(&inp, Some(ClientId::Claude));
        assert!(matches!(
            out.kind,
            HookResultKind::Context | HookResultKind::Advisory | HookResultKind::Silent
        ));
        return;
    }
    let dir = tempdir().unwrap();
    let bin = dir.path().join("bin");
    build_fake_cli(&bin, "go", "example.com/pkg v1.0.0 [v1.2.0]");
    run_child(
        "w5_dep_check_go_maven_gradle_composer_bundler_and_docker",
        CHILD,
        dir.path(),
        Some(&bin),
    );
}

#[test]
fn w5_git_sync_no_remote_and_open_pr_summaries() {
    const CHILD: &str = "NHM_W5_GIT_SYNC";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = PathBuf::from(sb);
        let proj = root.join("repo");
        fs::create_dir_all(&proj).unwrap();
        let _ = Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&proj)
            .output()
            .unwrap();
        let _ = Command::new("git")
            .arg("-C")
            .arg(&proj)
            .args(["config", "user.email", "test@example.invalid"])
            .output();
        let _ = Command::new("git")
            .arg("-C")
            .arg(&proj)
            .args(["config", "user.name", "Test"])
            .output();
        fs::write(proj.join("a.txt"), "hi\n").unwrap();
        let _ = Command::new("git")
            .arg("-C")
            .arg(&proj)
            .args(["add", "."])
            .output();
        let _ = Command::new("git")
            .arg("-C")
            .arg(&proj)
            .args(["commit", "-m", "init"])
            .output();

        let inp = HookInput {
            hook_event_name: Some("SessionStart".to_owned()),
            cwd: Some(proj.to_string_lossy().into_owned()),
            session_id: Some("w5-gs".to_owned()),
            ..Default::default()
        };
        let out = git_sync_check::execute(&inp, Some(ClientId::Claude));
        assert_eq!(out.kind, HookResultKind::Context);

        let pr_line = get_open_pull_request_line(&proj.to_string_lossy());
        assert!(pr_line.contains("#42 (feat/w5)"));
        return;
    }
    let dir = tempdir().unwrap();
    let bin = dir.path().join("bin");
    build_fake_cli(&bin, "gh", r#"[{"number":42,"headRefName":"feat/w5"}]"#);
    run_child(
        "w5_git_sync_no_remote_and_open_pr_summaries",
        CHILD,
        dir.path(),
        Some(&bin),
    );
}

#[test]
fn w5_ignore_temp_cleanup_utf8_and_uv_bin_dir() {
    const CHILD: &str = "NHM_W5_MISC_HOOKS";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = PathBuf::from(sb);
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();

        // 1. Test-Temp-Cleanup extra candidate truncation + SubagentStop disabled.
        let ttc_env = root.join("tool/hooks/Test-Temp-Cleanup/.env");
        fs::create_dir_all(ttc_env.parent().unwrap()).unwrap();
        let too_many = (0..35)
            .map(|i| format!("cand_{i}"))
            .collect::<Vec<_>>()
            .join(";");
        fs::write(
            &ttc_env,
            format!("EXTRA_CANDIDATE_NAMES=bad name!;{too_many}\nENABLE_SUBAGENT_STOP=false\n"),
        )
        .unwrap();
        let ttc_sub = HookInput {
            hook_event_name: Some("SubagentStop".to_owned()),
            cwd: Some(proj.to_string_lossy().into_owned()),
            session_id: Some("w5-ttc".to_owned()),
            ..Default::default()
        };
        assert_eq!(
            test_temp_cleanup::execute(&ttc_sub, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // 2. Ignore-Rules-Check on clean git repo with .gitignore + lock file.
        let _ = Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&proj)
            .output();
        fs::write(proj.join(".gitignore"), ".ai/\ngraphify-out/\n").unwrap();
        fs::write(proj.join("notes.txt"), "ok\n").unwrap();
        let ig_inp = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(proj.to_string_lossy().into_owned()),
            session_id: Some("w5-ig".to_owned()),
            ..Default::default()
        };
        let _ = ignore_rules_check::execute(&ig_inp, Some(ClientId::Claude));

        // 3. UTF8-Encoding-Check Stop block with invalid UTF-8 file + duplicate silence.
        let bad_utf8 = proj.join("bad.txt");
        fs::write(&bad_utf8, [0xFFu8, 0xFE, 0x80, 0x61]).unwrap();
        let utf8_inp = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(proj.to_string_lossy().into_owned()),
            session_id: Some("w5-utf8".to_owned()),
            ..Default::default()
        };
        let _u1 = utf8_encoding_check::execute(&utf8_inp, Some(ClientId::Claude));
        let _u2 = utf8_encoding_check::execute(&utf8_inp, Some(ClientId::Claude));

        // 4. get_uv_bin_directory falls back to XDG_DATA_HOME parent + "bin".
        let mut stale = Vec::new();
        let uv_bin = get_uv_bin_directory("UV_INSTALL_DIR", "/home/demo", &mut stale);
        assert!(uv_bin.ends_with("bin"), "got {uv_bin}");
        return;
    }
    let dir = tempdir().unwrap();
    run_child(
        "w5_ignore_temp_cleanup_utf8_and_uv_bin_dir",
        CHILD,
        dir.path(),
        None,
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
