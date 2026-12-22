use std::collections::HashSet;
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_core::tokens::tokenize_command;
use nhm_hooks::install_location_check::{
    self,
    cargo_policy::get_segment_policy_warnings,
    families::{
        get_cim_command_line, get_install_option_value, get_install_positionals,
        get_installer_property_path, get_uv_bin_directory, test_install_flag,
    },
    get_install_advisories,
    physical_path::{
        get_cached_install_query, get_install_system_drive, invoke_install_location_query,
        resolve_physical_path, test_on_system_drive,
    },
    recognizers::get_install_findings,
};
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use serde_json::json;
use tempfile::tempdir;

fn run_isolated(test_name: &str, env_var: &str, root: &Path) {
    let status = Command::new(env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(env_var, root)
        .env("NHM_CLIENT", "claude")
        .env("CLAUDE_PROJECT_DIR", root)
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("LOCALAPPDATA", root)
        .env("HOOKMAKER_ROOT", root)
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "{test_name} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr)
    );
}

fn seg_warns(cmd: &str, root: &str, staged: &mut HashSet<String>, multi: bool) -> Vec<String> {
    get_segment_policy_warnings(&tokenize_command(cmd), root, staged, multi)
        .into_iter()
        .map(|w| w.key)
        .collect()
}

fn rec(cmd: &str, root: &str) -> Vec<(String, String, Option<String>)> {
    let toks = tokenize_command(cmd);
    get_install_findings(&toks, &toks, root, &mut Vec::new())
        .into_iter()
        .map(|f| (f.family, f.package, f.target))
        .collect()
}

#[test]
fn cargo_policy_detects_local_builds_multiple_exes_wsl_and_rustup_rules() {
    let dir = tempdir().unwrap();
    let root = dir.path().to_str().unwrap();
    let bin = dir.path().join("bin");
    fs::create_dir(&bin).unwrap();
    fs::write(bin.join("existing.exe"), b"").unwrap();

    let mut staged = HashSet::new();
    assert!(get_segment_policy_warnings(&[], root, &mut staged, false).is_empty());
    assert!(seg_warns("cargo build --help", root, &mut staged, false).is_empty());
    assert!(seg_warns("cargo package --no-verify", root, &mut staged, false).is_empty());
    assert!(
        seg_warns("cargo build --release", root, &mut staged, false)
            .contains(&"local-release-build".to_owned())
    );
    assert!(
        seg_warns("sudo cargo test", root, &mut staged, false)
            .contains(&"local-release-build".to_owned())
    );
    assert!(
        seg_warns(
            "cp target/release/other.exe bin/other.exe",
            root,
            &mut staged,
            false
        )
        .contains(&"bin-multiple-exes".to_owned())
    );

    let mut staged2 = HashSet::new();
    assert!(
        !seg_warns(
            "cp target/release/other.exe bin/other.exe",
            root,
            &mut staged2,
            true
        )
        .contains(&"bin-multiple-exes".to_owned())
    );

    let mut staged3 = HashSet::new();
    assert!(
        seg_warns(
            "CARGO_TARGET_DIR=/tmp/t cargo check",
            root,
            &mut staged3,
            false
        )
        .contains(&"cargo-target-dir-global".to_owned())
    );
    assert!(
        seg_warns(
            "wsl bash -c \"CARGO_HOME=/mnt/g cargo build\"",
            root,
            &mut HashSet::new(),
            false
        )
        .contains(&"cargo-wsl-mnt-g".to_owned())
    );
    assert!(
        seg_warns(
            "wsl cargo check --config build.build-dir=/mnt/g/cache",
            root,
            &mut HashSet::new(),
            false
        )
        .contains(&"cargo-wsl-mnt-g".to_owned())
    );
    assert!(
        seg_warns(
            "rustup set auto-install enable",
            root,
            &mut HashSet::new(),
            false
        )
        .contains(&"rustup-auto-install".to_owned())
    );
    assert!(
        seg_warns(
            "rustup toolchain install 1.99.0",
            root,
            &mut HashSet::new(),
            false
        )
        .contains(&"rustup-add-toolchain".to_owned())
    );
    assert!(
        !seg_warns(
            "rustup toolchain install --help",
            root,
            &mut HashSet::new(),
            false
        )
        .contains(&"rustup-add-toolchain".to_owned())
    );
    assert!(
        seg_warns("rust-anything setup", root, &mut HashSet::new(), false)
            .contains(&"rust-anything-setup-claude".to_owned())
    );
    assert!(
        !seg_warns(
            "rust-anything setup --agent codex",
            root,
            &mut HashSet::new(),
            false
        )
        .contains(&"rust-anything-setup-claude".to_owned())
    );
    assert!(
        !seg_warns(
            "rust-anything setup --remove",
            root,
            &mut HashSet::new(),
            false
        )
        .contains(&"rust-anything-setup-claude".to_owned())
    );
    assert!(
        !seg_warns(
            "PYTHONIOENCODING=utf-8 rea-video clip.mp4",
            root,
            &mut HashSet::new(),
            false
        )
        .contains(&"rea-video-utf8".to_owned())
    );
    assert!(
        seg_warns("cp a.exe,b.exe bin", root, &mut HashSet::new(), false)
            .contains(&"bin-multiple-exes".to_owned())
    );
    assert!(
        seg_warns(
            "ld -o bin/second.exe main.o",
            root,
            &mut HashSet::new(),
            false
        )
        .contains(&"bin-multiple-exes".to_owned())
    );
}

#[test]
fn cargo_config_env_checks_missing_build_dir_and_wsl_mnt_g() {
    const CHILD: &str = "NHM_COV_CARGO_CFG";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);
        let cfg_path = root_path.join("wsl-config.toml");
        fs::write(
            &cfg_path,
            "[build]\nbuild-dir = \"/mnt/g/cache\"\n[env]\nCARGO_HOME = \"/mnt/g/home\"\n",
        )
        .unwrap();
        let warns = seg_warns(
            "wsl cargo check",
            root_path.to_str().unwrap(),
            &mut HashSet::new(),
            false,
        );
        assert!(warns.contains(&"cargo-wsl-mnt-g".to_owned()), "{warns:?}");

        let win_cfg = root_path.join("win-config.toml");
        fs::write(&win_cfg, "[net]\nretry = 2\n").unwrap();
        let wwarns = seg_warns(
            "cargo check",
            root_path.to_str().unwrap(),
            &mut HashSet::new(),
            false,
        );
        assert!(
            wwarns.contains(&"cargo-missing-build-dir".to_owned()),
            "{wwarns:?}"
        );
        return;
    }

    let root = tempdir().unwrap();
    let status = Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "cargo_config_env_checks_missing_build_dir_and_wsl_mnt_g",
            "--nocapture",
        ])
        .current_dir(root.path())
        .env(CHILD, root.path())
        .env(
            "INSTALL_LOCATION_CARGO_WSL_CONFIG",
            root.path().join("wsl-config.toml"),
        )
        .env(
            "INSTALL_LOCATION_CARGO_WIN_CONFIG",
            root.path().join("win-config.toml"),
        )
        .env_remove("CARGO_TARGET_DIR")
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr)
    );
}

#[test]
fn outside_guard_and_apk_rules_cover_redirects_copy_and_reverse_tools() {
    let root = r"G:\Repos\demo";
    assert!(
        seg_warns("echo hi >> /tmp/out.log", root, &mut HashSet::new(), false)
            .contains(&"outside-project-write".to_owned())
    );
    assert!(
        seg_warns("echo hi 2>/var/tmp/e.log", root, &mut HashSet::new(), false)
            .contains(&"outside-project-write".to_owned())
    );
    assert!(
        seg_warns(
            "Copy-Item a.txt -Destination /tmp/b.txt",
            root,
            &mut HashSet::new(),
            false
        )
        .contains(&"outside-project-write".to_owned())
    );
    assert!(
        seg_warns("mv a.txt ../escape/b.txt", root, &mut HashSet::new(), false)
            .contains(&"outside-project-write".to_owned())
    );
    assert!(seg_warns("echo hi > nul", root, &mut HashSet::new(), false).is_empty());
    assert!(seg_warns("echo hi > inside.txt", root, &mut HashSet::new(), false).is_empty());
    assert!(
        seg_warns(
            "python repack.py app.apk -o /tmp/repacked.apk",
            root,
            &mut HashSet::new(),
            false
        )
        .contains(&"apk-unpack-outside-project".to_owned())
    );
    assert!(
        seg_warns("zip -d app.apk META-INF/", root, &mut HashSet::new(), false)
            .contains(&"apk-meta-inf-strip".to_owned())
    );
    assert!(
        seg_warns(
            "adb install-multiple a.apk b.apk",
            root,
            &mut HashSet::new(),
            false
        )
        .contains(&"apk-adb-install".to_owned())
    );
}

#[test]
fn install_families_and_recognizers_handle_all_tool_variants() {
    let toks = tokenize_command("--flag --opt val --eq=hello pkg1 -x");
    assert_eq!(get_install_option_value(&toks, &["--opt"]), Some("val"));
    assert_eq!(get_install_option_value(&toks, &["--eq"]), Some("hello"));
    assert!(test_install_flag(&toks, &["--flag"]));
    assert_eq!(get_install_positionals(&toks, &["--opt"]), vec!["pkg1"]);
    assert_eq!(
        get_installer_property_path(&tokenize_command(r#"setup.exe INSTALLDIR="D:\Apps\Demo""#)),
        Some(r"D:\Apps\Demo".to_owned())
    );
    assert_eq!(
        get_installer_property_path(&tokenize_command(r"setup.exe /DIR=D:\Inno")),
        Some(r"D:\Inno".to_owned())
    );
    assert_eq!(
        get_installer_property_path(&tokenize_command(r"setup.exe /D=D:\Nsis App")),
        Some(r"D:\Nsis App".to_owned())
    );
    assert_eq!(
        get_cim_command_line(&tokenize_command(
            "Invoke-CimMethod CommandLine='setup.exe /S'"
        )),
        Some("setup.exe /S".to_owned())
    );
    assert!(get_uv_bin_directory("MISSING_VAR", r"C:\Users\Demo", &mut Vec::new()).contains("bin"));

    let root = r"G:\Repos\demo";
    assert_eq!(
        rec("winget install --scope user Demo.App", root)[0].0,
        "winget"
    );
    assert_eq!(rec("cinst demo-pkg", root)[0].0, "choco");
    assert_eq!(rec("pip install --target D:/lib pkg", root)[0].0, "pip");
    assert!(rec("pip install ./venv/Scripts/activate pkg", root).is_empty());
    assert!(rec("python3 -m pip list", root).is_empty());
    assert_eq!(
        rec("explorer cuda_12.8.0_windows.exe", root)[0].0,
        "installer"
    );
    assert_eq!(
        rec(
            "Start-Process -FilePath python-3.12.1-amd64.exe -ArgumentList InstallAllUsers=1",
            root
        )[0]
        .0,
        "installer"
    );
    assert_eq!(rec("msiexec /i app.msi", root)[0].0, "installer");
    assert!(rec("msiexec /x app.msi", root).is_empty());
    assert!(rec("uninstall.exe", root).is_empty());
    assert_eq!(rec("ollama pull llama3", root)[0].0, "ollama");
    assert_eq!(
        rec("Install-Module -Name Pester -Scope AllUsers", root)[0].0,
        "PowerShell"
    );
    assert_eq!(rec("Install-Module -Name Pester", root)[0].0, "PowerShell");
    assert_eq!(
        rec(
            "Invoke-CimMethod CommandLine='cargo install ripgrep --root D:/tools'",
            root
        )[0]
        .0,
        "cargo"
    );
}

#[test]
fn physical_path_cache_and_advisory_deduplication_work_end_to_end() {
    const CHILD: &str = "NHM_COV_INSTALL_EXEC";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);
        let project = root_path.join("proj");
        let state = root_path.join("state");
        fs::create_dir_all(&project).unwrap();
        let cwd = project.to_str().unwrap();

        let drive = get_install_system_drive();
        assert!(!drive.is_empty());
        assert!(!resolve_physical_path(cwd).is_empty());
        let _ = test_on_system_drive(&format!("{drive}\\example"));
        assert!(invoke_install_location_query("unknown-kind", "echo", &[], 1).is_none());

        let cache = state.join("query-cache.txt");
        fs::create_dir_all(&state).unwrap();
        let legacy = format!(
            "{}\tC:\\cached-prefix\r\n",
            nhm_core::hash::short_hash("npm-prefix|npm|")
        );
        fs::write(&cache, &legacy).unwrap();
        // Legacy rows cannot authorize queries for a rejected program.
        assert!(get_cached_install_query(&cache, "npm-prefix", "untrusted", &[], 1).is_none());
        assert_eq!(fs::read_to_string(&cache).unwrap(), legacy);

        let toks = tokenize_command("cargo build; mkdir /tmp/outside-demo");
        let first = get_install_advisories(&toks, cwd, "inst-s1", &state, false, 1);
        assert!(first.iter().any(|l| l.contains("BUILD:")), "{first:?}");
        assert!(
            first.iter().any(|l| l.contains("OUTSIDE-PROJECT:")),
            "{first:?}"
        );
        let second = get_install_advisories(&toks, cwd, "inst-s1", &state, false, 1);
        assert!(second.is_empty(), "expected dedup, got {second:?}");

        let silent = HookInput {
            hook_event_name: Some("PostToolUse".to_owned()),
            ..HookInput::default()
        };
        assert_eq!(
            install_location_check::execute(&silent, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        let pre = HookInput {
            hook_event_name: Some("PreToolUse".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("inst-s2".to_owned()),
            tool_input: Some(json!({
                "command": ["cargo", "test"],
                "description": "Multi-binary reason: helper binary"
            })),
            ..HookInput::default()
        };
        let out = install_location_check::execute(&pre, Some(ClientId::Claude));
        assert_eq!(out.kind, HookResultKind::Advisory);
        assert!(out.message.contains("BUILD:"));
        return;
    }

    let root = tempdir().unwrap();
    run_isolated(
        "physical_path_cache_and_advisory_deduplication_work_end_to_end",
        CHILD,
        root.path(),
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
