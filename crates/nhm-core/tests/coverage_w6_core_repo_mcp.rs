use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_core::json_io::{add_carryover_note, get_carryover_text};
use nhm_core::mcp_disable::{
    HarnessDisablePaths, get_project_disabled_mcp_servers,
    get_project_disabled_mcp_servers_with_paths, test_mcp_server_disabled,
};
use nhm_core::repo_trust::{
    get_repository_approval_identity, get_repository_approval_path, get_repository_physical_root,
    set_repository_root_approval, test_repository_root_approval,
    test_repository_root_approval_json,
};
use serde_json::json;
use tempfile::tempdir;

fn run_isolated(test_name: &str, sentinel: &str, root: &Path, extras: &[(&str, &str)]) {
    let mut cmd = Command::new(env::current_exe().unwrap());
    cmd.args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(sentinel, root);
    for key in [
        "HOOKMAKER_STATE_DIR",
        "LOCALAPPDATA",
        "APPDATA",
        "XDG_STATE_HOME",
        "XDG_DATA_HOME",
        "HOME",
        "USERPROFILE",
        "CLAUDE_USER_JSON_PATH",
        "CLAUDE_SETTINGS_FILES",
        "GEMINI_PROJECT_POLICIES_PATH",
        "CODEX_CONFIG_TOML_PATH",
        "HERMES_CONFIG_YAML_PATH",
        "HERMES_HOME",
    ] {
        cmd.env_remove(key);
    }
    for (k, v) in extras {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn try_symlink_dir(target: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_dir(target, link).is_ok()
    }
}

fn try_symlink_file(target: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
    #[cfg(windows)]
    {
        std::os::windows::fs::symlink_file(target, link).is_ok()
    }
}

#[test]
fn w6_repo_trust_symlinks_relative_gitdir_oversize_and_approval_rejections() {
    const CHILD: &str = "NHM_W6_REPO_TRUST";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        assert!(get_repository_physical_root("dir?name").is_err());

        let rel_repo = root.join("rel-repo");
        fs::create_dir_all(rel_repo.join(".git")).unwrap();
        assert!(Path::new(&get_repository_physical_root("rel-repo/./sub/..").unwrap()).is_dir());

        #[cfg(windows)]
        assert!(Path::new(&get_repository_physical_root("%NHM_W6_REPO_ENV%").unwrap()).is_dir());

        let sym_repo = root.join("sym-repo");
        if try_symlink_dir(&rel_repo, &sym_repo) {
            assert!(get_repository_physical_root(&sym_repo.to_string_lossy()).is_err());
        }

        let real_git = root.join("real-git-dir");
        fs::create_dir_all(&real_git).unwrap();
        let sym_git_repo = root.join("sym-git-repo");
        fs::create_dir_all(&sym_git_repo).unwrap();
        if try_symlink_dir(&real_git, &sym_git_repo.join(".git")) {
            assert!(get_repository_approval_identity(&sym_git_repo.to_string_lossy()).is_err());
        }

        // Relative gitdir, BOM, missing target, oversized (>16 KiB), invalid UTF-8.
        let wt_rel = root.join("wt-rel");
        fs::create_dir_all(&wt_rel).unwrap();
        let wt_s = wt_rel.to_string_lossy().into_owned();
        fs::write(wt_rel.join(".git"), "gitdir: ../real-git-dir\n").unwrap();
        assert!(
            get_repository_approval_identity(&wt_s)
                .unwrap()
                .git_directory
                .ends_with("real-git-dir")
        );
        fs::write(wt_rel.join(".git"), "\u{FEFF}gitdir: ../real-git-dir\n").unwrap();
        assert!(get_repository_approval_identity(&wt_s).is_ok());
        fs::write(wt_rel.join(".git"), "gitdir: ../missing-git-dir\n").unwrap();
        assert!(get_repository_approval_identity(&wt_s).is_err());
        fs::write(wt_rel.join(".git"), vec![b'a'; 17_000]).unwrap();
        assert!(get_repository_approval_identity(&wt_s).is_err());
        fs::write(wt_rel.join(".git"), [0xff_u8, 0xfe_u8, 0xfd_u8]).unwrap();
        assert!(get_repository_approval_identity(&wt_s).is_err());

        // Approval lifecycle edge cases: revoke absent, mismatch fields, oversize, symlink, dir.
        let repo_s = rel_repo.to_string_lossy().into_owned();
        let id = get_repository_approval_identity(&repo_s).unwrap();
        let ap_path = get_repository_approval_path(&id.root).unwrap();
        set_repository_root_approval(&repo_s, false, true, false).unwrap();
        assert!(!test_repository_root_approval_json(Some(&json!({ "Root": id.root }))).unwrap());
        set_repository_root_approval(&repo_s, true, false, true).unwrap();
        assert!(test_repository_root_approval(&id));

        for (k, bad_val) in [
            ("schema", json!(2)),
            ("root", json!("/wrong/root")),
            ("gitDirectory", json!("/wrong/git")),
            ("repositoryIdentity", json!("wrong")),
            ("ownerIdentity", json!("wrong")),
        ] {
            let mut rec = json!({
                "schema": 1, "root": id.root, "gitDirectory": id.git_directory,
                "repositoryIdentity": id.identity, "ownerIdentity": id.owner,
                "approvedUtc": "2026-01-01T00:00:00Z",
            });
            rec[k] = bad_val;
            fs::write(&ap_path, rec.to_string()).unwrap();
            assert!(!test_repository_root_approval(&id), "field {k}");
        }

        fs::write(&ap_path, vec![b' '; 17_000]).unwrap();
        assert!(!test_repository_root_approval(&id));

        fs::remove_file(&ap_path).unwrap();
        let decoy = root.join("decoy.json");
        fs::write(&decoy, "{}").unwrap();
        if try_symlink_file(&decoy, &ap_path) {
            assert!(!test_repository_root_approval(&id));
            assert!(set_repository_root_approval(&repo_s, true, false, true).is_err());
            fs::remove_file(&ap_path).unwrap();
        }

        fs::create_dir_all(&ap_path).unwrap();
        assert!(!test_repository_root_approval(&id));
        assert!(set_repository_root_approval(&repo_s, false, true, false).is_err());
        fs::remove_dir_all(&ap_path).unwrap();
        return;
    }

    let dir = tempdir().unwrap();
    let rel_target = dir.path().join("rel-repo");
    fs::create_dir_all(&rel_target).unwrap();
    let state_dir = dir.path().join("state").to_string_lossy().into_owned();
    let home = dir.path().join("home").to_string_lossy().into_owned();
    let env_target = rel_target.to_string_lossy().into_owned();
    run_isolated(
        "w6_repo_trust_symlinks_relative_gitdir_oversize_and_approval_rejections",
        CHILD,
        dir.path(),
        &[
            ("HOOKMAKER_STATE_DIR", &state_dir),
            ("HOME", &home),
            ("USERPROFILE", &home),
            ("NHM_W6_REPO_ENV", &env_target),
        ],
    );
}

#[test]
fn w6_state_root_fallbacks_and_hermes_env_path() {
    const CHILD: &str = "NHM_W6_STATE_FALLBACK";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let proj_s = proj.to_string_lossy().into_owned();
        let hi = json!({ "cwd": proj_s });

        match env::var("NHM_W6_MODE").unwrap().as_str() {
            "xdg" => {
                assert!(
                    get_repository_approval_path(&proj_s)
                        .unwrap()
                        .to_string_lossy()
                        .contains("xdg-state")
                );
                add_carryover_note(Some(hi.clone()), "xdg-note".to_owned()).unwrap();
                #[cfg(not(windows))]
                assert!(
                    get_carryover_text(Some(hi))
                        .unwrap()
                        .as_str()
                        .unwrap()
                        .contains("xdg-note")
                );
                fs::write(
                    root.join("hermes-explicit.yaml"),
                    "plugins:\n  disabled: [slint]\n",
                )
                .unwrap();
                let dis = get_project_disabled_mcp_servers_with_paths(
                    &proj_s,
                    &HarnessDisablePaths::default(),
                );
                assert!(test_mcp_server_disabled(&dis, "slint-docs"));
            }
            "home" => {
                assert!(
                    get_repository_approval_path(&proj_s)
                        .unwrap()
                        .to_string_lossy()
                        .contains(".local")
                );
                add_carryover_note(Some(hi.clone()), "home-note".to_owned()).unwrap();
                #[cfg(not(windows))]
                assert!(
                    get_carryover_text(Some(hi))
                        .unwrap()
                        .as_str()
                        .unwrap()
                        .contains("home-note")
                );
            }
            "none" => {
                assert!(get_repository_approval_path(&proj_s).is_err());
                assert!(
                    add_carryover_note(Some(hi.clone()), "drop".to_owned())
                        .unwrap()
                        .is_null()
                );
                assert_eq!(get_carryover_text(Some(hi)).unwrap(), json!(""));
                assert!(get_project_disabled_mcp_servers(&proj_s, "", &[]).is_empty());
            }
            other => panic!("unexpected mode {other}"),
        }
        return;
    }

    let dir = tempdir().unwrap();
    let xdg_state = dir.path().join("xdg-state").to_string_lossy().into_owned();
    let xdg_data = dir.path().join("xdg-data").to_string_lossy().into_owned();
    let home = dir.path().join("home-dir").to_string_lossy().into_owned();
    let hy = dir
        .path()
        .join("hermes-explicit.yaml")
        .to_string_lossy()
        .into_owned();
    let tn = "w6_state_root_fallbacks_and_hermes_env_path";
    run_isolated(
        tn,
        CHILD,
        dir.path(),
        &[
            ("NHM_W6_MODE", "xdg"),
            ("XDG_STATE_HOME", &xdg_state),
            ("XDG_DATA_HOME", &xdg_data),
            ("HERMES_CONFIG_YAML_PATH", &hy),
        ],
    );
    run_isolated(
        tn,
        CHILD,
        dir.path(),
        &[("NHM_W6_MODE", "home"), ("HOME", &home)],
    );
    run_isolated(tn, CHILD, dir.path(), &[("NHM_W6_MODE", "none")]);
}

#[test]
fn w6_mcp_disable_env_fallbacks_and_parser_edge_cases() {
    const CHILD: &str = "NHM_W6_MCP_DIS";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        let proj = root.join("proj-a");
        fs::create_dir_all(&proj).unwrap();
        let proj_s = proj.to_string_lossy().into_owned();
        let proj_fwd = proj_s.replace('\\', "/");
        #[cfg(windows)]
        let cj_key = format!(r"\\?\{proj_fwd}//");
        #[cfg(not(windows))]
        let cj_key = format!("{proj_fwd}//");

        let bad_key = format!("{proj_fwd}/bad");
        fs::write(
            root.join("cj.json"),
            json!({
                "projects": {
                    "relative/skip": { "disabledMcpServers": ["RelSkip"] },
                    cj_key: { "mcpServers": { "ProjOff": { "enabled": false }, "ProjOn": { "enabled": true } } },
                    bad_key: "not-an-object"
                }
            }).to_string(),
        ).unwrap();
        fs::write(
            root.join("s1.json"),
            json!({
                "deniedMcpServers": [{ "other": "x" }, 123, "S1Srv"],
                "enabledPlugins": { "notbool": "yes", "rust-anything": false }
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            root.join("s2.json"),
            json!({ "deniedMcpServers": ["S2Srv"] }).to_string(),
        )
        .unwrap();
        fs::write(
            root.join("gp.json"),
            json!({
                "projects": [
                    { "path": format!(r"\\?\{proj_fwd}"), "disabledMcpServers": ["GemPathSrv"], "disabledPlugins": ["", "unknown@plugin", "slint@slint"] },
                    { "path": "/other/proj", "disabledMcpServers": ["GemSkip"] }
                ]
            }).to_string(),
        ).unwrap();

        let escaped = proj_fwd.replace('\\', "\\\\");
        fs::write(
            root.join("cx.toml"),
            format!(
                "[projects.\"{escaped}\"]\n\
                 not_a_kv_line\n\
                 disabled_mcp_servers = [\"InlineA\", \"InlineB\"]\n\
                 disabled_mcp_servers = [\"OpenItem\",\n\
                   \"MidItem\", # trailing # comment\n\
                   'EndItem''s']\n\
                 disabled_mcp_servers = \"scalar\"\n\
                 mcp_servers.\"dot.srv\".enabled = false\n\
                 mcp_servers.\"esc\\\\x\\\"q\".enabled = false\n\
                 mcp_servers.\"on.srv\".enabled = true\n\
                 [projects.\"{escaped}\".mcp_servers.SubOff]\n\
                 enabled = false\n\
                 [projects.\"{escaped}\".mcp_servers.SubOn]\n\
                 enabled = true\n"
            ),
        )
        .unwrap();

        let hermes_home = root.join("hermes-home");
        fs::create_dir_all(&hermes_home).unwrap();
        fs::write(
            hermes_home.join("config.yaml"),
            "plugins:\n  disabled:\n    - \"cloudflare\" # inline\n  enabled:\n    - keep\ntop:\n  disabled: [\"nope\"]\n",
        ).unwrap();

        let dis =
            get_project_disabled_mcp_servers_with_paths(&proj_s, &HarnessDisablePaths::default());
        for expected in [
            "ProjOff",
            "S1Srv",
            "S2Srv",
            "rust-anything",
            "GemPathSrv",
            "slint-docs",
            "slint-preview",
            "InlineA",
            "InlineB",
            "OpenItem",
            "MidItem",
            "EndItem's",
            "dot.srv",
            "SubOff",
            "cloudflare",
        ] {
            assert!(
                test_mcp_server_disabled(&dis, expected),
                "missing {expected} in {dis:?}"
            );
        }
        for absent in ["RelSkip", "ProjOn", "GemSkip", "on.srv", "SubOn"] {
            assert!(
                !test_mcp_server_disabled(&dis, absent),
                "unexpected {absent}"
            );
        }

        // Bounded reader edge cases & non-object Gemini/scalar Hermes fallbacks.
        let bad_utf8 = root.join("bad-utf8.json");
        let huge = root.join("huge.json");
        let scalar_gp = root.join("scalar-gp.json");
        let scalar_h = root.join("scalar-h.yaml");
        fs::write(&bad_utf8, [0xff_u8, 0xfe_u8]).unwrap();
        fs::write(&huge, vec![b' '; 2 * 1024 * 1024 + 1]).unwrap();
        fs::write(&scalar_gp, r#"{"projects": null}"#).unwrap();
        fs::write(&scalar_h, "plugins:\n  disabled: none\n").unwrap();
        let empty = get_project_disabled_mcp_servers_with_paths(
            &proj_s,
            &HarnessDisablePaths {
                user_claude_json: &root.to_string_lossy(),
                settings_paths: &[
                    bad_utf8.to_string_lossy().into_owned(),
                    huge.to_string_lossy().into_owned(),
                ],
                gemini_policies_json: &scalar_gp.to_string_lossy(),
                codex_config_toml: &root.join("missing.toml").to_string_lossy(),
                hermes_config_yaml: &scalar_h.to_string_lossy(),
            },
        );
        assert!(empty.is_empty());
        return;
    }

    let dir = tempdir().unwrap();
    let cj = dir.path().join("cj.json").to_string_lossy().into_owned();
    let sf = format!(
        "{}; ;{}",
        dir.path().join("s1.json").to_string_lossy(),
        dir.path().join("s2.json").to_string_lossy()
    );
    let gp = dir.path().join("gp.json").to_string_lossy().into_owned();
    let cx = dir.path().join("cx.toml").to_string_lossy().into_owned();
    let hh = dir
        .path()
        .join("hermes-home")
        .to_string_lossy()
        .into_owned();
    run_isolated(
        "w6_mcp_disable_env_fallbacks_and_parser_edge_cases",
        CHILD,
        dir.path(),
        &[
            ("CLAUDE_USER_JSON_PATH", &cj),
            ("CLAUDE_SETTINGS_FILES", &sf),
            ("GEMINI_PROJECT_POLICIES_PATH", &gp),
            ("CODEX_CONFIG_TOML_PATH", &cx),
            ("HERMES_HOME", &hh),
        ],
    );
}

#[path = "support/child_root.rs"]
mod child_root;
