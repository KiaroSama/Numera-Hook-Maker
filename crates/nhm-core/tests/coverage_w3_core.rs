use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_core::mcp_disable::{
    HarnessDisablePaths, convert_from_mcp_disable_json, get_project_disabled_mcp_servers,
    get_project_disabled_mcp_servers_with_paths, read_mcp_disable_json_file,
    test_mcp_server_disabled, test_mcp_server_disabled_json,
};
use nhm_core::repo_trust::{
    get_repository_approval_identity, get_repository_approval_path, get_repository_identity_hash,
    get_repository_owner_identity, get_repository_physical_root, set_repository_root_approval,
    test_repository_root_approval, test_repository_root_approval_json,
};
use serde_json::json;
use tempfile::tempdir;

fn run_isolated(test_name: &str, sentinel: &str, root: &Path) {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(sentinel, root)
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("LOCALAPPDATA", root.join("localdata"))
        .env("APPDATA", root.join("appdata"))
        .env("XDG_DATA_HOME", root.join("xdgdata"))
        .env("HOOKMAKER_STATE_DIR", root.join("state"))
        .env_remove("CLAUDE_USER_JSON_PATH")
        .env_remove("CLAUDE_SETTINGS_FILES")
        .env_remove("GEMINI_PROJECT_POLICIES_PATH")
        .env_remove("CODEX_CONFIG_TOML_PATH")
        .env_remove("HERMES_CONFIG_YAML_PATH")
        .env_remove("HERMES_HOME")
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
fn mcp_disable_covers_all_parsers_env_fallbacks_and_edge_cases() {
    const CHILD: &str = "NHM_W3_MCP_DIS";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        let home = root.join("home");
        let proj = root.join("demo-proj");
        fs::create_dir_all(proj.join(".claude")).unwrap();
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::create_dir_all(home.join(".gemini/config")).unwrap();
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::create_dir_all(home.join(".hermes")).unwrap();

        assert!(convert_from_mcp_disable_json("   ").is_none());
        assert!(convert_from_mcp_disable_json("\u{FEFF}{bad").is_none());
        assert!(convert_from_mcp_disable_json("\u{FEFF}{\"ok\":true}").is_some());
        assert!(read_mcp_disable_json_file("").is_none());
        assert!(read_mcp_disable_json_file(&root.join("missing.json").to_string_lossy()).is_none());
        let empty_f = root.join("empty.json");
        fs::write(&empty_f, "").unwrap();
        assert!(read_mcp_disable_json_file(&empty_f.to_string_lossy()).is_none());

        let proj_str = proj.to_string_lossy().into_owned();
        let proj_fwd = proj_str.replace('\\', "/");

        // User home defaults across all 5 harnesses (include distinct Windows-style dual keys).
        let dual_fwd = if proj_fwd == proj_str {
            format!("{proj_fwd}/")
        } else {
            proj_fwd.clone()
        };
        fs::write(
            home.join(".claude.json"),
            json!({
                "projects": {
                    &dual_fwd: { "disabledMcpServers": ["Alpha", "  ", 42] },
                    &proj_str: { "disabledMcpServers": ["Beta"] }
                }
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            home.join(".claude/settings.json"),
            json!({
                "enabledPlugins": {
                    "rust-anything@rust-anything": false,
                    "cloudflare@cloudflare": false
                },
                "deniedMcpServers": [{"serverName": "ObjSrv"}, "StrSrv", 99],
                "permissions": {"deny": ["mcp__RegexSrv__*", "Bash(*)"]}
            })
            .to_string(),
        )
        .unwrap();
        // Later project-local settings re-enables cloudflare.
        fs::write(
            proj.join(".claude/settings.local.json"),
            json!({
                "enabledPlugins": { "cloudflare@cloudflare": true }
            })
            .to_string(),
        )
        .unwrap();
        fs::write(
            home.join(".gemini/config/project-policies.json"),
            json!({
                "projects": {
                    &proj_fwd: {
                        "disabledMcpServers": ["GemObj", 7, true],
                        "disabledPlugins": ["chrome-devtools-mcp@chrome-devtools-plugins"]
                    }
                }
            })
            .to_string(),
        )
        .unwrap();
        // Multiline TOML array, inline disabled flag, comment with hash, quoted escapes.
        let escaped = proj_fwd.replace('\\', "\\\\");
        let toml = format!(
            "[projects.\"{escaped}\"]\n\
             disabledMcpServers = [\n\
               \"MultiA\", # comment\n\
               'MultiB''s'\n\
             ]\n\
             mcp_servers.\"DotSrv\".enabled = false\n\
             # skip me\n\
             [projects.\"{escaped}\".mcp_servers.SubSrv]\n\
             enabled = false\n\
             [projects.\"/other/path\"]\n\
             disabled_mcp_servers = [\"IgnoreMe\"]\n"
        );
        fs::write(home.join(".codex/config.toml"), toml).unwrap();
        fs::write(
            home.join(".hermes/config.yaml"),
            "other:\n  disabled: [\"nope\"]\nplugins:\n  disabled: [\"context-mode\", \"unknown\"]\n  enabled:\n    - ok\n",
        )
        .unwrap();

        let dis = get_project_disabled_mcp_servers(&proj_str, "", &[]);
        for want in [
            "Alpha",
            "Beta",
            "ObjSrv",
            "StrSrv",
            "RegexSrv",
            "rust-anything",
            "GemObj",
            "7",
            "true",
            "chrome-devtools",
            "MultiA",
            "DotSrv",
            "SubSrv",
            "context-mode",
        ] {
            assert!(
                test_mcp_server_disabled(&dis, want),
                "missing {want} in {dis:?}"
            );
        }
        assert!(!test_mcp_server_disabled(&dis, "cloudflare"));
        assert!(!test_mcp_server_disabled(&dis, "IgnoreMe"));
        assert!(!test_mcp_server_disabled(&dis, "   "));

        let jval = json!(["Foo", 12]);
        assert!(test_mcp_server_disabled_json(Some(&jval), "foo"));
        assert!(!test_mcp_server_disabled_json(Some(&jval), "bar"));
        assert!(!test_mcp_server_disabled_json(Some(&jval), " "));
        assert!(!test_mcp_server_disabled_json(None, "foo"));
        assert!(!test_mcp_server_disabled_json(Some(&json!("str")), "foo"));

        // Explicit env overrides (CLAUDE_SETTINGS_FILES, HERMES_HOME).
        let custom_set = root.join("custom-set.json");
        fs::write(&custom_set, r#"{"deniedMcpServers":["EnvSetSrv"]}"#).unwrap();
        let hermes_dir = root.join("hermes-alt");
        fs::create_dir_all(&hermes_dir).unwrap();
        fs::write(
            hermes_dir.join("config.yaml"),
            "plugins:\n  disabled:\n    - claude-bughunter\n",
        )
        .unwrap();
        let res_env = get_project_disabled_mcp_servers_with_paths(
            &proj_str,
            &HarnessDisablePaths {
                user_claude_json: &root.join("none.json").to_string_lossy(),
                settings_paths: &[custom_set.to_string_lossy().into_owned()],
                gemini_policies_json: &root.join("none.json").to_string_lossy(),
                codex_config_toml: &root.join("none.toml").to_string_lossy(),
                hermes_config_yaml: &hermes_dir.join("config.yaml").to_string_lossy(),
            },
        );
        assert!(test_mcp_server_disabled(&res_env, "EnvSetSrv"));
        assert!(test_mcp_server_disabled(&res_env, "hackerone"));
        return;
    }
    let dir = tempdir().unwrap();
    run_isolated(
        "mcp_disable_covers_all_parsers_env_fallbacks_and_edge_cases",
        CHILD,
        dir.path(),
    );
}

#[test]
fn repo_trust_covers_physical_root_worktree_approval_and_rejections() {
    const CHILD: &str = "NHM_W3_REPO_TRUST";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        assert!(!get_repository_identity_hash("abc").is_empty());
        assert!(!get_repository_owner_identity().unwrap().is_empty());

        // Rejections: empty, wildcard, missing, file instead of dir.
        assert!(get_repository_physical_root("").is_err());
        assert!(get_repository_physical_root("foo*bar").is_err());
        assert!(get_repository_physical_root(&root.join("missing").to_string_lossy()).is_err());
        let a_file = root.join("notdir.txt");
        fs::write(&a_file, "x").unwrap();
        assert!(get_repository_physical_root(&a_file.to_string_lossy()).is_err());

        // Repo without .git fails approval identity.
        let bare = root.join("no-git");
        fs::create_dir_all(&bare).unwrap();
        assert!(get_repository_approval_identity(&bare.to_string_lossy()).is_err());

        // Worktree .git file invalid vs valid.
        let wt = root.join("wt-repo");
        let real_git = root.join("real-git");
        fs::create_dir_all(&wt).unwrap();
        fs::create_dir_all(&real_git).unwrap();
        fs::write(wt.join(".git"), "garbage").unwrap();
        assert!(get_repository_approval_identity(&wt.to_string_lossy()).is_err());
        fs::write(
            wt.join(".git"),
            format!("gitdir: {}\n", real_git.to_string_lossy()),
        )
        .unwrap();
        let wt_id = get_repository_approval_identity(&wt.to_string_lossy()).unwrap();
        assert!(!test_repository_root_approval(&wt_id));

        // Standard repo approval roundtrip + JSON mismatch + revoke check.
        let repo = root.join("repo");
        fs::create_dir_all(repo.join(".git")).unwrap();
        let repo_str = repo.to_string_lossy().into_owned();
        let id = get_repository_approval_identity(&repo_str).unwrap();
        let ap = get_repository_approval_path(&repo_str).unwrap();
        assert!(!ap.exists());
        assert!(!test_repository_root_approval(&id));
        assert!(set_repository_root_approval(&repo_str, true, true, true).is_err());
        assert!(set_repository_root_approval(&repo_str, true, false, false).is_err());
        set_repository_root_approval(&repo_str, true, false, true).unwrap();
        assert!(ap.is_file());
        assert!(test_repository_root_approval(&id));
        let id_json = json!({
            "Root": id.root,
            "GitDirectory": id.git_directory,
            "Identity": id.identity,
            "Owner": id.owner,
        });
        assert!(test_repository_root_approval_json(Some(&id_json)).unwrap());
        assert!(test_repository_root_approval_json(Some(&json!({"bad": true}))).is_err());
        assert!(test_repository_root_approval_json(None).is_err());
        set_repository_root_approval(&repo_str, false, true, false).unwrap();
        assert!(!test_repository_root_approval(&id));
        return;
    }
    let dir = tempdir().unwrap();
    run_isolated(
        "repo_trust_covers_physical_root_worktree_approval_and_rejections",
        CHILD,
        dir.path(),
    );
}

#[path = "support/child_root.rs"]
mod child_root;
