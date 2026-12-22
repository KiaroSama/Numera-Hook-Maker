use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

use nhm_core::mcp_disable::{
    HarnessDisablePaths, convert_from_mcp_disable_json,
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

#[test]
fn w5_repo_trust_approval_lifecycle_and_validation_errors() {
    const CHILD: &str = "NHM_W5_REPO_TRUST";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = PathBuf::from(sb);
        let repo = root.join("repo");
        fs::create_dir_all(&repo).unwrap();
        let _ = Command::new("git")
            .args(["init", "-b", "main"])
            .arg(&repo)
            .output()
            .unwrap();
        let repo_s = repo.to_string_lossy().into_owned();

        assert_eq!(get_repository_identity_hash("abc").len(), 64);
        assert!(!get_repository_owner_identity().unwrap().is_empty());
        assert!(!get_repository_physical_root(&repo_s).unwrap().is_empty());
        assert!(get_repository_physical_root("").is_err());

        assert!(set_repository_root_approval(&repo_s, false, false, false).is_err());
        assert!(set_repository_root_approval(&repo_s, true, true, true).is_err());
        assert!(set_repository_root_approval(&repo_s, true, false, false).is_err());

        let id = get_repository_approval_identity(&repo_s).unwrap();
        assert!(!test_repository_root_approval(&id));
        assert!(test_repository_root_approval_json(None).is_err());
        assert!(test_repository_root_approval_json(Some(&json!("str"))).is_err());
        assert!(test_repository_root_approval_json(Some(&json!({}))).is_err());

        set_repository_root_approval(&repo_s, true, false, true).unwrap();
        assert!(test_repository_root_approval(&id));
        let json_id = json!({
            "Root": id.root,
            "GitDirectory": id.git_directory,
            "Identity": id.identity,
            "Owner": id.owner,
        });
        assert!(test_repository_root_approval_json(Some(&json_id)).unwrap());

        // Corrupt approval file returns false.
        let ap_path = get_repository_approval_path(&id.root).unwrap();
        fs::write(&ap_path, "{corrupt").unwrap();
        assert!(!test_repository_root_approval(&id));

        // Revoke removes approval.
        set_repository_root_approval(&repo_s, false, true, false).unwrap();
        assert!(!test_repository_root_approval(&id));
        return;
    }
    let dir = tempdir().unwrap();
    let out = Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "w5_repo_trust_approval_lifecycle_and_validation_errors",
            "--nocapture",
        ])
        .current_dir(dir.path())
        .env(CHILD, dir.path())
        .env("HOME", dir.path().join("home"))
        .env("USERPROFILE", dir.path().join("home"))
        .env("LOCALAPPDATA", dir.path().join("localdata"))
        .env("XDG_DATA_HOME", dir.path().join("xdgdata"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn w5_mcp_disable_all_five_harnesses_and_edge_cases() {
    let dir = tempdir().unwrap();
    let proj = dir.path().join("MyProj");
    fs::create_dir_all(&proj).unwrap();
    let proj_fwd = proj.to_string_lossy().replace('\\', "/");

    assert!(convert_from_mcp_disable_json("{bad").is_none());
    assert!(convert_from_mcp_disable_json(r#"{"a":1}"#).is_some());
    assert!(
        read_mcp_disable_json_file(&dir.path().join("missing.json").to_string_lossy()).is_none()
    );

    let claude_json = dir.path().join("claude.json");
    fs::write(
        &claude_json,
        json!({
            "projects": {
                proj_fwd.clone(): { "disabledMcpServers": ["Alpha", "alpha"] }
            }
        })
        .to_string(),
    )
    .unwrap();
    let settings = dir.path().join("settings.local.json");
    fs::write(
        &settings,
        json!({
            "deniedMcpServers": [{"serverName": "Beta"}],
            "permissions": {"deny": ["mcp__Gamma__*"]}
        })
        .to_string(),
    )
    .unwrap();
    let gemini = dir.path().join("project-policies.json");
    fs::write(
        &gemini,
        json!({
            "projects": [{
                "matchKey": proj_fwd.to_lowercase(),
                "disabledMcpServers": ["Delta"]
            }]
        })
        .to_string(),
    )
    .unwrap();
    let codex = dir.path().join("config.toml");
    fs::write(
        &codex,
        format!("[projects.\"{proj_fwd}\"]\ndisabled_mcp_servers = [\"Epsilon\"]\n"),
    )
    .unwrap();
    let hermes = dir.path().join("config.yaml");
    fs::write(&hermes, "mcp:\n  disabled:\n    - Zeta\n").unwrap();

    let s_list = vec![settings.to_string_lossy().into_owned()];
    let disabled = get_project_disabled_mcp_servers_with_paths(
        &proj.to_string_lossy(),
        &HarnessDisablePaths {
            user_claude_json: &claude_json.to_string_lossy(),
            settings_paths: &s_list,
            gemini_policies_json: &gemini.to_string_lossy(),
            codex_config_toml: &codex.to_string_lossy(),
            hermes_config_yaml: &hermes.to_string_lossy(),
        },
    );
    assert!(test_mcp_server_disabled(&disabled, "alpha"));
    assert!(test_mcp_server_disabled(&disabled, "Beta"));
    assert!(test_mcp_server_disabled(&disabled, "Gamma"));
    let as_val = json!(disabled);
    assert!(test_mcp_server_disabled_json(Some(&as_val), "Alpha"));
    assert!(!test_mcp_server_disabled_json(None, "Alpha"));
}

#[path = "support/child_root.rs"]
mod child_root;
