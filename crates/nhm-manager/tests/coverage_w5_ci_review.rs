use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use nhm_core::hash::sha256_hex;
use nhm_core::repo_trust::set_repository_root_approval;
use nhm_manager::ci_tools::review::{CiReviewRequest, run_ci_workload_review};
use nhm_manager::installer::install::{InstallRequest, install_hook};
use nhm_manager::uninstaller::uninstall::{UninstallRequest, uninstall_hook};
use nhm_manager::wizard::flows::{
    parse_client_menu_selection, run_custom_hook_menu, run_uninstall_flow,
};
use serde_json::json;
use tempfile::tempdir;

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn build_fake_gh(bin: &Path, json_body: &str) {
    fs::create_dir_all(bin).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let gp = bin.join("gh");
        fs::write(&gp, format!("#!/bin/sh\nprintf '%s\\n' '{json_body}'\n")).unwrap();
        let mut p = fs::metadata(&gp).unwrap().permissions();
        p.set_mode(0o755);
        fs::set_permissions(&gp, p).unwrap();
    }
    #[cfg(windows)]
    {
        let src = bin.join("gh_fake.rs");
        let exe = bin.join("gh.exe");
        let code = format!("fn main() {{ println!(\"{{}}\", r#\"{json_body}\"#); }}\n");
        fs::write(&src, code).unwrap();
        let st = Command::new("rustc")
            .args(["-C", "debuginfo=0", "-o"])
            .arg(&exe)
            .arg(&src)
            .status()
            .unwrap();
        assert!(st.success(), "rustc failed building fake gh.exe");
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
        .env("XDG_DATA_HOME", root.join("xdgdata"))
        .env("HOOKMAKER_ROOT", root.join("tool"))
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE");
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

fn setup_tool(tool: &Path) {
    fs::create_dir_all(tool.join("hooks/Ci-Status-Check")).unwrap();
    fs::create_dir_all(tool.join("bin")).unwrap();
    #[cfg(windows)]
    fs::write(tool.join("bin").join("Numera Hook Maker.exe"), b"").unwrap();
    #[cfg(not(windows))]
    fs::write(tool.join("bin").join("Numera Hook Maker"), b"").unwrap();
    fs::write(
        tool.join("hooks/manifest.json"),
        json!({
            "version": 1,
            "hooks": {
                "Ci-Status-Check": {
                    "events": ["Stop"],
                    "defaultEvent": "Stop",
                    "description": "CI status"
                }
            }
        })
        .to_string(),
    )
    .unwrap();
}

fn setup_git_repo(proj: &Path) -> (String, String, String) {
    fs::create_dir_all(proj.join(".github/workflows")).unwrap();
    fs::write(
        proj.join(".github/workflows/ci.yml"),
        "name: CI\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo ok\n",
    )
    .unwrap();
    let _ = Command::new("git")
        .args(["init", "-b", "main"])
        .arg(proj)
        .output()
        .unwrap();
    git(proj, &["config", "user.email", "test@example.invalid"]);
    git(proj, &["config", "user.name", "Test"]);
    git(proj, &["add", "."]);
    git(proj, &["commit", "-m", "init"]);
    let head = git(proj, &["rev-parse", "HEAD"]);
    git(
        proj,
        &[
            "remote",
            "add",
            "origin",
            "https://github.com/Acme/Demo.git",
        ],
    );
    git(proj, &["update-ref", "refs/remotes/origin/main", &head]);
    git(proj, &["config", "branch.main.remote", "origin"]);
    git(proj, &["config", "branch.main.merge", "refs/heads/main"]);
    let ls_tree = git(proj, &["ls-tree", "-r", &head]);
    let blob = ls_tree
        .lines()
        .find(|l| l.ends_with("\t.github/workflows/ci.yml"))
        .and_then(|l| l.split_whitespace().nth(2))
        .unwrap()
        .to_owned();
    let tree_fp = sha256_hex(ls_tree.lines().collect::<Vec<_>>().join("\n").as_bytes());
    (head, blob, tree_fp)
}

#[test]
fn w5_ci_review_preview_enroll_mismatch_and_identity_reject() {
    const CHILD: &str = "NHM_W5_CI_REVIEW";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = dunce::canonicalize(PathBuf::from(sb)).unwrap();
        let tool = root.join("tool");
        let proj = root.join("proj");
        setup_tool(&tool);
        let (head, blob, tree_fp) = setup_git_repo(&proj);
        set_repository_root_approval(&proj.to_string_lossy(), true, false, true).unwrap();

        let inst = install_hook(&InstallRequest {
            tool_root: tool.clone(),
            hook_name: "Ci-Status-Check".to_owned(),
            scope: "project".to_owned(),
            target_project: proj.to_string_lossy().into_owned(),
            events: vec!["Stop".to_owned()],
            clients: vec!["claude".to_owned(), "codex".to_owned()],
            timeout: None,
            profile: String::new(),
            config_path: String::new(),
            result_path: Some(root.join("inst.json")),
            batch_backup_stamp: "w5-1".to_owned(),
            skip_registry_write: false,
        });
        assert!(inst.error.is_none(), "install err: {:?}", inst.error);
        let rec = inst.record.unwrap();
        fs::write(
            tool.join("bin").join(".hookmaker-runtime.json"),
            json!({
                "recordId": rec.id,
                "client": "claude",
                "friendlyName": "Ci-Status-Check"
            })
            .to_string(),
        )
        .unwrap();

        let policy_path = root.join("policy.json");
        fs::write(
            &policy_path,
            json!({
                "schema": 1,
                "repository": "Acme/Demo",
                "rationale": "Reviewed workflow for W5 coverage",
                "treeFingerprint": tree_fp,
                "sources": [{"path": ".github/workflows/ci.yml", "blob": blob}],
                "workflows": [{
                    "path": ".github/workflows/ci.yml",
                    "id": "101",
                    "event": "push",
                    "branch": "main",
                    "jobs": [{"name": "build", "steps": ["Checkout", "Test"]}]
                }]
            })
            .to_string(),
        )
        .unwrap();

        let base_req = CiReviewRequest {
            tool_root: tool.clone(),
            record_id: rec.id.clone(),
            client: "claude".to_owned(),
            policy_path: policy_path.clone(),
            repository: "Acme/Demo".to_owned(),
            commit: head,
            branch: "main".to_owned(),
            expected_policy_hash: "absent".to_owned(),
            apply: false,
            review_confirmed: false,
        };

        // Preview success (apply: false).
        let prev = run_ci_workload_review(&base_req);
        assert_eq!(prev.exit_code, 0, "preview failed: {}", prev.message);
        assert!(prev.message.contains("Review preview valid"));

        // Enroll success (apply: true + review_confirmed: true).
        let enroll = run_ci_workload_review(&CiReviewRequest {
            apply: true,
            review_confirmed: true,
            ..base_req.clone()
        });
        assert_eq!(enroll.exit_code, 0, "enroll failed: {}", enroll.message);
        let enrolled_hash = enroll.policy_hash.clone().unwrap();
        assert_eq!(enrolled_hash.len(), 64);

        // Policy mismatch when expected hash is still "absent".
        let mm = run_ci_workload_review(&CiReviewRequest {
            apply: true,
            review_confirmed: true,
            ..base_req.clone()
        });
        assert_ne!(mm.exit_code, 0);

        // Re-preview with matching enrolled hash succeeds.
        let prev2 = run_ci_workload_review(&CiReviewRequest {
            expected_policy_hash: enrolled_hash,
            ..base_req.clone()
        });
        assert_eq!(prev2.exit_code, 0, "re-preview failed: {}", prev2.message);

        // Uninstall non-existent client returns error, then full uninstall succeeds.
        let un_bad = uninstall_hook(&UninstallRequest {
            tool_root: tool.clone(),
            record_id: rec.id.clone(),
            clients: vec!["bogus".to_owned()],
            retire_sync_routes: false,
            result_path: None,
            batch_backup_stamp: "w5-2".to_owned(),
            skip_registry_write: false,
        });
        assert!(un_bad.error.is_some());

        let un_ok = uninstall_hook(&UninstallRequest {
            tool_root: tool,
            record_id: rec.id,
            clients: vec!["claude".to_owned(), "codex".to_owned()],
            retire_sync_routes: true,
            result_path: Some(root.join("un.json")),
            batch_backup_stamp: "w5-3".to_owned(),
            skip_registry_write: false,
        });
        assert!(un_ok.error.is_none());
        return;
    }
    let dir = tempdir().unwrap();
    let bin = dir.path().join("bin");
    build_fake_gh(&bin, r#"{"id":101,"path":".github/workflows/ci.yml"}"#);
    run_child(
        "w5_ci_review_preview_enroll_mismatch_and_identity_reject",
        CHILD,
        dir.path(),
        Some(&bin),
    );
}

#[test]
fn w5_ci_review_rejects_mismatched_workflow_identity() {
    const CHILD: &str = "NHM_W5_CI_REVIEW_BAD_WF";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = dunce::canonicalize(PathBuf::from(sb)).unwrap();
        let tool = root.join("tool");
        let proj = root.join("proj");
        setup_tool(&tool);
        let (head, blob, tree_fp) = setup_git_repo(&proj);
        set_repository_root_approval(&proj.to_string_lossy(), true, false, true).unwrap();
        let inst = install_hook(&InstallRequest {
            tool_root: tool.clone(),
            hook_name: "Ci-Status-Check".to_owned(),
            scope: "project".to_owned(),
            target_project: proj.to_string_lossy().into_owned(),
            events: vec!["Stop".to_owned()],
            clients: vec!["claude".to_owned()],
            timeout: None,
            profile: String::new(),
            config_path: String::new(),
            result_path: None,
            batch_backup_stamp: "w5-wf".to_owned(),
            skip_registry_write: false,
        });
        let rec = inst.record.unwrap();
        fs::write(
            tool.join("bin").join(".hookmaker-runtime.json"),
            json!({
                "recordId": rec.id,
                "client": "claude",
                "friendlyName": "Ci-Status-Check"
            })
            .to_string(),
        )
        .unwrap();
        let policy_path = root.join("policy.json");
        fs::write(
            &policy_path,
            json!({
                "schema": 1,
                "repository": "Acme/Demo",
                "rationale": "Mismatch test",
                "treeFingerprint": tree_fp,
                "sources": [{"path": ".github/workflows/ci.yml", "blob": blob}],
                "workflows": [{
                    "path": ".github/workflows/ci.yml",
                    "id": "101",
                    "event": "push",
                    "branch": "main",
                    "jobs": [{"name": "build", "steps": ["Checkout"]}]
                }]
            })
            .to_string(),
        )
        .unwrap();
        let out = run_ci_workload_review(&CiReviewRequest {
            tool_root: tool,
            record_id: rec.id,
            client: "claude".to_owned(),
            policy_path,
            repository: "Acme/Demo".to_owned(),
            commit: head,
            branch: "main".to_owned(),
            expected_policy_hash: "absent".to_owned(),
            apply: false,
            review_confirmed: false,
        });
        assert_ne!(out.exit_code, 0);
        return;
    }
    let dir = tempdir().unwrap();
    let bin = dir.path().join("bin");
    build_fake_gh(&bin, r#"{"id":999,"path":".github/workflows/other.yml"}"#);
    run_child(
        "w5_ci_review_rejects_mismatched_workflow_identity",
        CHILD,
        dir.path(),
        Some(&bin),
    );
}

#[test]
fn w5_wizard_client_selection_and_back_navigation() {
    assert!(parse_client_menu_selection("").unwrap().unwrap().len() >= 4);
    assert_eq!(parse_client_menu_selection("0").unwrap(), None);
    assert_eq!(
        parse_client_menu_selection("2,4").unwrap().unwrap().len(),
        2
    );
    assert_eq!(
        parse_client_menu_selection("2-5").unwrap().unwrap().len(),
        4
    );
    assert!(parse_client_menu_selection("99").is_err());
    assert!(parse_client_menu_selection("abc").is_err());
    assert!(parse_client_menu_selection("4-2").is_err());

    let dir = tempdir().unwrap();
    let tool = dir.path().join("tool");
    setup_tool(&tool);
    let cfg = dir.path().join("cfg.json");
    let mut input = std::io::Cursor::new(b"0\n".as_slice());
    let mut out = Vec::new();
    let _ = run_custom_hook_menu(&mut input, &mut out, &tool, &cfg, true, "w5-wiz");

    let mut input2 = std::io::Cursor::new(b"0\n".as_slice());
    let mut out2 = Vec::new();
    let _ = run_uninstall_flow(&mut input2, &mut out2, &tool, "w5-wiz");
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
