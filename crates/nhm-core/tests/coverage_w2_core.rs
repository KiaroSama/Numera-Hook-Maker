use std::env;
use std::fs::{self, File};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime};

use nhm_core::json_io::{
    acquire_file_lock, add_carryover_note, field, field_as_string, get_carryover_text,
    get_comparable_ok_seconds, get_field, get_median, get_timing_history_path,
    has_case_insensitive_duplicate_keys, median_f64, read_json_file, write_json_file_atomic,
};
use nhm_core::mcp_disable::{
    HarnessDisablePaths, convert_from_mcp_disable_json, get_project_disabled_mcp_servers,
    get_project_disabled_mcp_servers_with_paths, read_mcp_disable_json_file,
    test_mcp_server_disabled, test_mcp_server_disabled_json,
};
use nhm_core::paths::{normalize_path, resolve_real_directory_path, trim_directory_path};
use nhm_core::repo_trust::{
    get_repository_approval_identity, get_repository_approval_path, get_repository_identity_hash,
    get_repository_owner_identity, get_repository_physical_root, set_repository_root_approval,
    test_repository_root_approval, test_repository_root_approval_json,
};
use serde_json::{Value, json};
use tempfile::tempdir;

fn run_isolated(test_name: &str, env_var: &str, root: &Path) {
    let out = Command::new(env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(env_var, root)
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("LOCALAPPDATA", root)
        .env("APPDATA", root)
        .env("XDG_STATE_HOME", root.join("xdg"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn json_io_lock_atomic_carryover_timing_and_median_paths() {
    const CHILD: &str = "NHM_W2_CORE_JSON_ROOT";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);

        // Lock acquisition & atomic JSON write/read.
        let target = root_path.join("state.json");
        let guard = acquire_file_lock(&target, 500).unwrap();
        let written = guard
            .write_json_atomic(json!({"a": 1, "b": "hello"}))
            .unwrap();
        assert!(written.is_string() || written.is_boolean() || written.is_null());
        drop(guard);

        let loaded = read_json_file(target.to_string_lossy().into_owned()).unwrap();
        assert_eq!(field_as_string(Some(&loaded), "b"), "hello");
        assert_eq!(field(Some(&loaded), "a"), Some(&json!(1)));
        assert_eq!(
            get_field(Some(loaded.clone()), "b".into()).unwrap(),
            json!("hello")
        );
        assert!(get_field(None, "b".into()).unwrap().is_null());
        assert!(!has_case_insensitive_duplicate_keys(&loaded));
        assert!(has_case_insensitive_duplicate_keys(
            &json!({"Key": 1, "key": 2})
        ));
        assert!(has_case_insensitive_duplicate_keys(
            &json!([{"A": 1, "a": 2}])
        ));

        // Missing file returns Null and invalid JSON returns Err.
        assert!(
            read_json_file(root_path.join("nope.json").to_string_lossy().into_owned())
                .unwrap()
                .is_null()
        );
        let bad = root_path.join("bad.json");
        fs::write(&bad, b"{not json").unwrap();
        assert!(read_json_file(bad.to_string_lossy().into_owned()).is_err());

        // Atomic write via free helper and duplicate-key rejection.
        let target2 = root_path.join("sub").join("state2.json");
        let _ = write_json_file_atomic(json!({"ok": true}), target2.to_string_lossy().into_owned())
            .unwrap();
        assert!(target2.is_file());

        // Carryover lifecycle: empty -> multiline + long truncation -> deduped read -> empty.
        let proj = root_path.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let hi = json!({"cwd": proj});
        assert_eq!(get_carryover_text(Some(hi.clone())).unwrap(), json!(""));
        add_carryover_note(None, "ignored".into()).unwrap();
        add_carryover_note(Some(hi.clone()), "   ".into()).unwrap();
        add_carryover_note(Some(hi.clone()), "line one\nline two".into()).unwrap();
        add_carryover_note(Some(hi.clone()), "line one\nline two".into()).unwrap();
        let long_msg = "x".repeat(700);
        add_carryover_note(Some(hi.clone()), long_msg).unwrap();
        let note = get_carryover_text(Some(hi.clone())).unwrap();
        let note_s = note.as_str().unwrap();
        assert!(note_s.contains("line one | line two"));
        assert!(note_s.contains("..."));
        assert_eq!(note_s.matches("line one | line two").count(), 1);
        assert_eq!(get_carryover_text(Some(hi.clone())).unwrap(), json!(""));

        // Expired carryover file yields empty string and is removed.
        add_carryover_note(Some(hi.clone()), "stale note".into()).unwrap();
        let state_dir = root_path.join("HookMaker").join("state");
        if let Ok(rd) = fs::read_dir(&state_dir) {
            for e in rd.filter_map(Result::ok) {
                if e.file_name().to_string_lossy().starts_with("Carryover-") {
                    let past = SystemTime::now() - Duration::from_secs(3600 * 24);
                    File::options()
                        .write(true)
                        .open(e.path())
                        .unwrap()
                        .set_modified(past)
                        .unwrap();
                }
            }
        }
        assert_eq!(get_carryover_text(Some(hi)).unwrap(), json!(""));

        // Timing history path + comparable ok seconds + median.
        assert!(get_timing_history_path(String::new(), "p".into(), "c".into()).is_err());
        let th = get_timing_history_path(
            root_path.to_string_lossy().into_owned(),
            "proj1".into(),
            "cmd1".into(),
        )
        .unwrap();
        assert!(th.as_str().unwrap().contains("proj1"));
        let hist = json!({
            "samples": [
                {"runId": "r1", "outcome": "ok", "workerCeiling": 4, "elapsedSeconds": 10.0},
                {"runId": "r2", "outcome": "ok", "workerCeiling": 4, "elapsedSeconds": "20.5"},
                {"runId": "r3", "outcome": "failed", "workerCeiling": 4, "elapsedSeconds": 99.0},
                {"runId": "skip", "outcome": "ok", "workerCeiling": 4, "elapsedSeconds": 5.0},
                {"runId": "r4", "outcome": "ok", "workerCeiling": 8, "elapsedSeconds": 3.0}
            ]
        });
        let comp = get_comparable_ok_seconds(Some(hist), 4, "skip".into()).unwrap();
        assert_eq!(comp.as_array().unwrap().len(), 2);
        assert_eq!(
            get_comparable_ok_seconds(None, 4, String::new()).unwrap(),
            json!([])
        );
        assert_eq!(median_f64(&[]), 0.0);
        assert_eq!(median_f64(&[3.0, 1.0, 2.0]), 2.0);
        assert_eq!(median_f64(&[4.0, 1.0, 2.0, 3.0]), 2.5);
        assert_eq!(get_median(Some(vec![10.0, 20.0])).unwrap(), json!(15.0));
        assert_eq!(get_median(None).unwrap(), json!(0.0));
        return;
    }

    let root = tempdir().unwrap();
    run_isolated(
        "json_io_lock_atomic_carryover_timing_and_median_paths",
        CHILD,
        root.path(),
    );
}

#[test]
fn mcp_disable_edge_cases_and_repo_trust_lifecycle_and_paths() {
    const CHILD: &str = "NHM_W2_CORE_TRUST_ROOT";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);

        // mcp_disable edge cases.
        assert!(convert_from_mcp_disable_json("").is_none());
        assert!(convert_from_mcp_disable_json("{broken").is_none());
        assert!(convert_from_mcp_disable_json("\u{FEFF}{\"ok\":true}").is_some());
        assert!(read_mcp_disable_json_file("").is_none());
        assert!(
            read_mcp_disable_json_file(&root_path.join("missing.json").to_string_lossy()).is_none()
        );
        let arr = vec!["REA".to_owned(), "blender".to_owned()];
        assert!(test_mcp_server_disabled(&arr, "rea"));
        assert!(!test_mcp_server_disabled(&arr, "SOFA"));
        assert!(test_mcp_server_disabled_json(
            Some(&json!(["Graphify-mcp", 123])),
            "graphify-mcp"
        ));
        assert!(!test_mcp_server_disabled_json(None, "SOFA"));
        assert!(get_project_disabled_mcp_servers("", "", &[]).is_empty());

        let proj = root_path.join("trust-repo");
        fs::create_dir_all(&proj).unwrap();
        let proj_str = proj.to_string_lossy().into_owned();
        let slash_key = proj_str.replace('\\', "/");
        let cj = root_path.join(".claude.json");
        fs::write(
            &cj,
            serde_json::to_string(&json!({
                "projects": {
                    slash_key: { "disabledMcpServers": ["SOFA", "blender"] }
                }
            }))
            .unwrap(),
        )
        .unwrap();
        let local_s = proj.join(".claude").join("settings.local.json");
        fs::create_dir_all(local_s.parent().unwrap()).unwrap();
        fs::write(
            &local_s,
            serde_json::to_string(&json!({
                "deniedMcpServers": [{"serverName": "Snyk"}],
                "permissions": { "deny": ["mcp__Semgrep__*"] }
            }))
            .unwrap(),
        )
        .unwrap();
        let disabled = get_project_disabled_mcp_servers_with_paths(
            &proj_str,
            &HarnessDisablePaths {
                user_claude_json: &cj.to_string_lossy(),
                settings_paths: &[local_s.to_string_lossy().into_owned()],
                gemini_policies_json: "",
                codex_config_toml: "",
                hermes_config_yaml: "",
            },
        );
        for name in ["SOFA", "blender", "Snyk", "Semgrep"] {
            assert!(
                test_mcp_server_disabled(&disabled, name),
                "missing {name} in {disabled:?}"
            );
        }

        // paths helpers.
        assert_eq!(trim_directory_path("foo/bar///"), "foo/bar");
        assert!(!normalize_path("a/./b/../c").is_empty());
        let resolved = resolve_real_directory_path(&proj_str);
        assert!(Path::new(&resolved).is_dir());

        // repo_trust full lifecycle on isolated git repo.
        assert_eq!(get_repository_identity_hash("abc").len(), 64);
        assert!(!get_repository_owner_identity().unwrap().is_empty());
        assert!(get_repository_physical_root("").is_err());
        assert!(get_repository_physical_root(&root_path.join("nope").to_string_lossy()).is_err());
        let phys = get_repository_physical_root(&proj_str).unwrap();
        assert!(Path::new(&phys).is_dir());

        let git_ok = |args: &[&str]| {
            let out = Command::new("git")
                .arg("-C")
                .arg(&proj)
                .args(args)
                .env("GIT_AUTHOR_NAME", "Tester")
                .env("GIT_AUTHOR_EMAIL", "tester@example.invalid")
                .env("GIT_COMMITTER_NAME", "Tester")
                .env("GIT_COMMITTER_EMAIL", "tester@example.invalid")
                .output()
                .unwrap();
            assert!(out.status.success());
        };
        git_ok(&["init", "-b", "main"]);
        fs::write(proj.join("README.md"), "# repo\n").unwrap();
        git_ok(&["add", "README.md"]);
        git_ok(&["commit", "-m", "init"]);

        let ident = get_repository_approval_identity(&proj_str).unwrap();
        let apath = get_repository_approval_path(&ident.root).unwrap();
        assert!(!apath.exists());
        assert!(!test_repository_root_approval(&ident));
        assert!(test_repository_root_approval_json(None).is_err());
        assert!(test_repository_root_approval_json(Some(&Value::Null)).is_err());

        // Reject invalid flag combinations & unconfirmed approval.
        assert!(set_repository_root_approval(&proj_str, true, true, true).is_err());
        assert!(set_repository_root_approval(&proj_str, false, false, true).is_err());
        assert!(set_repository_root_approval(&proj_str, true, false, false).is_err());

        // Approve -> verify -> JSON verify -> revoke -> verify false.
        set_repository_root_approval(&proj_str, true, false, true).unwrap();
        assert!(apath.is_file());
        assert!(test_repository_root_approval(&ident));
        let ok_json = json!({
            "Root": ident.root,
            "GitDirectory": ident.git_directory,
            "Identity": ident.identity,
            "Owner": ident.owner,
        });
        assert!(test_repository_root_approval_json(Some(&ok_json)).unwrap());
        set_repository_root_approval(&proj_str, false, true, false).unwrap();
        assert!(!test_repository_root_approval(&ident));
        return;
    }

    let root = tempdir().unwrap();
    run_isolated(
        "mcp_disable_edge_cases_and_repo_trust_lifecycle_and_paths",
        CHILD,
        root.path(),
    );
}

#[path = "support/child_root.rs"]
mod child_root;
