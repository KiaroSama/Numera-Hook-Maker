use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_core::json_io::{
    add_carryover_note, get_carryover_text, get_comparable_ok_seconds, get_field, get_median,
    has_case_insensitive_duplicate_keys, median_f64, read_json_file, write_json_file_atomic,
};
use nhm_core::manual_workflow::{
    get_manual_workflow_jobs, get_manual_workflow_state, get_workflow_runner_facts,
    get_workflow_top_triggers, test_dedicated_security_workflow, test_manual_ci_repository,
    test_manual_self_hosted_repo, test_manual_workflow_validation, test_workflow_self_hosted,
};
use nhm_core::paths::{
    find_git_project_root, is_path_inside, normalize_path, resolve_hook_project_root,
    resolve_real_directory_path, test_is_marker_pruned_directory, test_path_inside,
    trim_directory_path,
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
fn manual_workflow_covers_triggers_jobs_security_and_self_hosted_matrix() {
    let dir = tempdir().unwrap();
    let wf_dir = dir.path().join(".github/workflows");
    fs::create_dir_all(&wf_dir).unwrap();

    let ci_yaml = "name: CI\non:\n  workflow_dispatch:\n  push:\n    branches: [main]\njobs:\n  test:\n    runs-on: [self-hosted, linux]\n    steps:\n      - uses: actions/checkout@v4\n      - run: cargo test --workspace\n";
    let ci_lines: Vec<String> = ci_yaml.lines().map(str::to_owned).collect();
    assert!(!get_manual_workflow_jobs(&ci_lines).is_empty());
    assert!(test_manual_workflow_validation(&ci_lines));
    assert!(test_workflow_self_hosted(ci_yaml));
    let triggers = get_workflow_top_triggers(ci_yaml);
    assert!(triggers.iter().any(|t| t == "workflow_dispatch"));
    assert!(triggers.iter().any(|t| t == "push"));

    let sec_yaml = "name: CodeQL\non: push\npermissions: {}\njobs:\n  analyze:\n    runs-on: ubuntu-latest\n    timeout-minutes: 15\n    permissions:\n      contents: read\n      security-events: write\n    steps:\n      - uses: actions/checkout@v4\n      - uses: github/codeql-action/init@v3\n        with:\n          languages: python\n          build-mode: none\n      - uses: github/codeql-action/analyze@v3\n";
    assert!(test_dedicated_security_workflow(sec_yaml));
    assert!(!test_workflow_self_hosted(sec_yaml));
    assert!(!test_dedicated_security_workflow(ci_yaml));

    let empty_wf = "name: Empty\non:\n  workflow_dispatch:\njobs:\n  noop:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: echo hello\n";
    let empty_lines: Vec<String> = empty_wf.lines().map(str::to_owned).collect();
    assert!(!test_manual_workflow_validation(&empty_lines));

    // Inline flow triggers & multi-workflow repo state.
    assert_eq!(
        get_workflow_top_triggers("on: [push, pull_request]\njobs: {}\n"),
        vec!["pull_request", "push"]
    );
    assert_eq!(
        get_workflow_top_triggers("on: workflow_dispatch\n"),
        vec!["workflow_dispatch"]
    );
    assert!(get_workflow_top_triggers("name: NoOn\n").is_empty());

    fs::write(wf_dir.join("ci.yml"), ci_yaml).unwrap();
    fs::write(wf_dir.join("codeql.yml"), sec_yaml).unwrap();
    let root = dir.path().to_string_lossy().into_owned();
    let facts = get_workflow_runner_facts(&root);
    assert!(!facts.is_empty());
    let _sh = test_manual_self_hosted_repo(&root);
    let _mc = test_manual_ci_repository(&root);
    let st = get_manual_workflow_state(&root);
    assert!(!st.security_only);

    // Pure security-only repo.
    let sec_dir = tempdir().unwrap();
    fs::create_dir_all(sec_dir.path().join(".github/workflows")).unwrap();
    fs::write(
        sec_dir.path().join(".github/workflows/codeql.yml"),
        sec_yaml,
    )
    .unwrap();
    let st_sec = get_manual_workflow_state(&sec_dir.path().to_string_lossy());
    assert!(st_sec.security_only);

    // Missing workflows dir.
    let empty_dir = tempdir().unwrap();
    let st_empty = get_manual_workflow_state(&empty_dir.path().to_string_lossy());
    assert!(!st_empty.compliant && !st_empty.security_only);
}

#[test]
fn paths_and_json_io_cover_edge_cases_and_carryover_roundtrip() {
    const CHILD: &str = "NHM_W3B_CORE_IO";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        let repo = root.join("repo");
        let nested = repo.join("a/b/c");
        fs::create_dir_all(&nested).unwrap();
        fs::create_dir_all(repo.join(".git")).unwrap();

        let repo_s = normalize_path(&repo.to_string_lossy());
        let nested_s = normalize_path(&nested.to_string_lossy());
        assert_eq!(trim_directory_path(""), "");
        assert!(!resolve_real_directory_path(&nested_s).is_empty());
        assert!(is_path_inside(&nested_s, &repo_s));
        assert!(!is_path_inside(&repo_s, &nested_s));
        assert_eq!(
            test_path_inside(nested_s.clone(), repo_s.clone()).unwrap(),
            json!(true)
        );
        let marker_dir = root.join("venv_dir");
        fs::create_dir_all(&marker_dir).unwrap();
        fs::write(marker_dir.join("pyvenv.cfg"), "home = /usr/bin\n").unwrap();
        assert!(test_is_marker_pruned_directory(
            &marker_dir.to_string_lossy()
        ));
        assert!(!test_is_marker_pruned_directory(&nested_s));
        assert_eq!(normalize_path(&find_git_project_root(&nested_s)), repo_s);
        assert!(resolve_hook_project_root(nested_s.clone()).is_ok());

        // json_io edge cases.
        let dup = json!({"Key": 1, "key": 2});
        assert!(has_case_insensitive_duplicate_keys(&dup));
        assert!(!has_case_insensitive_duplicate_keys(
            &json!({"a": 1, "b": 2})
        ));
        assert!(get_field(Some(json!({"a": {"b": 3}})), "a".to_owned()).is_ok());
        assert!(get_field(None, "a".to_owned()).is_ok());
        assert_eq!(median_f64(&[]), 0.0);
        assert_eq!(median_f64(&[1.0, 3.0, 2.0]), 2.0);
        assert_eq!(median_f64(&[1.0, 4.0, 2.0, 3.0]), 2.5);
        assert!(get_median(Some(vec![1.0, 5.0, 3.0])).is_ok());
        assert!(get_median(None).is_ok());

        let jf = root.join("sub/doc.json");
        let jf_s = jf.to_string_lossy().into_owned();
        write_json_file_atomic(json!({"x": 42}), jf_s.clone()).unwrap();
        assert_eq!(read_json_file(jf_s).unwrap()["x"], 42);
        assert_eq!(
            read_json_file(root.join("absent.json").to_string_lossy().into_owned()).unwrap(),
            json!(null)
        );

        // Carryover note add + read roundtrip.
        let inp = json!({"cwd": repo_s, "session_id": "w3b-carry"});
        add_carryover_note(Some(inp.clone()), "carry note text".to_owned()).unwrap();
        let read_back = get_carryover_text(Some(inp)).unwrap();
        assert!(read_back.as_str().unwrap_or("").contains("carry note text"));

        // Comparable OK timing helper with missing/valid history.
        let _ = get_comparable_ok_seconds(
            Some(json!({"samples": [{"outcome": "ok", "seconds": 12.5, "workers": 2, "runId": "r1"}]})),
            2,
            "other".to_owned(),
        )
        .unwrap();
        let _ = get_comparable_ok_seconds(None, 2, String::new()).unwrap();
        return;
    }
    let dir = tempdir().unwrap();
    run_isolated(
        "paths_and_json_io_cover_edge_cases_and_carryover_roundtrip",
        CHILD,
        dir.path(),
    );
}

#[path = "support/child_root.rs"]
mod child_root;
