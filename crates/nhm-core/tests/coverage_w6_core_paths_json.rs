use std::env;
use std::fs::{self, File};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime};

use nhm_core::json_io::{
    acquire_file_lock, add_carryover_note, field, field_as_string, get_carryover_text,
    get_comparable_ok_seconds, get_median, get_timing_history_path,
    has_case_insensitive_duplicate_keys, read_json_file, write_json_file_atomic,
};
use nhm_core::manual_workflow::{
    get_manual_workflow_state, get_workflow_runner_facts, get_workflow_top_triggers,
    test_dedicated_security_workflow, test_manual_self_hosted_repo,
    test_manual_workflow_validation, test_workflow_self_hosted,
};
use nhm_core::paths::{
    find_git_project_root, is_path_inside, normalize_path, resolve_real_directory_path,
    test_is_marker_pruned_directory, trim_directory_path,
};
use serde_json::{Value, json};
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

fn write_carryover_file(state_root: &Path, cwd: &str, content: &[u8]) {
    let dir = state_root.join("HookMaker").join("state");
    fs::create_dir_all(&dir).unwrap();
    add_carryover_note(Some(json!({ "cwd": cwd })), "seed".to_owned()).unwrap();
    for entry in fs::read_dir(&dir).unwrap().flatten() {
        if entry
            .file_name()
            .to_string_lossy()
            .starts_with("Carryover-")
        {
            fs::write(entry.path(), content).unwrap();
        }
    }
}

#[test]
fn w6_paths_env_prefixes_unc_symlinks_loops_markers_and_git_file() {
    const CHILD: &str = "NHM_W6_PATHS";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        let base = root.join("base");
        let sibling = root.join("base_extra");
        let file = base.join("note.txt");
        fs::create_dir_all(&base).unwrap();
        fs::create_dir_all(&sibling).unwrap();
        fs::write(&file, "hi").unwrap();

        assert_eq!(trim_directory_path("/"), "/");
        assert_eq!(trim_directory_path("///"), "//");
        assert_eq!(trim_directory_path(r"C:\"), r"C:\");
        assert_eq!(trim_directory_path(r"C:\///"), r"C:\");
        assert_eq!(trim_directory_path("//"), "//");
        assert_eq!(trim_directory_path("//server/share///"), "//server/share");
        assert_eq!(trim_directory_path(r"\\server\share\\"), r"\\server\share");

        assert_eq!(normalize_path("   "), "");
        let expanded = normalize_path("%NHM_W6_PATH_VAR%/a/../%UNKNOWN_NHM_W6%");
        assert!(expanded.contains("%UNKNOWN_NHM_W6%") && !expanded.contains("%NHM_W6_PATH_VAR%"));
        assert!(!normalize_path(r"\??\/tmp/x").is_empty());
        assert!(!normalize_path(r"\\??\/tmp/x").is_empty());
        assert!(!normalize_path("./a/../b").is_empty());
        assert!(!normalize_path("/../a").is_empty());

        assert_eq!(resolve_real_directory_path("  "), "  ");
        assert!(
            resolve_real_directory_path(&base.join("no/tail").to_string_lossy()).ends_with("tail")
        );
        assert!(resolve_real_directory_path(&file.to_string_lossy()).ends_with("note.txt"));

        let abs_link = root.join("abs-link");
        if try_symlink_dir(&base, &abs_link) {
            assert!(
                resolve_real_directory_path(&abs_link.join("sub").to_string_lossy())
                    .ends_with("sub")
            );
        }
        let rel_link = root.join("rel-link");
        if try_symlink_dir(Path::new("base"), &rel_link) {
            assert!(resolve_real_directory_path(&rel_link.to_string_lossy()).ends_with("base"));
        }
        let broken = root.join("broken-link");
        if try_symlink_dir(&root.join("missing-target"), &broken) {
            assert!(
                resolve_real_directory_path(&broken.to_string_lossy()).ends_with("missing-target")
            );
        }
        let (loop_a, loop_b) = (root.join("loop-a"), root.join("loop-b"));
        if try_symlink_dir(&loop_b, &loop_a) && try_symlink_dir(&loop_a, &loop_b) {
            let norm_a = normalize_path(&loop_a.to_string_lossy());
            assert_eq!(resolve_real_directory_path(&norm_a), norm_a);
        }

        let base_s = normalize_path(&base.to_string_lossy());
        let sib_s = normalize_path(&sibling.to_string_lossy());
        assert!(!is_path_inside("", &base_s) && !is_path_inside(&base_s, ""));
        assert!(is_path_inside(&base_s, &base_s) && !is_path_inside(&sib_s, &base_s));
        #[cfg(windows)]
        assert!(is_path_inside(r"C:\Users", r"C:\"));
        #[cfg(not(windows))]
        assert!(is_path_inside("/tmp", "/"));

        assert!(!test_is_marker_pruned_directory("   "));
        assert!(!test_is_marker_pruned_directory(
            &root.join("nope").to_string_lossy()
        ));
        let cached = root.join("cached");
        fs::create_dir_all(&cached).unwrap();
        fs::write(
            cached.join("CACHEDIR.TAG"),
            "Signature: 8a477f597d28d172789f06886806bc55\n",
        )
        .unwrap();
        assert!(test_is_marker_pruned_directory(&cached.to_string_lossy()));
        let cached_link = root.join("cached-link");
        if try_symlink_dir(&cached, &cached_link) {
            assert!(!test_is_marker_pruned_directory(
                &cached_link.to_string_lossy()
            ));
        }

        assert_eq!(find_git_project_root(" "), " ");
        assert_eq!(find_git_project_root(&sib_s), sib_s);
        let wt = root.join("wt");
        let wt_file = wt.join("src/main.rs");
        fs::create_dir_all(wt.join("src")).unwrap();
        fs::write(wt.join(".git"), "gitdir: ../real\n").unwrap();
        fs::write(&wt_file, "fn main() {}\n").unwrap();
        let query = if cfg!(windows) {
            format!(r"\\?\{}", wt_file.to_string_lossy())
        } else {
            wt_file.to_string_lossy().into_owned()
        };
        assert_eq!(
            normalize_path(&find_git_project_root(&query)),
            normalize_path(&wt.to_string_lossy())
        );
        return;
    }

    let dir = tempdir().unwrap();
    let val = dir.path().join("base").to_string_lossy().into_owned();
    run_isolated(
        "w6_paths_env_prefixes_unc_symlinks_loops_markers_and_git_file",
        CHILD,
        dir.path(),
        &[("NHM_W6_PATH_VAR", &val)],
    );
}

#[test]
fn w6_json_io_lock_timeout_target_validation_carryover_and_timing() {
    const CHILD: &str = "NHM_W6_JSON_IO";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        let lock_target = root.join("nested/locks/data.json");
        let guard = acquire_file_lock(&lock_target, 500).unwrap();
        assert!(acquire_file_lock(&lock_target, 60).is_err());
        drop(guard);

        let sample = json!({ "n": 7, "b": true, "s": "ok", "arr": [1], "nil": null });
        assert!(field(None, "n").is_none());
        assert!(field(Some(&json!([1, 2])), "n").is_none());
        assert!(field(Some(&sample), "nil").is_none());
        assert_eq!(field_as_string(Some(&sample), "n"), "7");
        assert_eq!(field_as_string(Some(&sample), "b"), "true");
        assert_eq!(field_as_string(Some(&sample), "s"), "ok");
        assert_eq!(field_as_string(Some(&sample), "arr"), "");
        assert!(!has_case_insensitive_duplicate_keys(&json!(42)));

        assert!(
            read_json_file(root.to_string_lossy().into_owned())
                .unwrap()
                .is_null()
        );
        let (ws, bom, bad) = (
            root.join("ws.json"),
            root.join("bom.json"),
            root.join("bad.json"),
        );
        fs::write(&ws, "   \n\t").unwrap();
        fs::write(&bom, "\u{FEFF}{\"k\":9}").unwrap();
        fs::write(&bad, [0xff_u8, 0xfe_u8]).unwrap();
        assert!(
            read_json_file(ws.to_string_lossy().into_owned())
                .unwrap()
                .is_null()
        );
        assert_eq!(
            read_json_file(bom.to_string_lossy().into_owned()).unwrap()["k"],
            9
        );
        assert!(read_json_file(bad.to_string_lossy().into_owned()).is_err());

        assert!(write_json_file_atomic(json!({}), String::new()).is_err());
        assert!(write_json_file_atomic(json!({}), "bare.json".to_owned()).is_err());
        assert!(write_json_file_atomic(json!({}), root.to_string_lossy().into_owned()).is_err());
        #[cfg(windows)]
        assert!(
            write_json_file_atomic(json!({}), format!("{}\\ads:stream.json", root.display()))
                .is_err()
        );

        assert!(
            add_carryover_note(Some(Value::Null), "x".to_owned())
                .unwrap()
                .is_null()
        );
        assert!(
            add_carryover_note(Some(json!({})), "x".to_owned())
                .unwrap()
                .is_null()
        );
        assert_eq!(get_carryover_text(Some(json!({}))).unwrap(), json!(""));

        let cwd = root.join("proj").to_string_lossy().into_owned();
        let hi = json!({ "cwd": cwd });
        add_carryover_note(Some(hi.clone()), "a\r\nb".to_owned()).unwrap();
        assert!(
            get_carryover_text(Some(hi.clone()))
                .unwrap()
                .as_str()
                .unwrap()
                .contains("a | b")
        );

        write_carryover_file(root, &cwd, &vec![b'z'; 8_100]);
        add_carryover_note(Some(hi.clone()), "dropped".to_owned()).unwrap();
        assert!(
            !get_carryover_text(Some(hi.clone()))
                .unwrap()
                .as_str()
                .unwrap()
                .contains("dropped")
        );

        write_carryover_file(root, &cwd, "\u{FEFF}\n  \n".as_bytes());
        assert_eq!(get_carryover_text(Some(hi.clone())).unwrap(), json!(""));

        write_carryover_file(root, &cwd, b"future");
        for entry in fs::read_dir(root.join("HookMaker/state"))
            .unwrap()
            .flatten()
        {
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with("Carryover-")
            {
                let future = SystemTime::now() + Duration::from_secs(3600);
                File::options()
                    .write(true)
                    .open(entry.path())
                    .unwrap()
                    .set_modified(future)
                    .unwrap();
            }
        }
        assert_eq!(get_carryover_text(Some(hi)).unwrap(), json!(""));

        let th = get_timing_history_path("a/b".to_owned(), "p".to_owned(), "c".to_owned()).unwrap();
        assert!(th.as_str().unwrap().contains("TestTiming-p-c.json"));
        let hist = json!({
            "samples": [
                null, 42,
                { "outcome": "ok", "elapsedSeconds": 5.0 },
                { "outcome": "ok", "workerCeiling": "4", "elapsedSeconds": -1.0 },
                { "outcome": "ok", "workerCeiling": "4", "elapsedSeconds": "bad" },
                { "outcome": "ok", "workerCeiling": "4", "elapsedSeconds": null },
                { "outcome": "ok", "workerCeiling": "4", "elapsedSeconds": "9.5" }
            ]
        });
        assert_eq!(
            get_comparable_ok_seconds(Some(hist), 4, String::new()).unwrap(),
            json!([9.5])
        );
        assert_eq!(
            get_comparable_ok_seconds(Some(json!({ "samples": "nope" })), 4, String::new())
                .unwrap(),
            json!([])
        );
        assert!(get_median(Some(vec![f64::NAN])).is_err());
        return;
    }

    let dir = tempdir().unwrap();
    let local = dir.path().to_string_lossy().into_owned();
    run_isolated(
        "w6_json_io_lock_timeout_target_validation_carryover_and_timing",
        CHILD,
        dir.path(),
        &[("LOCALAPPDATA", &local)],
    );
}

#[test]
fn w6_manual_workflow_security_block_map_cycles_and_limits() {
    let dir = tempdir().unwrap();
    assert!(get_workflow_runner_facts(&dir.path().to_string_lossy()).is_empty());

    let block_sec = "name: CodeQL\non:\n  push:\n  workflow_dispatch:\n  schedule:\n    - cron: '0 0 * * 1'\npermissions: {}\njobs:\n  analyze:\n    runs-on: ubuntu-latest\n    timeout-minutes: 15\n    permissions:\n      contents: read\n      security-events: write\n    steps:\n      - uses: actions/checkout@v4\n      - uses: github/codeql-action/init@v3\n        with:\n          languages: python\n          build-mode: none\n      - uses: github/codeql-action/analyze@v3\n";
    let pr_sec = "name: DepReview\non: pull_request\npermissions: {}\njobs:\n  dep:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    permissions:\n      contents: read\n    steps:\n      - uses: actions/checkout@v4\n      - uses: actions/dependency-review-action@v4\n";
    assert!(test_dedicated_security_workflow(block_sec));
    assert!(test_dedicated_security_workflow(pr_sec));
    assert!(!test_dedicated_security_workflow(&block_sec.replace(
        "on:\n  push:\n  workflow_dispatch:\n  schedule:\n    - cron: '0 0 * * 1'",
        "on: [push, push]"
    )));
    assert!(!test_dedicated_security_workflow(&"a".repeat(262_145)));

    let block_step: Vec<String> = [
        "  check:",
        "    steps:",
        "      - run: # test",
        "      - uses: ./.github/workflows/sub.yml",
        "      - if: always()",
        "        run: cargo test",
        "      - run: |",
        "          # comment",
        "          cargo test",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    assert!(test_manual_workflow_validation(&block_step));

    let block_trig = "on:\n  # c\n\n  push:\n    branches: [main]\n  workflow_dispatch:\n";
    assert_eq!(
        get_workflow_top_triggers(block_trig),
        vec!["push", "workflow_dispatch"]
    );
    assert_eq!(get_workflow_top_triggers("on: push # c\n"), vec!["push"]);
    assert!(test_workflow_self_hosted(
        "runs-on:\n  - self-hosted\n  - linux\n"
    ));
    assert!(!test_workflow_self_hosted(
        "runs-on:\n  - ubuntu-latest\nenv: {}\n"
    ));

    let wf_ok = dir.path().join("ok/.github/workflows");
    fs::create_dir_all(&wf_ok).unwrap();
    fs::write(wf_ok.join("main.yml"), "name: Main\non: workflow_dispatch\njobs:\n  call:\n    uses: ./.github/workflows/sub.yml\n").unwrap();
    fs::write(wf_ok.join("sub.yml"), "name: Sub\non: workflow_call\njobs:\n  t:\n    runs-on:\n      - self-hosted\n    steps:\n      - run: cargo test\n").unwrap();
    let ok_root = dir.path().join("ok").to_string_lossy().into_owned();
    let st_ok = get_manual_workflow_state(&ok_root);
    assert!(st_ok.compliant && st_ok.has_validation && st_ok.complete);
    assert!(test_manual_self_hosted_repo(&ok_root));

    let wf_bad = dir.path().join("bad/.github/workflows");
    fs::create_dir_all(&wf_bad).unwrap();
    fs::write(wf_bad.join("a.yml"), "on: [workflow_dispatch, workflow_call]\njobs:\n  j:\n    uses: ./.github/workflows/b.yml\n").unwrap();
    fs::write(
        wf_bad.join("b.yml"),
        "on: workflow_call\njobs:\n  j:\n    uses: ./.github/workflows/a.yml\n",
    )
    .unwrap();
    fs::write(
        wf_bad.join("miss.yml"),
        "on: workflow_dispatch\njobs:\n  j:\n    uses: ./.github/workflows/none.yml\n",
    )
    .unwrap();
    fs::write(wf_bad.join("ext.yml"), "on: workflow_dispatch\njobs:\n  s:\n    needs: a\n    uses: x\n  e:\n    uses: o/r/.github/workflows/e.yml@main\n").unwrap();
    fs::write(wf_bad.join("bad_yaml.yml"), "name: Tab\n\ton: push\n").unwrap();
    fs::write(wf_bad.join("huge.yml"), vec![b'x'; 262_145]).unwrap();
    fs::write(wf_bad.join("utf8.yml"), [0xff_u8, 0xfe_u8]).unwrap();
    let st_bad = get_manual_workflow_state(&dir.path().join("bad").to_string_lossy());
    assert!(!st_bad.complete && !st_bad.compliant && !st_bad.problems.is_empty());

    let sym_repo = dir.path().join("sym-wf");
    fs::create_dir_all(sym_repo.join(".github")).unwrap();
    if try_symlink_dir(&wf_ok, &sym_repo.join(".github/workflows")) {
        assert!(!get_manual_workflow_state(&sym_repo.to_string_lossy()).complete);
    }

    let wf_many = dir.path().join("many/.github/workflows");
    fs::create_dir_all(&wf_many).unwrap();
    for i in 0..51 {
        fs::write(
            wf_many.join(format!("w{i:02}.yml")),
            "on: workflow_dispatch\n",
        )
        .unwrap();
    }
    assert!(!get_manual_workflow_state(&dir.path().join("many").to_string_lossy()).complete);
}

#[test]
fn paths_same_directory_and_inside_resolve_symlinks_safely() {
    let dir = tempfile::tempdir().unwrap();
    let real_root = dir.path().join("real");
    let real_sub = real_root.join("sub");
    let link_root = dir.path().join("link");
    fs::create_dir_all(&real_sub).unwrap();
    let linked = try_symlink_dir(&real_root, &link_root);
    if linked {
        assert!(nhm_core::paths::same_directory_path(
            &link_root.to_string_lossy(),
            &real_root.to_string_lossy()
        ));
        assert!(nhm_core::paths::is_path_inside_or_resolved(
            &link_root.join("sub").to_string_lossy(),
            &real_root.to_string_lossy()
        ));
        assert!(!nhm_core::paths::is_path_inside_or_resolved(
            &dir.path().join("other").to_string_lossy(),
            &real_root.to_string_lossy()
        ));
    }
    let missing = dir.path().join("missing-dir");
    assert!(!nhm_core::paths::same_directory_path(
        &missing.to_string_lossy(),
        &real_root.to_string_lossy()
    ));
    assert!(!nhm_core::paths::is_path_inside_or_resolved(
        &missing.to_string_lossy(),
        &real_root.to_string_lossy()
    ));
    if linked {
        let _ = fs::remove_dir(&link_root);
    }
}

#[path = "support/child_root.rs"]
mod child_root;
