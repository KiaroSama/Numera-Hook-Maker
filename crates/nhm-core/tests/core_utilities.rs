use nhm_core::budget::{
    DEFAULT_HOOK_TIMEOUT_SECONDS, DEFAULT_UNINITIALIZED_REMAINING_SECONDS, HookDeadline,
    get_hook_registered_timeout_seconds, registered_timeout_seconds,
};
use nhm_core::cbm_transcript::{get_cbm_cli_advice, get_cbm_project_name};
use nhm_core::hash::{get_hook_friendly_name, get_short_hash, hook_friendly_name, short_hash};
use nhm_core::json_io::{
    get_comparable_ok_seconds, get_field, get_timing_history_path, median_f64, read_json_file,
};
use nhm_core::paths::{
    find_git_project_root, is_path_inside, normalize_path, resolve_hook_project_root,
    resolve_real_directory_path, test_is_marker_pruned_directory, test_path_inside,
    trim_directory_path,
};
use nhm_core::tokens::{
    get_program_name, program_name, split_command_segments, split_command_tokens, tokenize_command,
};
use nhm_core::win32_args::{convert_to_win32_argument_string, encode_win32_args};
use serde_json::{Value, json};
use std::fs;
use std::time::Duration;

#[test]
fn budget_reads_runtime_timeout_bounds_and_clamps_deadlines() {
    let dir = tempfile::tempdir().expect("tempdir");
    assert_eq!(
        registered_timeout_seconds(dir.path()),
        DEFAULT_HOOK_TIMEOUT_SECONDS
    );
    assert!(get_hook_registered_timeout_seconds(String::new()).is_err());

    let rt = dir.path().join(".hookmaker-runtime.json");
    fs::write(&rt, "{invalid").expect("write invalid");
    assert_eq!(
        registered_timeout_seconds(dir.path()),
        DEFAULT_HOOK_TIMEOUT_SECONDS
    );

    fs::write(&rt, r#"{"other": 1}"#).expect("write missing key");
    assert_eq!(
        registered_timeout_seconds(dir.path()),
        DEFAULT_HOOK_TIMEOUT_SECONDS
    );

    fs::write(&rt, r#"{"timeoutSeconds": 2}"#).expect("write too small");
    assert_eq!(
        registered_timeout_seconds(dir.path()),
        DEFAULT_HOOK_TIMEOUT_SECONDS
    );

    fs::write(&rt, "\u{feff}{\"timeoutSeconds\": 90.0}").expect("write bom float");
    assert_eq!(registered_timeout_seconds(dir.path()), 90);
    assert_eq!(
        get_hook_registered_timeout_seconds(dir.path().to_string_lossy().into_owned()).expect("ok"),
        json!(90)
    );

    let uninit = HookDeadline::default();
    assert_eq!(
        uninit.remaining_seconds(),
        DEFAULT_UNINITIALIZED_REMAINING_SECONDS
    );
    assert_eq!(
        uninit.remaining_duration(),
        Duration::from_secs(DEFAULT_UNINITIALIZED_REMAINING_SECONDS)
    );
    assert!(!uninit.is_exhausted());
    assert_eq!(uninit.clamp_timeout_seconds(5), Some(5));
    assert_eq!(
        uninit.clamp_timeout_seconds(100),
        Some(DEFAULT_UNINITIALIZED_REMAINING_SECONDS)
    );

    let dl = HookDeadline::from_runtime(dir.path());
    assert!((1..=85).contains(&dl.remaining_seconds()));
    let tiny = HookDeadline::from_timeout_seconds(1, 10);
    assert!(tiny.remaining_duration() <= Duration::from_secs(1));
    assert!(tiny.clamp_timeout_seconds(30).is_none());
}

#[test]
fn cbm_cli_advice_sanitizes_program_flags_env_and_size_limits() {
    assert_eq!(get_cbm_cli_advice(None, None).expect("none"), json!(""));
    assert_eq!(
        get_cbm_cli_advice(Some(Value::Null), None).expect("null"),
        json!("")
    );
    assert!(get_cbm_cli_advice(Some(json!("bad")), None).is_err());
    assert_eq!(
        get_cbm_cli_advice(Some(json!({"Command": "  "})), None).expect("empty cmd"),
        json!("")
    );
    assert_eq!(
        get_cbm_cli_advice(Some(json!({"command": "python.exe"})), None).expect("other bin"),
        json!("")
    );
    assert_eq!(
        get_cbm_cli_advice(
            Some(json!({"command": "codebase-memory-mcp", "args": ["--token=secret"]})),
            None
        )
        .expect("secret flag"),
        json!("")
    );
    assert_eq!(
        get_cbm_cli_advice(
            Some(json!({"command": "codebase-memory-mcp", "env": {"CBM_CACHE_DIR": "bad\nval"}})),
            None
        )
        .expect("newline env"),
        json!("")
    );

    let ok = get_cbm_cli_advice(
        Some(json!({
            "Command": r"C:\tools\codebase-memory-mcp.exe",
            "Arguments": ["--mode", "it's"],
            "Environment": { "CBM_CACHE_DIR": "D:\\c'd", "IGNORED": "x" }
        })),
        Some(vec!["index".to_owned()]),
    )
    .expect("ok advice");
    let text = ok.as_str().expect("string advice");
    assert!(text.contains("$env:CBM_CACHE_DIR = 'D:\\c''d'"), "{text}");
    assert!(text.contains("'it''s' 'index'"), "{text}");
    assert!(!text.contains("IGNORED"), "{text}");

    let huge = "x".repeat(9000);
    assert_eq!(
        get_cbm_cli_advice(
            Some(json!({"command": "codebase-memory-mcp"})),
            Some(vec![huge])
        )
        .expect("oversize"),
        json!("")
    );

    assert_eq!(
        get_cbm_project_name("alpha/beta".to_owned()).expect("name"),
        json!("alpha-beta")
    );
}

#[test]
fn hash_tokens_and_win32_args_cover_edge_cases() {
    assert_eq!(short_hash("abc").len(), 10);
    assert_eq!(
        get_short_hash("abc".to_owned()).expect("hash"),
        json!(short_hash("abc"))
    );
    assert_eq!(hook_friendly_name("GitSyncCheck"), "Git-Sync-Check");
    assert_eq!(hook_friendly_name("XMLHttpRequest"), "XML-Http-Request");
    assert_eq!(
        get_hook_friendly_name("Utf8EncodingCheck".to_owned()).expect("friendly"),
        json!("Utf8-Encoding-Check")
    );

    let tokens = tokenize_command("cmd \"two words\" 'single' && next\nend");
    assert_eq!(
        tokens,
        vec!["cmd", "two words", "single", "&&", "next", "\n", "end"]
    );
    assert_eq!(
        split_command_tokens("echo 'hi' | cat".to_owned()).expect("tokens"),
        json!(["echo", "hi", "|", "cat"])
    );
    assert_eq!(
        split_command_segments(&tokens),
        vec![
            vec!["cmd", "two words", "single"],
            vec!["next"],
            vec!["end"]
        ]
    );
    assert_eq!(program_name(r"C:\bin\Cargo.EXE"), "cargo");
    assert_eq!(program_name("/usr/bin/tool.cmd"), "tool");
    assert_eq!(
        get_program_name("RUN.BAT".to_owned()).expect("prog"),
        json!("run")
    );
    assert_eq!(program_name("İzmir.com"), "\u{0130}zmir");

    let encoded = encode_win32_args(&[
        "plain".to_owned(),
        String::new(),
        "two words".to_owned(),
        r#"a\"b\"#.to_owned(),
        r"trail dir\".to_owned(),
    ]);
    assert_eq!(encoded, r#"plain "" "two words" "a\\\"b\\" "trail dir\\""#);
    assert_eq!(
        convert_to_win32_argument_string(vec!["a b".to_owned()]).expect("win32"),
        json!("\"a b\"")
    );
}

#[test]
fn paths_and_json_helpers_handle_boundaries() {
    let dir = tempfile::tempdir().expect("tempdir");
    let root = dir.path();
    let root_str = root.to_string_lossy().into_owned();
    let sub = root.join("sub");
    fs::create_dir_all(&sub).expect("sub dir");
    let sub_str = sub.to_string_lossy().into_owned();

    assert_eq!(normalize_path("   "), "");
    assert_eq!(resolve_real_directory_path("   "), "   ");
    assert!(is_path_inside(&sub_str, &root_str));
    assert!(is_path_inside(&root_str, &root_str));
    assert!(!is_path_inside(&root_str, &sub_str));
    assert!(!is_path_inside("", &root_str));
    assert_eq!(
        test_path_inside(sub_str.clone(), root_str.clone()).expect("inside"),
        json!(true)
    );
    assert_eq!(
        trim_directory_path(&format!("{root_str}/")),
        normalize_path(&root_str)
    );
    assert_eq!(
        resolve_real_directory_path(&sub_str),
        normalize_path(&sub_str)
    );

    let missing_tail = sub.join("does-not-exist").join("leaf");
    assert_eq!(
        resolve_real_directory_path(&missing_tail.to_string_lossy()),
        normalize_path(&missing_tail.to_string_lossy())
    );

    assert!(!test_is_marker_pruned_directory(""));
    assert!(!test_is_marker_pruned_directory(
        &root.join("missing").to_string_lossy()
    ));
    assert!(!test_is_marker_pruned_directory(&sub_str));
    fs::write(sub.join("pyvenv.cfg"), "home = /usr/bin\n").expect("pyvenv");
    assert!(test_is_marker_pruned_directory(&sub_str));

    assert_eq!(find_git_project_root("   "), "   ");
    let no_git = root.join("nogit.txt");
    fs::write(&no_git, "hi").expect("nogit");
    assert_eq!(
        find_git_project_root(&no_git.to_string_lossy()),
        no_git.to_string_lossy()
    );
    fs::create_dir_all(root.join(".git")).expect(".git");
    assert_eq!(
        resolve_hook_project_root(sub_str).expect("project root"),
        json!(normalize_path(&root_str))
    );

    // json_io helpers
    assert_eq!(
        get_field(Some(json!({"a": 1})), "a".to_owned()).expect("field"),
        json!(1)
    );
    assert_eq!(
        get_field(None, "a".to_owned()).expect("missing"),
        Value::Null
    );
    assert_eq!(
        read_json_file(root.join("absent.json").to_string_lossy().into_owned()).expect("absent"),
        Value::Null
    );
    let empty_json = root.join("empty.json");
    fs::write(&empty_json, " \n ").expect("empty");
    assert_eq!(
        read_json_file(empty_json.to_string_lossy().into_owned()).expect("empty ok"),
        Value::Null
    );
    assert!(get_timing_history_path(String::new(), "p".to_owned(), "f".to_owned()).is_err());
    let tp = get_timing_history_path(root_str, "proj".to_owned(), "fp".to_owned()).expect("tp");
    assert!(
        tp.as_str()
            .expect("str")
            .ends_with("TestTiming-proj-fp.json")
    );

    let history = json!({
        "samples": [
            null,
            {"runId": "skip", "outcome": "ok", "workerCeiling": 4, "elapsedSeconds": 1.0},
            {"runId": "a", "outcome": "fail", "workerCeiling": 4, "elapsedSeconds": 2.0},
            {"runId": "b", "outcome": "ok", "workerCeiling": 2, "elapsedSeconds": 3.0},
            {"runId": "c", "outcome": "ok", "workerCeiling": 4, "elapsedSeconds": "4.5"},
            {"runId": "d", "outcome": "ok", "workerCeiling": "4", "elapsedSeconds": 5.5},
        ]
    });
    assert_eq!(
        get_comparable_ok_seconds(Some(history), 4, "skip".to_owned()).expect("samples"),
        json!([4.5, 5.5])
    );
    assert_eq!(median_f64(&[]), 0.0);
    assert_eq!(median_f64(&[10.0, 2.0, 6.0]), 6.0);
    assert_eq!(median_f64(&[1.0, 3.0]), 2.0);
}
