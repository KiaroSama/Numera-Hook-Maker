use nhm_core::json_io::{
    acquire_file_lock, field_as_string, get_median, has_case_insensitive_duplicate_keys,
    read_json_file, write_json_file_atomic,
};
use nhm_core::selection::{MenuSelection, parse_menu_selection};
use serde_json::json;
use tempfile::tempdir;

#[test]
fn menu_selection_handles_order_overlap_cancellation_and_empty_catalogs() {
    assert_eq!(
        parse_menu_selection("3, 1-3, 5, 1", 5).expect("selection"),
        MenuSelection::Selected(vec![3, 1, 2, 5]),
    );
    let all = parse_menu_selection("aLl", 3).expect("all");
    assert_eq!(all.indices(), &[1, 2, 3]);
    assert!(!all.is_cancel());
    let cancelled = parse_menu_selection(" 0 ", 3).expect("cancel");
    assert!(cancelled.is_cancel());
    assert!(cancelled.indices().is_empty());
    assert!(parse_menu_selection("", 0).is_err());
    assert!(parse_menu_selection(",,", 3).is_err());
}

#[test]
fn malformed_menu_input_never_returns_a_partial_selection() {
    let bad_ranges = [
        ("1,9", "Number out of range"),
        ("abc", "Not a number or range"),
        ("4-2", "Reversed range"),
        ("0-3", "Range out of bounds"),
        ("1-184467440737095516160", "Not a valid range"),
        ("184467440737095516160-1", "Not a valid range"),
    ];
    for (input, message) in bad_ranges {
        assert!(
            parse_menu_selection(input, 7)
                .expect_err(input)
                .contains(message),
            "{input} did not return {message:?}",
        );
    }
}

#[test]
fn json_round_trip_replaces_a_previous_document_without_changing_other_files() {
    let dir = tempdir().expect("temporary path");
    let path = dir.path().join("unicode-ü.json");
    let other = dir.path().join("preserve.txt");
    std::fs::write(&other, "unchanged").expect("write fixture");
    let path = path.to_string_lossy().into_owned();
    for value in [json!({"key": "اول"}), json!({"key": [1, null, false]})] {
        assert!(write_json_file_atomic(value.clone(), path.clone()).is_ok());
        assert_eq!(read_json_file(path.clone()).expect("read JSON"), value);
    }
    assert_eq!(
        std::fs::read_to_string(other).expect("other file"),
        "unchanged"
    );
}

#[test]
fn duplicate_key_detection_is_recursive_and_does_not_compare_siblings() {
    assert!(has_case_insensitive_duplicate_keys(
        &json!({"items": [{"Name": 1, "name": 2}]})
    ));
    assert!(!has_case_insensitive_duplicate_keys(
        &json!({"items": [{"Name": 1}, {"name": 2}]})
    ));
    assert_eq!(
        field_as_string(Some(&json!({"Name": "demo"})), "Name"),
        "demo"
    );
    assert_eq!(field_as_string(Some(&json!({"other": "demo"})), "name"), "");
}

#[test]
fn timing_median_handles_empty_odd_and_even_samples() {
    assert_eq!(
        get_median(Some(vec![9.0, 3.0, 5.0])).expect("median"),
        json!(5.0)
    );
    assert_eq!(
        get_median(Some(vec![5.0, 3.0])).expect("median"),
        json!(4.0)
    );
    assert_eq!(get_median(None).expect("empty median"), json!(0.0));
}

#[test]
fn file_lock_releases_the_target_after_guard_drop() {
    let dir = tempdir().expect("temporary path");
    let target = dir.path().join("state.json");
    let lock = acquire_file_lock(&target, 200).expect("first lock");
    assert!(acquire_file_lock(&target, 50).is_err());
    drop(lock);
    assert!(acquire_file_lock(&target, 200).is_ok());
}

#[test]
fn mcp_disable_normalizes_dotdot_and_handles_cbm_utf8_byte_limit() {
    let dir = tempdir().expect("tempdir");
    let claude_json = dir.path().join("claude.json");
    std::fs::write(
        &claude_json,
        r#"{"projects":{"G:\\Work\\Sub\\..\\Demo":{"disabledMcpServers":["foo"]}}}"#,
    )
    .unwrap();
    let empty_json = dir.path().join("empty.json");
    let empty_text = dir.path().join("empty.cfg");
    std::fs::write(&empty_json, "{}").unwrap();
    std::fs::write(&empty_text, "").unwrap();
    let ej = empty_json.to_string_lossy();
    let et = empty_text.to_string_lossy();
    let s_paths = vec![ej.to_string()];
    let disabled = nhm_core::mcp_disable::get_project_disabled_mcp_servers_with_paths(
        r"G:\Work\Demo",
        &nhm_core::mcp_disable::HarnessDisablePaths {
            user_claude_json: &claude_json.to_string_lossy(),
            settings_paths: &s_paths,
            gemini_policies_json: &ej,
            codex_config_toml: &et,
            hermes_config_yaml: &et,
        },
    );
    assert_eq!(disabled, vec!["foo".to_owned()]);

    // A-27: Persian UTF-8 bytes exceed byte limit even when char count is smaller.
    let transcript = dir.path().join("t.jsonl");
    let line = format!(
        "{{\"message\":{{\"role\":\"user\",\"content\":\"{}\"}}}}\n",
        "سلام".repeat(20)
    );
    std::fs::write(&transcript, &line).unwrap();
    let res = nhm_core::cbm_transcript::parse_claude_transcript(&transcript, 100);
    assert!(res.ok);
    assert!(res.partial);
}
