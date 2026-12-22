use nhm_core::process_tree::{convert_to_process_created_utc, process_creation_times_match};
use nhm_manager::registry::normalize_utc_timestamp;
use nhm_protocol::ci_provenance::convert_to_ci_utc_time;
use serde_json::json;

#[test]
fn regression_clock_fixtures() {
    for (input, expected) in [
        ("2024-02-29 10:11:12", "2024-02-29T10:11:12Z"),
        ("02/29/2024 10:11:12", "2024-02-29T10:11:12Z"),
        ("2024-02-29T13:41:12.12+03:30", "2024-02-29T10:11:12.120Z"),
        (
            "2024-02-29T10:11:12.123456789Z",
            "2024-02-29T10:11:12.123456789Z",
        ),
        ("1969-12-31T23:59:59.999Z", "1969-12-31T23:59:59.999Z"),
        ("02/29/2023 10:11:12", "02/29/2023 10:11:12"),
        ("  unknown  ", "  unknown  "),
    ] {
        assert_eq!(normalize_utc_timestamp(input), expected);
        assert_eq!(normalize_utc_timestamp(expected), expected);
    }
    for bad in [
        "2024-02-29 10:11:12",
        "2024-02-29T10:11:12",
        "2023-02-29T00:00:00Z",
    ] {
        assert!(convert_to_ci_utc_time(bad).is_none());
    }
    assert_eq!(
        convert_to_ci_utc_time("2024-02-29 13:41:12.123+03:30").unwrap(),
        convert_to_ci_utc_time("2024-02-29T10:11:12.123Z").unwrap()
    );
}

#[test]
fn regression_clock_migrate() {
    let parse = |text: &str| convert_to_process_created_utc(Some(&json!(text)));
    let start = parse("2024-02-29T10:11:12Z");
    assert!(process_creation_times_match(
        start,
        parse("2024-02-29T10:11:12.000000999Z")
    ));
    assert!(!process_creation_times_match(
        start,
        parse("2024-02-29T10:11:12.000001Z")
    ));
    assert!(!process_creation_times_match(start, None));
}
