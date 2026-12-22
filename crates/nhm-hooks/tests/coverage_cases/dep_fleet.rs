use super::*;
#[test]
fn regression_ci165_action_ref() {
    for (reference, major) in [
        ("1234567890abcdef1234567890abcdef12345678", None),
        ("2branch", None),
        ("v2", Some(2)),
        ("v4.1.0", Some(4)),
    ] {
        assert_eq!(action_release_major(reference), major);
    }
    let text = "# uses: actions/checkout@v1\n- uses: 'actions/checkout@v2' # release\n- uses: actions/checkout@3branch";
    let matches: Vec<_> = ACTION_USES
        .as_ref()
        .unwrap()
        .captures_iter(text)
        .filter_map(|c| action_release_major(&c[2]))
        .collect();
    assert_eq!(matches, vec![2]);
}
