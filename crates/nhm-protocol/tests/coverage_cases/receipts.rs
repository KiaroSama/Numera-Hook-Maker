use super::*;

#[test]
fn missing_receipt_input_has_no_scope() {
    assert!(get_stop_receipt_scope(None).is_none());
    assert!(get_stop_receipt_scope(Some(&serde_json::Value::Null)).is_none());
}

#[test]
fn receipt_digest_is_stable_and_uses_exact_input_bytes() {
    assert_eq!(
        get_stop_receipt_digest("abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_ne!(
        get_stop_receipt_digest("abc"),
        get_stop_receipt_digest("abc\n")
    );
}
