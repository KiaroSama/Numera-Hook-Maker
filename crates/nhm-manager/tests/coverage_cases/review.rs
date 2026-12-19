use super::*;

fn request() -> CiReviewRequest {
    CiReviewRequest {
        tool_root: PathBuf::from("."),
        record_id: "abcdef1234".into(),
        client: "codex".into(),
        policy_path: PathBuf::from("fixture.json"),
        repository: "fixture/project".into(),
        commit: "a".repeat(40),
        branch: "main".into(),
        expected_policy_hash: "absent".into(),
        apply: false,
        review_confirmed: false,
    }
}

#[test]
fn preview_and_confirmed_apply_have_distinct_validation() {
    let mut req = request();
    assert_eq!(validate_review_params(&req), Ok(()));
    req.apply = true;
    assert_eq!(validate_review_params(&req), Err("validation-unverified"));
    req.review_confirmed = true;
    req.commit = "b".repeat(64);
    req.expected_policy_hash = "c".repeat(64);
    assert_eq!(validate_review_params(&req), Ok(()));
}

#[test]
fn invalid_identity_and_preimage_have_specific_diagnostics() {
    let mut req = request();
    req.client = "unknown".into();
    assert_eq!(validate_review_params(&req), Err("client-missing"));
    req.client = "claude".into();
    req.repository = "not-a-slug".into();
    assert_eq!(validate_review_params(&req), Err("validation-unverified"));
    req.repository = "fixture/project".into();
    req.commit = "short".into();
    assert_eq!(validate_review_params(&req), Err("validation-unverified"));
    req.commit = "a".repeat(40);
    req.branch = "contains space".into();
    assert_eq!(validate_review_params(&req), Err("validation-unverified"));
    req.branch = "main".into();
    req.expected_policy_hash = "unknown".into();
    assert_eq!(validate_review_params(&req), Err("policy-mismatch"));
    let msg = review_failure("preimage", "policy-mismatch", &req);
    assert!(msg.contains("no automatic hash refresh"));
    assert!(!msg.contains("--apply"));
    let msg = review_failure("selection", "payload-stale", &req);
    assert!(msg.contains("repair --record-id abcdef1234 --client claude"));
}

#[test]
fn preimage_reader_distinguishes_absence_from_present_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().canonicalize().unwrap().join("policy.json");
    assert_eq!(read_review_bytes_strict(&path, true), Ok(None));
    assert_eq!(
        read_review_bytes_strict(&path, false),
        Err("validation-unverified")
    );
    let payload = br#"{"fixture":true}"#;
    fs::write(&path, payload).unwrap();
    let bytes = read_review_bytes_strict(&path, false).unwrap().unwrap();
    assert_eq!(bytes, payload);
    assert_eq!(bytes_sha256_or_absent(Some(&bytes)), sha256_hex(payload));
    assert_ne!(
        bytes_sha256_or_absent(None),
        bytes_sha256_or_absent(Some(b""))
    );
    fs::write(&path, [0xff]).unwrap();
    assert_eq!(
        read_review_bytes_strict(&path, true),
        Err("validation-unverified")
    );
    fs::write(&path, vec![b' '; MAX_REVIEW_BYTES as usize + 1]).unwrap();
    assert_eq!(
        read_review_bytes_strict(&path, false),
        Err("validation-unverified")
    );
    assert_eq!(
        read_review_bytes_strict(temp.path(), true),
        Err("validation-unverified")
    );
}
