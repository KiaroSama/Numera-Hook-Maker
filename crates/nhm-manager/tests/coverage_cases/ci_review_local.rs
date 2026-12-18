use super::*;

fn request(root: &Path) -> CiReviewRequest {
    CiReviewRequest {
        tool_root: root.to_path_buf(),
        record_id: "0123abcd89".to_owned(),
        client: "claude".to_owned(),
        policy_path: root.join("reviewed-policy.json"),
        repository: "fixture/project".to_owned(),
        commit: "a".repeat(40),
        branch: "review/example".to_owned(),
        expected_policy_hash: "absent".to_owned(),
        apply: false,
        review_confirmed: false,
    }
}

#[test]
fn review_preview_requires_repair_only_for_stale_installation() {
    let dir = tempfile::tempdir().unwrap();
    let req = request(dir.path());
    for code in ["source-stale", "payload-stale", "registration-stale"] {
        let message = review_failure("selection", code, &req);
        assert!(message.contains("Preview:"));
        assert!(message.contains("repair --record-id 0123abcd89 --client claude"));
        assert!(message.contains("no CI result stored"));
    }
    for (code, expected) in [
        ("record-missing", "Refresh installation status"),
        ("record-invalid", "inspect ownership"),
        ("identity-changed", "never overwrite"),
        ("client-missing", "no other client was selected"),
        ("runtime-busy", "wait for its owner"),
        ("policy-mismatch", "no automatic hash refresh"),
        ("validation-unverified", "Verify exact source/context"),
    ] {
        let message = review_failure("selection", code, &req);
        assert!(message.contains(expected), "{message}");
        assert!(!message.contains("Preview:"));
    }
}

#[test]
fn review_recovery_keeps_each_local_snapshot_independent() {
    let dir = tempfile::tempdir().unwrap();
    let root = dunce::canonicalize(dir.path()).unwrap();
    let state = root.join("state");
    assert_eq!(get_install_state_dir(&root), state);
    fs::create_dir(&state).unwrap();
    let new = br#"{"schema":3,"label":"new"}"#;
    let old = br#"{"schema":3,"label":"old"}"#;
    let first = save_review_recovery(&root, "0123abcd89", "codex", new, Some(old)).unwrap();
    let second = save_review_recovery(&root, "0123abcd89", "codex", old, None).unwrap();
    assert_ne!(first, second);
    assert_eq!(
        first.parent(),
        Some(state.join("ci-review-recovery").as_path())
    );
    assert_eq!(fs::read(first.join("submitted.json")).unwrap(), new);
    assert_eq!(fs::read(first.join("previous.json")).unwrap(), old);
    assert_eq!(fs::read(second.join("submitted.json")).unwrap(), old);
    assert!(!second.join("previous.json").exists());
}

#[test]
fn review_recovery_does_not_replace_a_non_directory_state_path() {
    let dir = tempfile::tempdir().unwrap();
    let root = dunce::canonicalize(dir.path()).unwrap();
    let state = root.join("state");
    assert_eq!(get_install_state_dir(&root), state);
    fs::write(&state, b"preserve me").unwrap();
    assert_eq!(
        save_review_recovery(&root, "0123abcd89", "claude", b"{}", None),
        Err("validation-unverified")
    );
    assert_eq!(fs::read(state).unwrap(), b"preserve me");
}
