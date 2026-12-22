use nhm_core::paths::check_state_file;

#[test]
fn state_file_rejects_non_directory_ancestors_and_traversal() {
    let root = tempfile::tempdir().unwrap();
    let record = root.path().join("record.json");
    check_state_file(&record).unwrap();
    std::fs::write(&record, "{}").unwrap();
    check_state_file(&record).unwrap();
    assert!(check_state_file(root.path()).is_err());
    assert!(check_state_file(&record.join("child")).is_err());
    assert!(check_state_file(&root.path().join("x/../record.json")).is_err());
    check_state_file(&root.path().join("new/subfolder/record.json")).unwrap();
    assert!(!root.path().join("new").exists());
}

#[cfg(unix)]
#[test]
fn state_file_rejects_dangling_redirects() {
    let root = tempfile::tempdir().unwrap();
    let link = root.path().join("alias");
    std::os::unix::fs::symlink(root.path().join("missing"), &link).unwrap();
    assert!(check_state_file(&link).is_err());
    assert!(check_state_file(&link.join("state")).is_err());
}
