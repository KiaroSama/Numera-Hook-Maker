use super::*;

#[test]
fn bounded_walk_reports_partial_results_instead_of_silent_success() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    fs::create_dir(root.join("src")).unwrap();
    fs::write(root.join("src/module.rs"), "fixture").unwrap();
    fs::write(root.join("README.md"), "# Fixture").unwrap();

    let full = get_advisory_project_files(&root, &[], AdvisoryWalkOptions::default());
    assert!(full.complete);
    assert!(full.reasons.is_empty());
    assert_eq!(full.files.len(), 2);

    for (options, reason) in [
        (
            AdvisoryWalkOptions {
                max_depth: 0,
                ..Default::default()
            },
            "depthLimit",
        ),
        (
            AdvisoryWalkOptions {
                max_directories: 1,
                ..Default::default()
            },
            "directoryLimit",
        ),
        (
            AdvisoryWalkOptions {
                max_entries: 1,
                ..Default::default()
            },
            "entryLimit",
        ),
        (
            AdvisoryWalkOptions {
                timeout_ms: 0,
                ..Default::default()
            },
            "timeLimit",
        ),
    ] {
        let partial = get_advisory_project_files(&root, &[], options);
        assert!(!partial.complete);
        assert_eq!(partial.reasons, [reason]);
        assert!(partial.files.len() < full.files.len());
    }
}

#[cfg(unix)]
#[test]
fn symlink_root_is_refused_and_nested_symlink_is_not_followed() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let real = root.join("real");
    fs::create_dir(&real).unwrap();
    fs::write(real.join("marker"), "fixture").unwrap();
    let link = root.join("link");
    symlink(&real, &link).unwrap();
    let refused = get_advisory_project_files(&link, &[], AdvisoryWalkOptions::default());
    assert_eq!(refused.reasons, ["reparseRoot"]);
    assert!(refused.files.is_empty());
    let walked = get_advisory_project_files(&root, &[], AdvisoryWalkOptions::default());
    assert!(walked.complete);
    assert_eq!(walked.files, [real.join("marker")]);
}
