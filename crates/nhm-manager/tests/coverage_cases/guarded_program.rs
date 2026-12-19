use super::*;
use std::fs;

#[test]
fn resolve_handles_explicit_paths_missing_paths_and_bare_names() {
    let tmp = tempfile::tempdir().unwrap();
    let work = tmp.path().join("work");
    fs::create_dir_all(&work).unwrap();
    let tool = work.join("runner.sh");
    fs::write(&tool, "#!/bin/sh\n").unwrap();

    // Relative path with slash resolves inside working_directory
    let resolved = resolve("./runner.sh", &work).unwrap();
    assert_eq!(
        resolved,
        std::path::absolute(work.join("./runner.sh")).unwrap()
    );

    // Absolute path resolves directly
    let abs = tool.to_string_lossy().into_owned();
    assert_eq!(
        resolve(&abs, tmp.path()).unwrap(),
        std::path::absolute(&tool).unwrap()
    );

    // Missing explicit path never falls back to bare PATH lookup
    let err = resolve("./does-not-exist", &work).unwrap_err();
    assert!(err.contains("not found"));

    // Bare command returns resolved path or bare name
    let bare = resolve("nhm-unlikely-binary-name-12345", &work).unwrap();
    assert_eq!(bare, PathBuf::from("nhm-unlikely-binary-name-12345"));
}
