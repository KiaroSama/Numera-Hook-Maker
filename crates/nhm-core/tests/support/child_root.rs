//! A test switch may select the child branch, but cannot redirect fixture I/O.
pub fn resolve(key: &str) -> Option<std::ffi::OsString> {
    let requested = std::env::var_os(key)?;
    let cwd = std::env::current_dir().expect("fixture working directory");
    let actual = std::fs::canonicalize(&cwd).expect("physical fixture root");
    assert_eq!(
        std::fs::canonicalize(requested).expect("requested fixture root"),
        actual
    );
    assert!(
        actual
            .file_name()
            .is_some_and(|name| name.to_string_lossy().starts_with(".tmp")),
        "expected a fresh tempfile directory"
    );
    Some(cwd.into_os_string())
}
