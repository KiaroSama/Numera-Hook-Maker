use std::{collections::HashMap, fs, path::Path};

use tempfile::tempdir;

use super::{ChangedEntry, GitDirs, HookSettings, get_impact_fingerprint, get_real_impact_files};

fn git_dirs(root: &Path) -> GitDirs {
    GitDirs {
        repo_root: root.to_path_buf(),
        git_dir: root.join(".git"),
        common_dir: root.join(".git"),
    }
}

#[test]
fn docs_review_selects_sorted_unique_source_changes_and_excludes_document_only_edits() {
    let dir = tempdir().unwrap();
    let changes = [
        ("A", "src/z.rs"),
        ("R100", "src/a.rs"),
        ("A", "src/a.rs"),
        ("A", "docs/manual.MD"),
        ("A", "cache/file.rs"),
        ("D", "src/removed.rs"),
        ("C100", "src/example.copy.rs"),
        ("A", "src/generated-model.rs"),
    ]
    .map(|(status, path)| ChangedEntry {
        status: status.into(),
        path: path.into(),
    });
    let config = HashMap::from([
        ("DOC_EXTENSIONS".into(), "md, .RST, , .".into()),
        (
            "EXTRA_EXCLUDE_PATTERNS".into(),
            " ;SRC/generated-*.rs;".into(),
        ),
        ("MAX_FINDINGS".into(), "0".into()),
    ]);
    let settings = HookSettings::from_env(&config);
    assert_eq!(settings.doc_extensions, [".md", ".rst"]);
    assert_eq!(settings.max_findings, 1);
    let files = get_real_impact_files(&git_dirs(dir.path()), &changes, "base", None, &settings);
    assert_eq!(
        files,
        [
            "src/a.rs",
            "src/example.copy.rs",
            "src/removed.rs",
            "src/z.rs"
        ]
    );
}

#[test]
fn docs_review_fingerprint_is_stable_across_order_but_tracks_head_content_and_deletions() {
    let dir = tempdir().unwrap();
    let dirs = git_dirs(dir.path());
    let a = dir.path().join("entry.rs");
    fs::write(&a, "fn demo() {}").unwrap();
    let paths = ["entry.rs".into(), "removed.rs".into()];
    let duplicates = ["removed.rs".into(), "entry.rs".into(), "entry.rs".into()];
    let initial = get_impact_fingerprint(&dirs, "head-a", &paths);
    assert_eq!(
        initial,
        get_impact_fingerprint(&dirs, "head-a", &duplicates)
    );
    assert_ne!(initial, get_impact_fingerprint(&dirs, "head-b", &paths));
    fs::write(&a, "fn changed() {}").unwrap();
    let changed = get_impact_fingerprint(&dirs, "head-a", &paths);
    assert_ne!(initial, changed);
    fs::remove_file(&a).unwrap();
    let deleted = get_impact_fingerprint(&dirs, "head-a", &paths);
    assert_ne!(initial, deleted);
    assert_ne!(changed, deleted);
}
