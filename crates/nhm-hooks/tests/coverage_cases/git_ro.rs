use super::*;
use std::process::Command;

#[test]
fn symbolic_refs_stay_below_refs_and_terminate() {
    let temp = tempfile::tempdir().unwrap();
    let git = temp.path().join(".git");
    fs::create_dir_all(git.join("refs/heads")).unwrap();
    fs::write(git.join("HEAD"), "ref: refs/heads/first").unwrap();
    let dirs = resolve_git_dirs(temp.path()).unwrap();
    let first = git.join("refs/heads/first");
    let oid = "a".repeat(40);
    fs::write(git.join("other"), &oid).unwrap();
    fs::write(&first, "ref: refs/../other").unwrap();
    assert_eq!(rev_parse_head(&dirs), None);
    fs::write(&first, "ref: refs/heads/first").unwrap();
    assert_eq!(rev_parse_head(&dirs), None);
    fs::write(&first, "ref: refs/heads/second").unwrap();
    fs::write(git.join("refs/heads/second"), &oid).unwrap();
    assert_eq!(rev_parse_head(&dirs), Some(oid));
}

fn git(root: &Path, args: &[&str]) -> String {
    let output = Command::new("git")
        .current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", root.join("unused-global-git-config"))
        .args([
            "-c",
            "user.name=Coverage Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.autocrlf=false",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

fn fixture() -> tempfile::TempDir {
    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();
    git(root, &["init", "-b", "fixture", "--object-format=sha1"]);
    fs::create_dir(root.join("src")).unwrap();
    fs::write(root.join("src/lib.rs"), "fn shared() {}\n").unwrap();
    fs::write(root.join("README.md"), "# Initial\n").unwrap();
    git(root, &["add", "--", "src/lib.rs", "README.md"]);
    git(root, &["commit", "-m", "baseline"]);
    repo
}

fn status(entries: Vec<ChangedEntry>) -> Vec<(String, String)> {
    let mut result: Vec<_> = entries.into_iter().map(|e| (e.path, e.status)).collect();
    result.sort_unstable();
    result
}

fn change(path: &str, status: &str) -> (String, String) {
    (path.into(), status.into())
}

#[test]
fn diff_distinguishes_staged_deleted_modified_and_untracked_files() {
    let repo = fixture();
    let root = repo.path();
    let dirs = resolve_git_dirs(root).unwrap();
    let base = rev_parse_head(&dirs).unwrap();
    assert_eq!(base, git(root, &["rev-parse", "HEAD"]));
    assert_eq!(list_index_entries(&dirs).len(), 2);
    assert!(
        diff_commit_vs_worktree(&dirs, &base, false)
            .unwrap()
            .is_empty()
    );
    assert!(diff_commit_vs_worktree(&dirs, "not-an-object", false).is_none());
    fs::write(root.join("src/lib.rs"), "fn changedsignature(arg: u8) {}\n").unwrap();
    fs::remove_file(root.join("README.md")).unwrap();
    fs::write(root.join("staged.md"), "staged\n").unwrap();
    fs::write(root.join("draft.md"), "draft\n").unwrap();
    git(root, &["add", "--", "staged.md"]);
    let tracked = vec![
        change("README.md", "D"),
        change("src/lib.rs", "M"),
        change("staged.md", "A"),
    ];
    assert_eq!(
        status(diff_commit_vs_worktree(&dirs, &base, false).unwrap()),
        tracked
    );
    assert_eq!(
        status(diff_commit_vs_worktree(&dirs, &base, true).unwrap()),
        vec![
            change("README.md", "D"),
            change("draft.md", "A"),
            change("src/lib.rs", "M"),
            change("staged.md", "A")
        ]
    );
    assert!(has_real_content_change(
        &dirs,
        &base,
        "src/lib.rs",
        None,
        Some("//")
    ));
    fs::write(
        root.join("src/lib.rs"),
        "// docs-only comment\nfn shared() {}\n",
    )
    .unwrap();
    assert!(!has_real_content_change(
        &dirs,
        &base,
        "src/lib.rs",
        None,
        Some("//")
    ));
}

#[test]
fn packed_refs_and_divergent_merge_base_report_only_current_branch_changes() {
    let repo = fixture();
    let root = repo.path();
    let dirs = resolve_git_dirs(root).unwrap();
    let initial = rev_parse_head(&dirs).unwrap();
    git(root, &["checkout", "-b", "upstream"]);
    fs::write(root.join("upstream.md"), "upstream only\n").unwrap();
    git(root, &["add", "--", "upstream.md"]);
    git(root, &["commit", "-m", "upstream change"]);
    let upstream = rev_parse_head(&dirs).unwrap();
    git(
        root,
        &["update-ref", "refs/remotes/origin/fixture", &upstream],
    );
    git(root, &["checkout", "fixture"]);
    git(root, &["config", "branch.fixture.remote", "origin"]);
    git(
        root,
        &["config", "branch.fixture.merge", "refs/heads/fixture"],
    );
    fs::write(root.join("mine.md"), "my change\n").unwrap();
    git(root, &["add", "--", "mine.md"]);
    git(root, &["commit", "-m", "current branch change"]);
    git(root, &["pack-refs", "--all", "--prune"]);
    let head = rev_parse_head(&dirs).unwrap();
    assert_eq!(
        rev_parse_upstream(&dirs).as_deref(),
        Some(upstream.as_str())
    );
    let (base, entries) = diff_merge_base_to_head(&dirs, &upstream, &head).unwrap();
    assert_eq!(base, initial);
    assert_eq!(status(entries), vec![change("mine.md", "A")]);
    assert!(!has_real_content_change(
        &dirs,
        &base,
        "README.md",
        Some(&head),
        None
    ));
}
