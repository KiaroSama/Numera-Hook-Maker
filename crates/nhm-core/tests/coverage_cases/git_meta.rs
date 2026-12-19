use super::*;
use serde_json::json;

const OID_A: &str = "1111111111111111111111111111111111111111";
const OID_B: &str = "2222222222222222222222222222222222222222";
const OID_ZERO: &str = "0000000000000000000000000000000000000000";

fn init_fake_git_repo(root: &Path, config_text: &str, head_text: &str) {
    let git_dir = root.join(".git");
    fs::create_dir_all(git_dir.join("refs/heads")).expect("refs/heads");
    fs::create_dir_all(git_dir.join("refs/remotes/origin")).expect("refs/remotes/origin");
    fs::write(git_dir.join("config"), config_text).expect("write config");
    fs::write(git_dir.join("HEAD"), head_text).expect("write HEAD");
}

#[test]
fn git_diagnosis_classifies_all_exit_and_error_patterns() {
    assert_eq!(
        get_repository_git_diagnosis(None).expect("none"),
        "gitExecutionUnavailable"
    );
    assert_eq!(
        get_repository_git_diagnosis(Some(&serde_json::Value::Null)).expect("null"),
        "gitExecutionUnavailable"
    );
    assert_eq!(
        get_repository_git_diagnosis(Some(&json!({"$undefined": true}))).expect("undefined"),
        "gitExecutionUnavailable"
    );
    assert!(get_repository_git_diagnosis(Some(&json!("not-obj"))).is_err());
    assert!(get_repository_git_diagnosis(Some(&json!({}))).is_err());

    assert_eq!(
        get_repository_git_diagnosis(Some(&json!({"ExitCode": 124}))).expect("timeout"),
        "gitTimedOut"
    );
    assert_eq!(
        get_repository_git_diagnosis(Some(
            &json!({"ExitCode": 128, "ErrorOutput": "fatal: detected dubious ownership"})
        ))
        .expect("dubious"),
        "dubiousOwnership"
    );
    assert_eq!(
        get_repository_git_diagnosis(Some(
            &json!({"ExitCode": 128, "ErrorOutput": "unsafe repository"})
        ))
        .expect("unsafe"),
        "dubiousOwnership"
    );
    assert_eq!(
        get_repository_git_diagnosis(Some(
            &json!({"ExitCode": 128, "ErrorOutput": "fatal: not a git repository"})
        ))
        .expect("nonrepo"),
        "nonrepository"
    );
    for msg in [
        "Permission denied",
        "Access is denied",
        "Operation not permitted",
    ] {
        assert_eq!(
            get_repository_git_diagnosis(Some(&json!({"ExitCode": 128, "ErrorOutput": msg})))
                .expect("perm"),
            "permissionDenied"
        );
    }
    assert_eq!(
        get_repository_git_diagnosis(Some(
            &json!({"ExitCode": 1, "ErrorOutput": "something else"})
        ))
        .expect("generic"),
        "gitFailed"
    );
}

#[test]
fn config_parser_and_comment_stripping_handle_quotes_and_sections() {
    assert_eq!(strip_ini_comment(r#""a#b;c" # trailing"#), r#""a#b;c" "#);
    assert_eq!(strip_ini_comment("value;inline"), "value");

    let dir = tempfile::tempdir().expect("tempdir");
    let cfg_path = dir.path().join("config");
    fs::write(
        &cfg_path,
        r#"
# top comment
; semi comment
[core]
  bare = true # yes
[other "ignored"]
  key = val
[remote "origin"]
  url = "https://github.com/owner/first.git"
  url = "https://github.com/owner/second.git"
[branch "main"]
  remote = origin
  merge = refs/heads/main
"#,
    )
    .expect("write config");
    let cfg = read_git_config(&cfg_path).expect("parsed config");
    assert!(cfg.bare);
    assert_eq!(
        cfg.remotes.get("origin").map(String::as_str),
        Some("https://github.com/owner/first.git")
    );
    assert_eq!(
        cfg.branch_remotes.get("main").map(String::as_str),
        Some("origin")
    );
    assert_eq!(
        cfg.branch_merges.get("main").map(String::as_str),
        Some("refs/heads/main")
    );
}

#[test]
fn get_git_hub_repository_resolves_remotes_tracking_refs_and_packed_refs() {
    let non_repo = tempfile::tempdir().expect("non repo");
    assert!(get_git_hub_repository(&non_repo.path().to_string_lossy()).is_none());

    // Bare repo returns None.
    let bare_dir = tempfile::tempdir().expect("bare");
    init_fake_git_repo(
        bare_dir.path(),
        "[core]\n  bare = true\n[remote \"origin\"]\n  url = https://github.com/a/b.git\n",
        "ref: refs/heads/main\n",
    );
    assert!(get_git_hub_repository(&bare_dir.path().to_string_lossy()).is_none());

    // Non-GitHub remote returns None.
    let other_dir = tempfile::tempdir().expect("other");
    init_fake_git_repo(
        other_dir.path(),
        "[remote \"origin\"]\n  url = https://example.com/a/b.git\n",
        "ref: refs/heads/main\n",
    );
    assert!(get_git_hub_repository(&other_dir.path().to_string_lossy()).is_none());

    // Ambiguous multiple non-origin remotes without branch remote returns None.
    let ambig_dir = tempfile::tempdir().expect("ambig");
    init_fake_git_repo(
        ambig_dir.path(),
        "[remote \"alpha\"]\n  url = git@github.com:a/alpha.git\n[remote \"beta\"]\n  url = ssh://git@github.com/b/beta.git\n",
        "ref: refs/heads/main\n",
    );
    assert!(get_git_hub_repository(&ambig_dir.path().to_string_lossy()).is_none());

    // Single non-origin remote selected automatically with branch merge ref from packed-refs.
    let single_dir = tempfile::tempdir().expect("single");
    init_fake_git_repo(
        single_dir.path(),
        "[remote \"upstream\"]\n  url = ssh://git@github.com/org/repo\n[branch \"feat\"]\n  remote = upstream\n  merge = refs/heads/trunk\n",
        "ref: refs/heads/feat\n",
    );
    fs::write(
        single_dir.path().join(".git/packed-refs"),
        format!("# pack-refs\n^deadbeef\n\n{OID_A} refs/remotes/upstream/trunk\n"),
    )
    .expect("packed-refs");
    let single = get_git_hub_repository(&single_dir.path().to_string_lossy()).expect("single gh");
    assert_eq!(
        single,
        GitHubRepository {
            remote: "upstream".to_owned(),
            repository: "org/repo".to_owned(),
            branch: "feat".to_owned(),
            tracking_ref: "upstream/trunk".to_owned(),
        }
    );

    // Fallback tracking ref refs/remotes/origin/<branch> + detached HEAD.
    let origin_dir = tempfile::tempdir().expect("origin");
    init_fake_git_repo(
        origin_dir.path(),
        "[remote \"origin\"]\n  url = git@github.com:kiaro/nhm.git\n",
        "ref: refs/heads/dev\n",
    );
    fs::write(
        origin_dir.path().join(".git/refs/remotes/origin/dev"),
        format!("{OID_A}\n"),
    )
    .expect("origin/dev");
    let origin = get_git_hub_repository(&origin_dir.path().to_string_lossy()).expect("origin gh");
    assert_eq!(origin.tracking_ref, "origin/dev");
    assert_eq!(origin.repository, "kiaro/nhm");

    fs::write(origin_dir.path().join(".git/HEAD"), format!("{OID_B}\n")).expect("detached head");
    let detached =
        get_git_hub_repository(&origin_dir.path().to_string_lossy()).expect("detached gh");
    assert!(detached.branch.is_empty());
    assert!(detached.tracking_ref.is_empty());
}

#[test]
fn state_evidence_fingerprint_worktree_and_gitignore_rules() {
    let non_repo = tempfile::tempdir().expect("non repo");
    let nr = get_repository_state_evidence(&non_repo.path().to_string_lossy());
    assert_eq!(nr.state, "nonrepository");
    assert_eq!(nr.diagnosis, "nonrepository");

    let bare_dir = tempfile::tempdir().expect("bare");
    init_fake_git_repo(
        bare_dir.path(),
        "[core]\n  bare = true\n",
        "ref: refs/heads/main\n",
    );
    let br = get_repository_state_evidence(&bare_dir.path().to_string_lossy());
    assert_eq!(br.state, "unavailable");
    assert_eq!(br.diagnosis, "nonrepository");

    let bad_head = tempfile::tempdir().expect("bad head");
    init_fake_git_repo(bad_head.path(), "", "not-a-ref-or-oid\n");
    let bh = get_repository_state_evidence(&bad_head.path().to_string_lossy());
    assert_eq!(bh.diagnosis, "gitFailed");

    let dir = tempfile::tempdir().expect("repo");
    let root = dir.path();
    init_fake_git_repo(root, "[core]\n  bare = false\n", "ref: refs/heads/main\n");
    fs::write(root.join(".git/refs/heads/alias"), "ref: refs/heads/main\n").expect("sym ref");
    fs::write(root.join(".git/refs/heads/main"), format!("{OID_A}\n")).expect("main ref");
    fs::write(root.join(".git/index"), b"index-v1").expect("index");
    fs::write(
        root.join(".gitignore"),
        "# comment\n!keep.tmp\n/\n/anchored.log\nnested/skip.txt\n*.tmp\nbuild/\n",
    )
    .expect("gitignore");
    fs::create_dir_all(root.join("target")).expect("target");
    fs::write(root.join("target/out.bin"), b"ignored").expect("target file");
    fs::create_dir_all(root.join(".ai")).expect(".ai");
    fs::write(root.join(".ai/memory.md"), b"ignored").expect("ai file");
    fs::create_dir_all(root.join("nested")).expect("nested");
    fs::write(root.join("nested/skip.txt"), b"ignored").expect("nested skip");
    fs::write(root.join("anchored.log"), b"ignored").expect("anchored");
    fs::write(root.join("scratch.tmp"), b"ignored").expect("tmp");
    fs::write(root.join("src.rs"), b"fn main() {}\n").expect("src.rs");

    let ev1 = get_repository_state_evidence(&root.to_string_lossy());
    assert_eq!(ev1.state, "available");
    assert!(ev1.diagnosis.is_empty());
    assert_eq!(ev1.repository_state_fingerprint.len(), 10);
    assert_eq!(
        get_repo_state_fingerprint(&root.to_string_lossy()),
        ev1.repository_state_fingerprint
    );

    // Editing an ignored file must not change the fingerprint; editing a tracked file must.
    fs::write(root.join("scratch.tmp"), b"still ignored longer").expect("edit tmp");
    assert_eq!(
        get_repo_state_fingerprint(&root.to_string_lossy()),
        ev1.repository_state_fingerprint
    );
    fs::write(root.join("src.rs"), b"fn main() { let x = 1; }\n").expect("edit src.rs");
    assert_ne!(
        get_repo_state_fingerprint(&root.to_string_lossy()),
        ev1.repository_state_fingerprint
    );

    // Symbolic ref chaining works cleanly.
    let dirs = resolve_git_dirs(&root.to_string_lossy()).expect("resolve dirs");
    assert_eq!(
        resolve_git_ref(&dirs, "refs/heads/alias"),
        Some(OID_A.to_owned())
    );

    // Missing / directory / file index hashing and gitignore edge cases.
    assert_eq!(hash_index_file(&root.join("no-such-index")), "no-index");
    assert_eq!(hash_index_file(root), "unreadable-index");
    assert_eq!(hash_index_file(&root.join(".git/index")).len(), 64);
    assert!(read_git_text(&root.join("missing")).is_none());
    assert!(read_git_text(root).is_none());

    let empty_ignore_dir = tempfile::tempdir().expect("empty ignore");
    fs::write(
        empty_ignore_dir.path().join(".gitignore"),
        "# only comments\n!neg\n",
    )
    .expect("empty gitignore");
    assert!(load_root_gitignore_set(empty_ignore_dir.path()).is_none());
}

#[test]
fn latest_work_time_and_linked_worktree_commondir() {
    let non_repo = tempfile::tempdir().expect("non repo");
    assert!(get_latest_work_time_utc(&non_repo.path().to_string_lossy()).is_none());

    let bare_dir = tempfile::tempdir().expect("bare");
    init_fake_git_repo(
        bare_dir.path(),
        "[core]\n  bare = true\n",
        "ref: refs/heads/main\n",
    );
    assert!(get_latest_work_time_utc(&bare_dir.path().to_string_lossy()).is_none());

    let repo_dir = tempfile::tempdir().expect("repo");
    let root = repo_dir.path();
    init_fake_git_repo(root, "", "ref: refs/heads/main\n");
    fs::write(root.join(".git/refs/heads/main"), format!("{OID_B}\n")).expect("main");
    fs::create_dir_all(root.join(".git/logs")).expect("logs");
    fs::write(
        root.join(".git/logs/HEAD"),
        format!(
            "{OID_ZERO} {OID_A} User <a@b.c> 1700000000 +0000\tcommit: first\n\
             {OID_A} {OID_B} User <a@b.c> 1700000100 +0000\tcommit: second\n"
        ),
    )
    .expect("reflog");
    let t = get_latest_work_time_utc(&root.to_string_lossy()).expect("latest time");
    assert!(t.timestamp() >= 1_700_000_100);

    // Without reflog, falls back to ref file mtime and then HEAD mtime.
    fs::remove_file(root.join(".git/logs/HEAD")).expect("rm reflog");
    assert!(get_latest_work_time_utc(&root.to_string_lossy()).is_some());
    fs::remove_file(root.join(".git/refs/heads/main")).expect("rm main");
    assert!(get_latest_work_time_utc(&root.to_string_lossy()).is_some());

    // Linked worktree with relative commondir.
    let wt_dir = tempfile::tempdir().expect("wt");
    let wt_git = root.join(".git/worktrees/wt1");
    fs::create_dir_all(&wt_git).expect("wt_git");
    fs::write(wt_git.join("commondir"), "../..\n").expect("commondir");
    fs::write(wt_git.join("HEAD"), format!("{OID_A}\n")).expect("wt HEAD");
    fs::write(
        wt_dir.path().join(".git"),
        format!("gitdir: {}\n", wt_git.display()),
    )
    .expect(".git file");
    let wt_dirs = resolve_git_dirs(&wt_dir.path().to_string_lossy()).expect("wt dirs");
    assert_eq!(
        wt_dirs.common_dir,
        resolve_git_dirs(&root.to_string_lossy())
            .expect("root dirs")
            .common_dir
    );
    assert_eq!(resolve_head_oid(&wt_dirs), Some(OID_A.to_owned()));

    // Empty commondir keeps git_dir as common_dir.
    fs::write(wt_git.join("commondir"), "   \n").expect("empty commondir");
    let wt_dirs_empty = resolve_git_dirs(&wt_dir.path().to_string_lossy()).expect("wt dirs empty");
    assert_eq!(wt_dirs_empty.common_dir, wt_dirs_empty.git_dir);
}
