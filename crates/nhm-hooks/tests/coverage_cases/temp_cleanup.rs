use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_core::hash::short_hash;
use nhm_core::paths::normalize_path;
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use serde_json::json;
use tempfile::tempdir;

use super::discovery::{get_candidate_size, get_cleanup_scan, test_candidate_name_token};
use super::git_state::get_git_candidate_state_table;
use super::{
    candidate_type_label, collect_rel_paths, execute, is_git_work_tree, match_reason,
    publish_baseline_atomic, rel_from_root, resolve_session_paths, review_reason,
};

struct StateCleanupGuard {
    project_key: String,
}

impl Drop for StateCleanupGuard {
    fn drop(&mut self) {
        if let Some(sd) = crate::common::hookmaker_state_dir()
            && let Ok(rd) = fs::read_dir(&sd)
        {
            for entry in rd.flatten() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if name.starts_with("TestTempCleanup-") && name.contains(&self.project_key) {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    }
}

fn init_git(root: &Path) {
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
    };
    git(&["init"]);
    fs::write(root.join(".gitignore"), ".pytest_cache/\nignored_dir/\n").unwrap();
    fs::write(root.join("tracked.pyc"), b"pyc").unwrap();
    fs::write(root.join("staged.pyc"), b"pyc").unwrap();
    git(&["add", ".gitignore", "tracked.pyc"]);
    git(&[
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-m",
        "seed",
    ]);
    git(&["add", "staged.pyc"]);
}

#[test]
fn discovery_token_validation_scan_kinds_limits_and_sizing() {
    assert!(test_candidate_name_token(".custom-cache"));
    assert!(!test_candidate_name_token(""));
    assert!(!test_candidate_name_token("a/b"));
    assert!(!test_candidate_name_token(r"a\b"));
    assert!(!test_candidate_name_token("..hidden"));
    assert!(!test_candidate_name_token("C:temp"));
    assert!(!test_candidate_name_token("%TEMP%"));
    assert!(!test_candidate_name_token("$TMP"));
    assert!(!test_candidate_name_token(&"x".repeat(65)));

    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir_all(root.join(".pytest_cache")).unwrap();
    fs::write(root.join(".pytest_cache/data.bin"), b"12345").unwrap();
    fs::create_dir_all(root.join("__pycache__")).unwrap();
    fs::create_dir_all(root.join("coverage")).unwrap();
    fs::create_dir_all(root.join(".git")).unwrap();
    fs::create_dir_all(root.join("extra-tmp")).unwrap();
    fs::create_dir_all(root.join("extra-rev")).unwrap();
    fs::create_dir_all(root.join("sub/deep")).unwrap();
    fs::write(root.join("mod.pyc"), b"abc").unwrap();
    fs::write(root.join("coverage.xml"), b"<cov/>").unwrap();
    fs::write(root.join("keep.txt"), b"hello").unwrap();

    let scan = get_cleanup_scan(root, &["extra-tmp".into()], &["extra-rev".into()], 500, 1);
    let names: Vec<&str> = scan.candidates.iter().map(|c| c.name.as_str()).collect();
    assert!(names.contains(&".pytest_cache"));
    assert!(names.contains(&"__pycache__"));
    assert!(names.contains(&"coverage"));
    assert!(names.contains(&"extra-tmp"));
    assert!(names.contains(&"extra-rev"));
    assert!(names.contains(&"mod.pyc"));
    assert!(names.contains(&"coverage.xml"));
    assert!(!names.contains(&".git"));
    assert!(scan.partial_causes.contains("max-scan-depth-reached"));

    let limited = get_cleanup_scan(root, &[], &[], 2, 5);
    assert!(limited.partial_causes.contains("max-scan-entries-reached"));

    let missing_scan = get_cleanup_scan(&root.join("no-such-dir"), &[], &[], 50, 4);
    assert!(missing_scan.partial_causes.contains("directory-unreadable"));

    let link_sz = get_candidate_size(&root.join("keep.txt"), false, true);
    assert_eq!(link_sz.bytes, -1);
    assert!(link_sz.ok);
    let file_sz = get_candidate_size(&root.join("keep.txt"), false, false);
    assert_eq!(file_sz.bytes, 5);
    assert!(file_sz.ok);
    let miss_sz = get_candidate_size(&root.join("missing.txt"), false, false);
    assert!(!miss_sz.ok);
    let dir_sz = get_candidate_size(&root.join(".pytest_cache"), true, false);
    assert_eq!(dir_sz.bytes, 5);
    assert!(dir_sz.ok);
    let miss_dir = get_candidate_size(&root.join("missing-dir"), true, false);
    assert!(!miss_dir.ok);
}

#[test]
fn git_state_classifies_tracked_staged_ignored_and_untracked_candidates() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    init_git(root);
    fs::create_dir_all(root.join(".pytest_cache")).unwrap();
    fs::write(root.join(".pytest_cache/v"), b"1").unwrap();
    fs::write(root.join("new.pyc"), b"2").unwrap();
    let root_str = root.to_string_lossy().into_owned();
    assert!(is_git_work_tree(&root_str));

    let rels = vec![
        "tracked.pyc".to_owned(),
        "staged.pyc".to_owned(),
        ".pytest_cache".to_owned(),
        "new.pyc".to_owned(),
    ];
    let unknown = get_git_candidate_state_table(&root_str, &rels, false);
    assert!(unknown.values().all(|v| v == "unknown"));
    assert!(get_git_candidate_state_table(&root_str, &[], true).is_empty());

    let table = get_git_candidate_state_table(&root_str, &rels, true);
    assert_eq!(table["tracked.pyc"], "tracked");
    assert_eq!(table["staged.pyc"], "staged");
    assert_eq!(table[".pytest_cache"], "ignored");
    assert_eq!(table["new.pyc"], "untracked");
}

#[test]
fn temp_cleanup_helpers_and_lifecycle_sessionstart_review_and_residue_advisory() {
    assert_eq!(candidate_type_label("cache-dir"), "test-cache-dir");
    assert_eq!(
        candidate_type_label("task-created-dir"),
        "task-created-cache-dir"
    );
    assert_eq!(candidate_type_label("review-dir"), "review-artifact-dir");
    assert_eq!(
        candidate_type_label("task-created-file"),
        "task-created-bytecode-file"
    );
    assert_eq!(candidate_type_label("review-file"), "review-artifact-file");
    assert_eq!(candidate_type_label("other"), "unrecognized");

    assert_eq!(match_reason("cache-dir"), "test cache/temp");
    assert_eq!(match_reason("task-created-dir"), "task-created bytecode");
    assert_eq!(match_reason("review-dir"), "diagnostic/review dir");
    assert_eq!(match_reason("task-created-file"), "compiled bytecode");
    assert_eq!(match_reason("review-file"), "coverage/report");
    assert_eq!(match_reason("other"), "unrecognized");

    for cls in [
        "likely-disposable",
        "review-or-diagnostic",
        "protected",
        "ambiguous",
        "unknown-git-state",
        "partial-or-unreadable",
        "other",
    ] {
        assert!(!review_reason(cls).is_empty());
    }

    let tmp = tempdir().unwrap();
    let state = tmp.path().join("state");
    fs::create_dir(&state).unwrap();
    let (legacy_b, legacy_s) = resolve_session_paths(&state, "pk", "");
    assert!(legacy_b.ends_with("TestTempCleanup-baseline-pk.json"));
    assert!(legacy_s.ends_with("TestTempCleanup-state-pk.json"));
    publish_baseline_atomic(&json!({"sessionId":"sess-l"}), &legacy_b).unwrap();
    let (matched_b, _) = resolve_session_paths(&state, "pk", "sess-l");
    assert_eq!(matched_b, legacy_b);
    let (scoped_b, _) = resolve_session_paths(&state, "pk", "sess-other");
    assert_ne!(scoped_b, legacy_b);

    let repo = tmp.path().join("repo");
    fs::create_dir(&repo).unwrap();
    init_git(&repo);
    let root = normalize_path(&repo.to_string_lossy());
    let _guard = StateCleanupGuard {
        project_key: short_hash(&root.to_lowercase()),
    };

    assert!(rel_from_root(&format!("{root}/sub/a.pyc"), &root).ends_with("a.pyc"));
    assert!(collect_rel_paths(&[], &root).is_empty());

    // Ignored event / missing cwd.
    let bad_ev = HookInput {
        hook_event_name: Some("PreToolUse".into()),
        cwd: Some(root.clone()),
        ..Default::default()
    };
    assert_eq!(
        execute(&bad_ev, Some(ClientId::Claude)).kind,
        HookResultKind::Silent
    );
    let bad_cwd = HookInput {
        hook_event_name: Some("SessionStart".into()),
        cwd: Some(tmp.path().join("missing").to_string_lossy().into_owned()),
        ..Default::default()
    };
    assert_eq!(
        execute(&bad_cwd, Some(ClientId::Claude)).kind,
        HookResultKind::Silent
    );

    let sess = "cov-cleanup-sess";
    let start_in = HookInput {
        hook_event_name: Some("SessionStart".into()),
        cwd: Some(root.clone()),
        session_id: Some(sess.into()),
        ..Default::default()
    };
    assert_eq!(
        execute(&start_in, Some(ClientId::Claude)).kind,
        HookResultKind::Silent
    );
    // Repeated SessionStart exits early.
    assert_eq!(
        execute(&start_in, Some(ClientId::Claude)).kind,
        HookResultKind::Silent
    );

    // Clean Stop before creating any new cache.
    let stop_in = HookInput {
        hook_event_name: Some("Stop".into()),
        cwd: Some(root.clone()),
        session_id: Some(sess.into()),
        ..Default::default()
    };
    assert_eq!(
        execute(&stop_in, Some(ClientId::Claude)).kind,
        HookResultKind::Silent
    );

    // Create disposable cache + review file + task-created file during session.
    fs::create_dir_all(repo.join(".pytest_cache")).unwrap();
    fs::write(repo.join(".pytest_cache/x"), b"1").unwrap();
    fs::write(repo.join("coverage.xml"), b"<c/>").unwrap();
    fs::write(repo.join("temp.pyc"), b"pyc").unwrap();

    let first_stop = execute(&stop_in, Some(ClientId::Claude));
    assert_eq!(first_stop.kind, HookResultKind::Advisory);
    assert!(first_stop.message.contains("review required"));
    assert!(first_stop.message.contains(".pytest_cache"));
    assert!(first_stop.message.contains("coverage.xml"));
    assert!(first_stop.message.contains("temp.pyc"));

    nhm_protocol::client::deliver_hook_result(&first_stop, Some(&stop_in), |_| Ok(())).unwrap();
    // Second Stop confirms residue and remains advisory.
    let second_stop = execute(&stop_in, Some(ClientId::Claude));
    assert_eq!(second_stop.kind, HookResultKind::Advisory);
    assert!(second_stop.message.contains("prior residue still present"));
}
