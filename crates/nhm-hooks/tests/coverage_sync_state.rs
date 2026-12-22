use std::{fs, path::Path, process::Command};

use nhm_hooks::{
    cross_project_sync::{
        route_state::{
            convert_file_records_to_map, convert_to_normalized_state, get_content_snapshot,
            get_matching_routes, get_quick_snapshot, get_review_fingerprint, get_scan_setting,
            get_state_paths, new_review_page, set_applied_snapshot, test_sync_route_current,
        },
        sync_paths::EligibleFile,
    },
    git_sync_check::extras::{
        format_branch_disposition_instruction, get_branch_disposition,
        get_commit_identity_reminder, get_commit_identity_report, get_git_workflow_reminder,
    },
};
use nhm_protocol::client::HookInput;
use serde_json::{Value, json};
use tempfile::tempdir;

fn git(root: &Path, args: &[&str]) {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn commit(root: &Path, message: &str) {
    git(
        root,
        &[
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=.git/no-hooks",
            "commit",
            "--allow-empty",
            "-m",
            message,
        ],
    );
}

fn repo_fixture(root: &Path) {
    git(root, &["init", "-b", "main"]);
    git(root, &["config", "user.name", "Fixture"]);
    git(root, &["config", "user.email", "fixture@example.invalid"]);
    commit(root, "first");
}

#[test]
fn branch_report_distinguishes_ancestry_and_partial_observations_without_writing() {
    let root = tempdir().unwrap();
    let path = root.path().to_str().unwrap();
    let empty = get_branch_disposition(path, "", false);
    assert!(empty.base.is_empty());
    assert!(empty.partial[0].contains("base UNKNOWN"));

    repo_fixture(root.path());
    git(root.path(), &["branch", "carried"]);
    git(root.path(), &["switch", "-c", "unique"]);
    commit(root.path(), "only here");
    git(root.path(), &["switch", "--detach"]);
    let disposition = get_branch_disposition(path, "", false);
    assert_eq!(disposition.base, "main");
    assert_eq!(disposition.merged, ["carried"]);
    assert_eq!(disposition.unique, ["unique"]);
    assert!(disposition.partial.iter().any(|s| s.contains("no remote")));
    assert!(disposition.partial.iter().any(|s| s.contains("detached")));
    let message = format_branch_disposition_instruction(&disposition);
    assert!(message.contains("merged into main (confirm before delete): carried"));
    assert!(message.contains("commits absent from main"));
    assert!(message.contains("unique"));
    git(root.path(), &["show-ref", "--verify", "refs/heads/unique"]);
    git(root.path(), &["show-ref", "--verify", "refs/heads/carried"]);
}

#[test]
fn push_advice_uses_tracked_changes_and_identity_report_hides_addresses() {
    let root = tempdir().unwrap();
    let path = root.path().to_str().unwrap();
    repo_fixture(root.path());
    let file = root.path().join("tracked.txt");
    fs::write(&file, "first").unwrap();
    git(root.path(), &["add", "tracked.txt"]);
    commit(root.path(), "tracked");
    let reminder = |cmd| {
        let input =
            HookInput::from_value(json!({"cwd":path, "tool_input":{"command":cmd}})).unwrap();
        get_git_workflow_reminder(&input)
    };
    fs::write(root.path().join("scratch.txt"), "untracked").unwrap();
    let clean_push = reminder("git push");
    assert!(
        clean_push.contains("Snyk") && clean_push.contains("Semgrep"),
        "{clean_push}"
    );
    assert!(!clean_push.contains("uncommitted change"), "{clean_push}");
    fs::write(file, "second").unwrap();
    assert!(reminder("git status && git push").contains("1 uncommitted change"));
    assert!(reminder("git switch -c fixture").contains("advisory default branch"));
    assert!(reminder("gh pr create").contains("side branch/worktree/PR"));
    assert!(reminder("git diff").is_empty());
    let report = get_commit_identity_report(path, "");
    assert!(report.log_ok);
    assert!(!report.effective_ok);
    assert_eq!(report.scanned, 2);
    assert_eq!(report.other_commits, 2);
    let known = get_commit_identity_reminder(&report, "history");
    assert!(known.contains("2 commit(s)"));
    assert!(!known.contains("fixture@example.invalid"));
    let unknown = get_commit_identity_report(root.path().join("not-a-repo").to_str().unwrap(), "");
    assert!(get_commit_identity_reminder(&unknown, "session").contains("count UNKNOWN"));
}

fn routes(source: &Path, destination: &Path) -> Value {
    json!({
        "defaults":{"events":["SessionStart"],"reviewFileLimit":11,"reviewInstructions":["default"]},
        "profiles":[
          {"id":"disabled","enabled":false,"routes":[]},
          {"id":"profile","reviewFileLimit":"7","routes":[
            {"id":"disabled","enabled":false,"source":{"root":source},"destination":{"root":destination}},
            {"id":"notes","source":{"root":source,"directory":"records"},"destination":{"root":destination},
             "reviewInstructions":["Preserve summary", "Exclude personal details"]}
          ]}
        ]
    })
}

#[test]
fn route_matching_honors_scope_events_inheritance_and_current_configuration() {
    let dir = tempdir().unwrap();
    let source = dir.path().join("source");
    let destination = dir.path().join("destination");
    let own = destination.join("child");
    let sibling = dir.path().join("destination-other");
    for path in [&source, &own, &sibling] {
        fs::create_dir_all(path).unwrap();
    }
    let mut config = routes(&source, &destination);
    let lookup = |cfg: &Value, working: &Path, event: &str, profile: &str, route: &str| {
        get_matching_routes(cfg, working.to_str().unwrap(), event, profile, route)
    };
    assert!(lookup(&config, &own, "SessionStart", "PROFILE", "notes").is_empty());
    let found = lookup(&config, &own, "SessionStart", "profile", "notes");
    assert_eq!(found.len(), 1);
    let ctx = &found[0];
    assert!(ctx.source_directory.ends_with("records"));
    assert_eq!(get_scan_setting(ctx, "reviewFileLimit", 3), 7);
    assert_eq!(get_scan_setting(ctx, "missing", 3), 3);
    assert!(lookup(&config, &own, "Stop", "", "").is_empty());
    assert!(lookup(&config, &sibling, "SessionStart", "", "").is_empty());
    assert!(lookup(&config, &own, "SessionStart", "", "disabled").is_empty());
    let path = dir.path().join("sync.json");
    assert!(!test_sync_route_current(&path, ctx));
    fs::write(&path, config.to_string()).unwrap();
    assert!(test_sync_route_current(&path, ctx));
    fs::write(&path, format!("\u{feff}{}", config)).unwrap();
    assert!(test_sync_route_current(&path, ctx));
    let mut inherited = config.clone();
    inherited["defaults"]["excludePatterns"] = json!(["private/*"]);
    fs::write(&path, inherited.to_string()).unwrap();
    assert!(!test_sync_route_current(&path, ctx));
    config["profiles"][1]["routes"][1]["reviewFileLimit"] = json!(-2);
    fs::write(&path, config.to_string()).unwrap();
    assert!(!test_sync_route_current(&path, ctx));
    let changed = lookup(&config, &own, "SessionStart", "", "");
    assert_eq!(get_scan_setting(&changed[0], "reviewFileLimit", 3), 3);
}

#[test]
fn sync_snapshot_tracks_real_content_separately_from_metadata() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("project.md");
    let fixture = EligibleFile {
        path: "project.md".into(),
        full_path: file.to_string_lossy().into_owned(),
        source_root: dir.path().to_string_lossy().into_owned(),
        length: 5,
        last_write_ticks: 44,
    };
    fs::write(&file, "first").unwrap();
    let original = get_content_snapshot(std::slice::from_ref(&fixture));
    assert_eq!(original.files.len(), 1);
    assert_eq!(original.files[0].sha256.len(), 64);
    let quick = get_quick_snapshot(std::slice::from_ref(&fixture));
    fs::write(&file, "other").unwrap();
    let changed = get_content_snapshot(std::slice::from_ref(&fixture));
    assert_ne!(original.fingerprint, changed.fingerprint);
    assert_eq!(get_quick_snapshot(std::slice::from_ref(&fixture)), quick);
    let touched = EligibleFile {
        last_write_ticks: 45,
        ..fixture.clone()
    };
    assert_ne!(get_quick_snapshot(std::slice::from_ref(&touched)), quick);
    assert_eq!(
        get_content_snapshot(std::slice::from_ref(&touched)).fingerprint,
        changed.fingerprint
    );
    fs::remove_file(file).unwrap();
    let incomplete = get_content_snapshot(&[fixture]);
    assert!(incomplete.files.is_empty());
    assert!(!incomplete.complete);
}

#[test]
fn sync_review_pages_bind_to_source_and_selected_paths_and_clear_on_apply() {
    let dir = tempdir().unwrap();
    let source = dir.path().join("source");
    let destination = dir.path().join("destination");
    fs::create_dir(&source).unwrap();
    fs::create_dir(&destination).unwrap();
    let config = routes(&source, &destination);
    let found = get_matching_routes(
        &config,
        destination.to_str().unwrap(),
        "SessionStart",
        "",
        "",
    );
    let ctx = &found[0];
    let snapshot = get_content_snapshot(&[]);
    let candidates = vec!["a.md".into(), "b.md".into()];
    assert!(new_review_page("hook", "sync.json", ctx, &snapshot, &candidates, 50, 2).is_none());
    let page = new_review_page("hook", "sync.json", ctx, &snapshot, &candidates, 8000, 1).unwrap();
    assert_eq!(page.paths, ["a.md"]);
    assert_eq!(
        page.fingerprint,
        get_review_fingerprint(&snapshot.fingerprint, &page.paths)
    );
    assert_ne!(
        page.fingerprint,
        get_review_fingerprint(&snapshot.fingerprint, &candidates)
    );
    assert!(page.message.contains(&page.fingerprint));
    assert!(page.message.contains("Preserve summary"));
    assert!(!page.message.contains("b.md"));

    let invalid = convert_to_normalized_state(
        Some(&json!({"profileId":5,"pending":{"kind":"old"}})),
        "profile",
        "notes",
        &ctx.source_root,
    );
    assert_eq!(invalid.profile_id, "profile");
    assert!(invalid.pending.is_none());
    let receipt = json!({
        "version":1,"lastNotifiedSessionId":"prior","lastNotifiedAtUtc":"previous",
        "lastAppliedFiles":[{"path":"old.md"},{"missingKey":5}],
        "pending":{"kind":"source-review-v1","pagePaths":["a.md",5],"reviewFingerprint":page.fingerprint}
    });
    let mut state =
        convert_to_normalized_state(Some(&receipt), "profile", "notes", &ctx.source_root);
    assert_eq!(state.version, 3);
    assert_eq!(state.pending.as_ref().unwrap().page_paths, ["a.md"]);
    assert_eq!(
        convert_file_records_to_map(&state.last_applied_files).len(),
        1
    );
    let applied = vec![json!({"path":"a.md"})];
    set_applied_snapshot(&mut state, "quick", &snapshot.fingerprint, applied.clone());
    assert!(state.pending.is_none());
    assert!(state.last_notified_session_id.is_empty() && state.last_notified_at_utc.is_empty());
    assert_eq!(state.last_applied_content_fingerprint, snapshot.fingerprint);
    assert_eq!(state.last_applied_files, applied);
    let (versioned, legacy) = get_state_paths(
        &ctx.destination_directory,
        "profile",
        "notes",
        &ctx.source_root,
    );
    assert!(versioned.ends_with(".v3.json"));
    assert!(legacy.ends_with(".json"));
    assert_ne!(versioned, legacy);
}
