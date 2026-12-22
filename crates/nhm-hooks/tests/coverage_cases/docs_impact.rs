use std::{collections::HashMap, fs, path::Path};

use tempfile::tempdir;

use super::{ChangedEntry, GitDirs, HookSettings, get_impact_fingerprint, get_real_impact_files};
use nhm_protocol::client::HookInput;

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

#[test]
fn git_publish_command_parser_tracks_directory_overrides_arrays_and_tags() {
    use super::get_git_publish_commands;
    use serde_json::json;

    let dir = tempdir().unwrap();
    let base = dir.path().to_str().unwrap();

    // Missing tool_input returns empty.
    assert!(get_git_publish_commands(&HookInput::default(), base).is_empty());

    // Array form with -c, --git-dir, and trailing semicolon + git tag create.
    let arr_in = HookInput::from_value(json!({
        "tool_input": {
            "command": ["git", "-c", "a=b", "-C", "sub", "push", "origin", "main;"]
        }
    }))
    .unwrap();
    let arr_cmds = get_git_publish_commands(&arr_in, base);
    assert_eq!(arr_cmds.len(), 1);
    assert_eq!(arr_cmds[0].kind, "push");
    assert!(arr_cmds[0].directory.ends_with("sub"));

    // String form with absolute -C, tag creation vs tag list, and non-git segments.
    let abs = dir.path().join("other");
    let str_in = HookInput::from_value(json!({
        "tool_input": {
            "cmd": format!("echo hi; git -C \"{}\" tag v1.2.3; git tag -l; git -C", abs.display())
        }
    }))
    .unwrap();
    let str_cmds = get_git_publish_commands(&str_in, base);
    assert_eq!(str_cmds.len(), 1);
    assert_eq!(str_cmds[0].kind, "tag");
    assert_eq!(str_cmds[0].directory, abs.to_string_lossy());

    // Non-string/non-array command ignored.
    let num_in = HookInput::from_value(json!({"tool_input": {"command": 42}})).unwrap();
    assert!(get_git_publish_commands(&num_in, base).is_empty());
}

#[test]
fn review_request_and_comment_prefixes_cover_empty_docs_and_extra_include() {
    use super::{comment_prefix_for_ext, get_review_request_lines};

    assert_eq!(comment_prefix_for_ext(".py"), Some("#"));
    assert_eq!(comment_prefix_for_ext(".rs"), Some("//"));
    assert_eq!(comment_prefix_for_ext(".toml"), None);

    let dir = tempdir().unwrap();
    let dirs = git_dirs(dir.path());
    let settings = HookSettings::from_env(&HashMap::from([(
        "EXTRA_INCLUDE_PATTERNS".into(),
        "vendor/keep.rs".into(),
    )]));
    let impact = get_real_impact_files(
        &dirs,
        &[ChangedEntry {
            status: "A".into(),
            path: "vendor/keep.rs".into(),
        }],
        "base",
        None,
        &settings,
    );
    assert_eq!(impact, ["vendor/keep.rs"]);

    let lines = get_review_request_lines(
        &dirs,
        dir.path().to_str().unwrap(),
        &impact,
        "fp1",
        &settings,
    );
    let joined = lines.join("\n");
    assert!(
        joined.contains("No tracked .md/.txt docs to review."),
        "{joined}"
    );
    assert!(joined.contains("fp1"), "{joined}");
    assert!(settings.is_hard_excluded("secrets.md"));
    assert!(settings.is_hard_excluded("node_modules/pkg/index.js"));
    assert!(!settings.is_hard_excluded("src/app.rs"));
}

#[test]
fn ci_green_head_requires_repo_clean_impact_files_and_valid_provenance() {
    use super::get_ci_green_head;
    use nhm_core::hash::short_hash;
    use std::process::Command;

    let dir = tempdir().unwrap();
    let state = tempdir().unwrap();
    let root = dir.path();
    let run_git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(root)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", root.join("unused-cfg"))
            .args([
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}");
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    run_git(&["init", "-b", "main", "--object-format=sha1"]);
    fs::write(root.join("app.rs"), "fn main() {}\n").unwrap();
    run_git(&["add", "app.rs"]);
    run_git(&["commit", "-m", "init"]);
    let head = run_git(&["rev-parse", "HEAD"]);
    let dirs = super::super::git_ro::resolve_git_dirs(root).unwrap();
    let root_str = root.to_str().unwrap();

    // No GitHub remote -> empty.
    assert!(
        get_ci_green_head(
            &dirs,
            root_str,
            &[root_str],
            &["app.rs".into()],
            state.path()
        )
        .is_empty()
    );

    run_git(&[
        "remote",
        "add",
        "origin",
        "https://github.com/owner/repo.git",
    ]);
    let prov_path = state.path().join(format!(
        "CiStatusCheck-{}.txt",
        short_hash(&format!("{}|owner/repo", root_str.to_ascii_lowercase()))
    ));
    let now = nhm_core::clock::Utc::now();
    let observed = (now - nhm_core::clock::Duration::from_secs(10)).to_rfc3339();
    let completed = (now - nhm_core::clock::Duration::from_secs(20)).to_rfc3339();
    let fp = "c".repeat(64);
    let proof_json = serde_json::json!({
        "schema": 1,
        "repository": "owner/repo",
        "sha": head,
        "outcome": "ci-green",
        "workloadFingerprint": fp,
        "sourceFingerprint": fp,
        "observedUtc": observed,
        "completedUtc": completed,
        "runs": [{
            "id": "101",
            "attempt": "1",
            "workflowId": "202",
            "path": ".github/workflows/ci.yml",
            "event": "push",
            "branch": "main",
            "completedUtc": completed,
        }]
    })
    .to_string();
    fs::write(
        &prov_path,
        format!("{head}\nverified\n{observed}\nci-green\n{proof_json}\n"),
    )
    .unwrap();
    // Clean tree + duplicate root key checked once.
    let got = get_ci_green_head(
        &dirs,
        root_str,
        &[root_str, root_str, ""],
        &["app.rs".into()],
        state.path(),
    );
    assert_eq!(got, head);

    // Dirty impact file always returns empty.
    fs::write(root.join("app.rs"), "fn main() { let _ = 1; }\n").unwrap();
    assert!(
        get_ci_green_head(
            &dirs,
            root_str,
            &[root_str],
            &["app.rs".into()],
            state.path()
        )
        .is_empty()
    );
}
