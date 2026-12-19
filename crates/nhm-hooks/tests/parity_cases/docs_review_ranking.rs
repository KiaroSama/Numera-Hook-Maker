use std::{collections::HashMap, fs, process::Command};

use tempfile::tempdir;

use super::{super::git_ro::resolve_git_dirs, HookSettings, get_review_request_lines};

#[test]
fn docs_review_ranks_nearby_tracked_guides_even_when_impact_directory_case_differs() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("guides")).unwrap();
    for path in ["a-notes.md", "guides/ideas.md", "z-other.md"] {
        fs::write(root.join(path), "# Example\n").unwrap();
    }
    for args in [
        &["init", "--quiet"][..],
        &["add", "--", "a-notes.md", "guides/ideas.md", "z-other.md"][..],
    ] {
        let output = Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    let dirs = resolve_git_dirs(root).unwrap();
    let settings = HookSettings::from_env(&HashMap::from([("MAX_FINDINGS".into(), "1".into())]));
    for (impact, expected) in [
        ("guides/module.rs", "guides/ideas.md"),
        ("GUIDES/module.rs", "guides/ideas.md"),
        ("utilities/module.rs", "a-notes.md"),
    ] {
        let lines = get_review_request_lines(
            &dirs,
            root.to_str().unwrap(),
            &[impact.to_owned()],
            "fixture",
            &settings,
        );
        assert_eq!(
            lines[1],
            format!("Ranked tracked-doc candidates: {expected}."),
            "{impact}"
        );
    }
}
