use std::fs;

use tempfile::TempDir;

use super::{
    filter_match, glob_to_regex, parse_push_filter, strip_comment,
    test_no_workflow_for_changed_paths,
};
use crate::ci_status_check::api::CiRuntimeCtx;
use nhm_protocol::client::HookInput;

const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const PREV: &str = "1111111111111111111111111111111111111111";

fn make_ctx(dir: &TempDir) -> CiRuntimeCtx {
    let input = HookInput::default();
    CiRuntimeCtx::new(
        30,
        "",
        &dir.path().to_string_lossy(),
        "Acme/Fixture",
        &input,
    )
}

#[test]
fn glob_filter_comment_and_push_filter_parsers() {
    assert_eq!(glob_to_regex("docs/**/*.md"), r"^docs/(?:.*/)?[^/]*\.md$");
    assert_eq!(glob_to_regex("src/**"), "^src/.*$");
    assert_eq!(strip_comment("main # comment"), "main");

    let pats = vec!["docs/**".to_owned(), "!docs/keep.md".to_owned()];
    assert!(filter_match("docs/a/b.md", &pats));
    assert!(!filter_match("docs/keep.md", &pats));
    assert!(!filter_match("src/lib.rs", &pats));

    let inline = parse_push_filter("on: [push, workflow_dispatch]\n").unwrap();
    assert!(inline.paths.is_empty());
    assert!(parse_push_filter("on: { push: {} }\n").is_none());
    assert!(parse_push_filter("on: [pull_request]\n").is_none());

    let block = "on:\n  push:\n    branches: [main]\n    paths-ignore:\n      - 'docs/**'\n";
    let pf = parse_push_filter(block).unwrap();
    assert_eq!(pf.branches, vec!["main"]);
    assert_eq!(pf.paths_ignore, vec!["docs/**"]);
}

#[test]
fn no_workflow_for_changed_paths_handles_exclusions_and_rejects_bad_globs() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().to_string_lossy().into_owned();
    let mut c = make_ctx(&dir);
    assert!(!test_no_workflow_for_changed_paths(
        &mut c, &root, "main", "", SHA
    ));

    let wf_dir = dir.path().join(".github").join("workflows");
    fs::create_dir_all(&wf_dir).unwrap();
    fs::write(
        wf_dir.join("ci.yml"),
        "on:\n  push:\n    paths:\n      - 'src/**'\njobs:\n  t:\n    runs-on: ubuntu-24.04\n",
    )
    .unwrap();
    c.git_cache.insert(
        format!(
            "{root}|{}",
            ["rev-parse", "--verify", "--quiet", "origin/main@{1}"].join("\x1f")
        ),
        vec![PREV.to_owned()],
    );
    c.git_cache.insert(
        format!(
            "{root}|{}",
            [
                "-c",
                "core.quotePath=false",
                "diff",
                "--name-only",
                "--no-renames",
                PREV,
                SHA
            ]
            .join("\x1f")
        ),
        vec!["README.md".to_owned()],
    );
    assert!(test_no_workflow_for_changed_paths(
        &mut c,
        &root,
        "main",
        "origin/main",
        SHA
    ));

    fs::write(
        wf_dir.join("ci.yml"),
        "on:\n  push:\n    paths:\n      - 'src/[ab].rs'\njobs:\n  t:\n    runs-on: ubuntu-24.04\n",
    )
    .unwrap();
    assert!(!test_no_workflow_for_changed_paths(
        &mut c,
        &root,
        "main",
        "origin/main",
        SHA
    ));
}
