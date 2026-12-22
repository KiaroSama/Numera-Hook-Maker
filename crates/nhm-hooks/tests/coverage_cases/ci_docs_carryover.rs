use std::fs;

use nhm_core::clock::Utc;
use serde_json::json;
use tempfile::TempDir;

use super::{
    get_ci_carryover_destination, get_docs_only_carryover, get_verified_green_base,
    test_commit_has_skip_marker, test_docs_cargo_lock_data, test_docs_have_semantic_consumers,
    test_documentation_only_path, test_no_required_status_checks,
};
use crate::ci_status_check::api::CiRuntimeCtx;
use nhm_protocol::client::HookInput;

const REPO: &str = "Acme/Fixture";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const PARENT: &str = "1111111111111111111111111111111111111111";

fn make_ctx(dir: &TempDir) -> CiRuntimeCtx {
    let input = HookInput::from_value(json!({"session_id": "sess-doc"})).unwrap();
    let state = dir.path().join("state");
    fs::create_dir_all(&state).unwrap();
    let c = CiRuntimeCtx::new(30, &state.to_string_lossy(), "repo", REPO, &input);
    let auth_path = state.join(format!("CiStatusCheck-Auth-{}.json", c.auth_project_key));
    fs::write(
        auth_path,
        json!({"schema": 1, "sessionId": "sess-doc", "ok": true, "checkedUtc": Utc::now().to_rfc3339()})
            .to_string(),
    )
    .unwrap();
    c
}

fn cache_git(c: &mut CiRuntimeCtx, args: &[&str], lines: &[&str]) {
    c.git_cache.insert(
        format!("repo|{}", args.join("\x1f")),
        lines.iter().map(|s| (*s).to_owned()).collect(),
    );
}

#[test]
fn skip_markers_doc_paths_and_verified_base_parser() {
    for msg in [
        "docs [skip ci]",
        "docs [ci skip]",
        "docs [no ci]",
        "docs [skip actions]",
        "docs [actions skip]",
        "docs\n\nSkip-Checks: true\n",
    ] {
        assert!(test_commit_has_skip_marker(msg), "{msg}");
    }
    assert!(!test_commit_has_skip_marker("regular commit"));

    for doc in [
        "README.md",
        "docs/notes.txt",
        "CHANGELOG-v2.txt",
        "sub/notice.txt",
    ] {
        assert!(test_documentation_only_path(doc), "{doc}");
    }
    for non_doc in [
        ".github/a.md",
        "tests/a.md",
        "fixtures/a.md",
        "a.example.md",
        "notes.txt",
        "a.rs",
    ] {
        assert!(!test_documentation_only_path(non_doc), "{non_doc}");
    }

    let dir = TempDir::new().unwrap();
    let state_path = dir.path().join("state.txt");
    assert!(get_verified_green_base(&state_path).is_empty());
    fs::write(&state_path, "invalid\n").unwrap();
    assert!(get_verified_green_base(&state_path).is_empty());
}

#[test]
fn cargo_lock_validator_covers_inline_arrays_checksums_and_edge_errors() {
    let lines = |s: &str| -> Vec<String> { s.lines().map(str::to_owned).collect() };
    let valid = r#"version = 3
# comment
[[package]]
name = "demo_app"
version = "1.2.3-alpha.1"
checksum = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
dependencies = ["foo", "bar"]
"#;
    assert!(test_docs_cargo_lock_data("path/Cargo.lock", &lines(valid)));

    for bad in [
        "[[package]]\nname = \"a\"\nversion = \"1.0.0\"\n",
        "version = 4\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nchecksum = \"short\"\n",
        "version = 4\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nunknown = \"x\"\n",
        "version = 4\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\ndependencies = [bad]\n",
        "version = 4\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\ndependencies = [\n\"x\"\n\"y\"\n]\n",
        "version = 4\n[[package]]\nname = \"a\"\n",
    ] {
        assert!(
            !test_docs_cargo_lock_data("Cargo.lock", &lines(bad)),
            "{bad}"
        );
    }
}

#[test]
fn carryover_destination_and_required_status_checks_enforce_exact_binding() {
    let dir = TempDir::new().unwrap();
    let ref_args = [
        "for-each-ref",
        "--format=%(refname:short)|%(upstream:remotename)|%(upstream:remoteref)|%(upstream:short)|%(objectname)",
        "refs/heads/main",
    ];
    let mut c = make_ctx(&dir);
    cache_git(
        &mut c,
        &ref_args,
        &[&format!("main|origin|refs/heads/main|origin/main|{SHA}")],
    );
    cache_git(
        &mut c,
        &["remote", "get-url", "origin"],
        &["https://github.com/Acme/Fixture.git"],
    );
    assert_eq!(
        get_ci_carryover_destination(&mut c, "repo", REPO, SHA, "main"),
        "main"
    );

    let mut bad_url = make_ctx(&dir);
    cache_git(
        &mut bad_url,
        &ref_args,
        &[&format!("main|origin|refs/heads/main|origin/main|{SHA}")],
    );
    cache_git(
        &mut bad_url,
        &["remote", "get-url", "origin"],
        &["https://github.com/Other/Repo.git"],
    );
    assert!(get_ci_carryover_destination(&mut bad_url, "repo", REPO, SHA, "main").is_empty());

    let branch_ep = format!("repos/{REPO}/branches/main");
    let rules_ep = format!("repos/{REPO}/rules/branches/main?per_page=100");
    let mut unprotected = make_ctx(&dir);
    unprotected.api_cache.insert(
        branch_ep.clone(),
        json!({"name": "main", "protected": false}),
    );
    unprotected.api_cache.insert(rules_ep.clone(), json!([]));
    assert!(test_no_required_status_checks(
        &mut unprotected,
        REPO,
        "main"
    ));

    let mut off = make_ctx(&dir);
    off.api_cache.insert(
        branch_ep.clone(),
        json!({"name": "main", "protected": true, "protection": {"required_status_checks": {"enforcement_level": "off", "contexts": [], "checks": []}}}),
    );
    off.api_cache
        .insert(rules_ep.clone(), json!([{"type": "pull_request"}]));
    assert!(test_no_required_status_checks(&mut off, REPO, "main"));

    let mut blocked_rule = make_ctx(&dir);
    blocked_rule.api_cache.insert(
        branch_ep.clone(),
        json!({"name": "main", "protected": false}),
    );
    blocked_rule.api_cache.insert(
        rules_ep.clone(),
        json!([{"type": "required_status_checks"}]),
    );
    assert!(!test_no_required_status_checks(
        &mut blocked_rule,
        REPO,
        "main"
    ));

    let mut blocked_ctx = make_ctx(&dir);
    blocked_ctx.api_cache.insert(
        branch_ep,
        json!({"name": "main", "protected": true, "protection": {"required_status_checks": {"enforcement_level": "everyone", "contexts": ["ci"], "checks": []}}}),
    );
    blocked_ctx.api_cache.insert(rules_ep, json!([]));
    assert!(!test_no_required_status_checks(
        &mut blocked_ctx,
        REPO,
        "main"
    ));
}

#[test]
fn docs_carryover_and_semantic_consumer_checks_fail_closed() {
    let dir = TempDir::new().unwrap();
    let state_path = dir.path().join("state.txt");
    let policy_path = dir.path().join("policy.json");
    let ref_args = [
        "for-each-ref",
        "--format=%(refname:short)|%(upstream:remotename)|%(upstream:remoteref)|%(upstream:short)|%(objectname)",
        "refs/heads/main",
    ];
    let mut c = make_ctx(&dir);
    let (_, reason) =
        get_docs_only_carryover(&mut c, "repo", SHA, "main", REPO, &state_path, &policy_path);
    assert!(reason.contains("UNKNOWN"));

    // Setup semantic doc toolchain detection
    let mut sem = make_ctx(&dir);
    cache_git(
        &mut sem,
        &["ls-tree", "-r", "--name-only", SHA],
        &["mkdocs.yml", "README.md"],
    );
    assert_eq!(
        test_docs_have_semantic_consumers(&mut sem, "repo", SHA, &["README.md".to_owned()]),
        Some("Semantic doc toolchain".to_owned())
    );

    // Setup grep semantic reference detection
    let mut ref_ctx = make_ctx(&dir);
    cache_git(
        &mut ref_ctx,
        &["ls-tree", "-r", "--name-only", SHA],
        &["src/lib.rs", "README.md"],
    );
    cache_git(
        &mut ref_ctx,
        &[
            "grep",
            "--threads=1",
            "-I",
            "-l",
            "-i",
            "-F",
            "-e",
            "README.md",
            "-e",
            "README.md",
            SHA,
            "--",
        ],
        &[&format!("{SHA}:src/lib.rs")],
    );
    cache_git(
        &mut ref_ctx,
        &[
            "grep",
            "--threads=1",
            "-I",
            "-l",
            "-i",
            "-E",
            "-e",
            super::DOCS_READER_PATTERN,
            SHA,
            "--",
        ],
        &[&format!("{SHA}:src/lib.rs")],
    );
    cache_git(
        &mut ref_ctx,
        &["show", &format!("{SHA}:src/lib.rs")],
        &["include_str!(\"README.md\")"],
    );
    assert!(
        test_docs_have_semantic_consumers(&mut ref_ctx, "repo", SHA, &["README.md".to_owned()])
            .unwrap()
            .contains("Semantic doc build")
    );

    // Full carryover stops on non-success / missing final snapshot
    let mut skip = make_ctx(&dir);
    cache_git(
        &mut skip,
        &ref_args,
        &[&format!("main|origin|refs/heads/main|origin/main|{SHA}")],
    );
    cache_git(
        &mut skip,
        &["remote", "get-url", "origin"],
        &["https://github.com/Acme/Fixture.git"],
    );
    cache_git(
        &mut skip,
        &["log", "-1", "--format=%B", SHA],
        &["docs [skip ci]"],
    );
    cache_git(
        &mut skip,
        &["rev-list", "--first-parent", "--max-count=9", SHA],
        &[SHA, PARENT],
    );
    let (res, reason) = get_docs_only_carryover(
        &mut skip,
        "repo",
        SHA,
        "main",
        REPO,
        &state_path,
        &policy_path,
    );
    assert!(res.is_none() && reason.contains("UNKNOWN"));
}

#[test]
fn regression_automatic_reader_inspection_blocks_unreviewed_semantics_and_bounds() {
    use super::{DOCS_READER_PATTERN, collect_reviewed_reader_candidates};
    let dir = TempDir::new().unwrap();
    let docs = vec!["README.md".to_owned()];
    let seed = |literal: &[&str], readers: &[&str], tree: &[&str]| {
        let mut ctx = make_ctx(&dir);
        cache_git(
            &mut ctx,
            &["ls-tree", "-r", "--name-only", SHA],
            &["README.md", "src/lib.rs", "Cargo.lock"],
        );
        cache_git(
            &mut ctx,
            &[
                "grep",
                "--threads=1",
                "-I",
                "-l",
                "-i",
                "-F",
                "-e",
                "README.md",
                "-e",
                "README.md",
                SHA,
                "--",
            ],
            literal,
        );
        cache_git(
            &mut ctx,
            &[
                "grep",
                "--threads=1",
                "-I",
                "-l",
                "-i",
                "-E",
                "-e",
                DOCS_READER_PATTERN,
                SHA,
                "--",
            ],
            readers,
        );
        cache_git(&mut ctx, &["ls-tree", "-r", "-l", SHA], tree);
        ctx
    };
    let spec = format!("{SHA}:src/lib.rs");
    for (literal, reader, body, expected) in [
        (
            true,
            true,
            "let t=include_str!(\"README.md\");",
            "Semantic doc build:",
        ),
        (
            false,
            true,
            "let t=read_text(\"other\");",
            "UNKNOWN reader:",
        ),
        (true, false, "const DOC=\"README.md\";", "Semantic doc ref:"),
        (true, false, "prettier --check README.md", ""),
        (
            true,
            false,
            "prettier --plugin foo README.md",
            "Semantic doc ref:",
        ),
    ] {
        let literal_set = if literal { vec![spec.as_str()] } else { vec![] };
        let reader_set = if reader { vec![spec.as_str()] } else { vec![] };
        let mut ctx = seed(&literal_set, &reader_set, &[]);
        cache_git(&mut ctx, &["show", &spec], &[body]);
        let reason = test_docs_have_semantic_consumers(&mut ctx, "repo", SHA, &docs);
        if expected.is_empty() {
            assert!(reason.is_none(), "{reason:?}");
        } else {
            assert!(
                reason.is_some_and(|value| value.contains(expected)),
                "{body}"
            );
        }
    }
    let doc = format!("{SHA}:notes.md");
    let lock = format!("{SHA}:Cargo.lock");
    let mut harmless = seed(&[&doc], &[&lock], &[]);
    cache_git(
        &mut harmless,
        &["show", &doc],
        &["A plain README.md reference."],
    );
    cache_git(
        &mut harmless,
        &["show", &lock],
        &[
            "version = 4",
            "[[package]]",
            "name = \"demo\"",
            "version = \"1.0.0\"",
        ],
    );
    assert!(test_docs_have_semantic_consumers(&mut harmless, "repo", SHA, &docs).is_none());
    let many: Vec<_> = (0..257).map(|i| format!("{SHA}:src/{i}.rs")).collect();
    let members: Vec<_> = many.iter().map(String::as_str).collect();
    let mut cap = seed(&members, &[], &[]);
    assert!(
        test_docs_have_semantic_consumers(&mut cap, "repo", SHA, &docs)
            .unwrap()
            .contains(">100")
    );
    let mut huge = seed(&[&spec], &[], &[]);
    cache_git(&mut huge, &["show", &spec], &[&"x".repeat(1_048_577)]);
    assert!(
        test_docs_have_semantic_consumers(&mut huge, "repo", SHA, &docs)
            .unwrap()
            .contains(">1MiB")
    );

    let mut unknown = seed(&["invalid-prefix"], &[], &[]);
    assert!(collect_reviewed_reader_candidates(&mut unknown, "repo", SHA, &docs).is_none());
    let mut bad_reader = seed(&[], &["invalid-prefix"], &[]);
    assert!(collect_reviewed_reader_candidates(&mut bad_reader, "repo", SHA, &docs).is_none());
    for tree in [
        vec!["invalid"],
        vec!["120000 blob b 5\tsrc/lib.rs"],
        vec!["100644 blob b 5\tsrc/lib.rs", "100644 blob b 5\tsrc/lib.rs"],
        vec!["100644 blob b 16777217\tsrc/lib.rs"],
        vec!["100644 blob b 5\tother.rs"],
    ] {
        let mut ctx = seed(&[&spec], &[], &tree);
        assert!(
            collect_reviewed_reader_candidates(&mut ctx, "repo", SHA, &docs).is_none(),
            "{tree:?}"
        );
    }
    let tree: Vec<_> = (0..257)
        .map(|i| format!("100644 blob b 5\tsrc/{i}.rs"))
        .collect();
    let tree: Vec<_> = tree.iter().map(String::as_str).collect();
    let mut cap = seed(&members, &[], &tree);
    assert!(collect_reviewed_reader_candidates(&mut cap, "repo", SHA, &docs).is_none());
}
