use std::fs;
use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};
use tempfile::TempDir;

use super::{
    ClosureCheck, check_closure_doc, get_closure_inventory, get_docs_protected_projection,
    test_ci_reviewed_closure,
};
use crate::ci_status_check::api::{CiRuntimeCtx, repo_identity_hash};
use nhm_protocol::client::HookInput;

const REPO: &str = "Acme/Fixture";
const BASE_SHA: &str = "1111111111111111111111111111111111111111";
const CUR_SHA: &str = "2222222222222222222222222222222222222222";
const ANC_SHA: &str = "3333333333333333333333333333333333333333";
const TREE_SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const BLOB_SHA: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn ctx() -> CiRuntimeCtx {
    let input = HookInput::from_value(json!({"session_id": "sess-cl"})).unwrap();
    CiRuntimeCtx::new(30, "", ".", REPO, &input)
}

fn cache_git(c: &mut CiRuntimeCtx, cwd: &str, args: &[&str], lines: &[&str]) {
    c.git_cache.insert(
        format!("{cwd}|{}", args.join("\x1f")),
        lines.iter().map(|s| (*s).to_owned()).collect(),
    );
}

fn git(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn schema2_policy() -> (CiRuntimeCtx, Value) {
    let mut c = ctx();
    let code_row = format!("100644 blob {BLOB_SHA} 12\tsrc/lib.rs");
    let doc_row = format!("100644 blob {BLOB_SHA} 10\tREADME.md");
    for sha in [BASE_SHA, CUR_SHA, ANC_SHA] {
        cache_git(
            &mut c,
            ".",
            &["rev-parse", &format!("{sha}^{{tree}}")],
            &[TREE_SHA],
        );
        cache_git(
            &mut c,
            ".",
            &["ls-tree", "-r", "-l", sha],
            &[&code_row, &doc_row],
        );
        cache_git(
            &mut c,
            ".",
            &["show", &format!("{sha}:README.md")],
            &["Plain prose line."],
        );
    }
    let inv_fp = repo_identity_hash(&format!("100644|{BLOB_SHA}|12|src/lib.rs"));
    let policy = json!({
        "schema": 2,
        "repository": REPO,
        "verdict": "non-semantic",
        "rationale": "Docs only prose change",
        "baseline": {"sha": BASE_SHA, "tree": TREE_SHA},
        "ancestor": {"sha": ANC_SHA, "tree": TREE_SHA},
        "sourceBranches": ["main"],
        "destinationBranches": ["main"],
        "documents": ["README.md"],
        "candidates": [],
        "inventory": {"sha256": inv_fp, "count": 1}
    });
    (c, policy)
}

#[test]
fn closure_inventory_excludes_docs_and_rejects_unsafe_paths() {
    let mut c = ctx();
    let docs = vec!["README.md".to_owned()];
    cache_git(
        &mut c,
        ".",
        &["ls-tree", "-r", "-l", BASE_SHA],
        &[
            &format!("100644 blob {BLOB_SHA} 12\tsrc/lib.rs"),
            &format!("100644 blob {BLOB_SHA} 5\tREADME.md"),
        ],
    );
    let inv = get_closure_inventory(&mut c, ".", BASE_SHA, &docs).unwrap();
    assert_eq!(inv.count, 1);

    for bad_row in [
        format!("100644 blob {BLOB_SHA} 12\t/abs/path.rs"),
        format!("100644 blob {BLOB_SHA} 12\tdir\\file.rs"),
        format!("100644 blob {BLOB_SHA} 12\tdir/../file.rs"),
        "not-a-valid-ls-tree-row".to_owned(),
    ] {
        let mut bad = ctx();
        cache_git(
            &mut bad,
            ".",
            &["ls-tree", "-r", "-l", BASE_SHA],
            &[&bad_row],
        );
        assert!(get_closure_inventory(&mut bad, ".", BASE_SHA, &docs).is_none());
    }

    let mut dup = ctx();
    let row = format!("100644 blob {BLOB_SHA} 12\tsrc/lib.rs");
    cache_git(
        &mut dup,
        ".",
        &["ls-tree", "-r", "-l", BASE_SHA],
        &[&row, &row],
    );
    assert!(get_closure_inventory(&mut dup, ".", BASE_SHA, &docs).is_none());
}

#[test]
fn docs_protected_projection_tracks_inline_code_fences_and_markup() {
    let lines = |s: &str| -> Vec<String> { s.lines().map(str::to_owned).collect() };
    let a = lines("Intro.\n\nUse `cargo fmt`.\n\n- bullet\n\n~~~sh\necho hi\n~~~");
    let b = lines("Updated intro.\n\nUse `cargo fmt`.\n\n- bullet\n\n~~~sh\necho hi\n~~~");
    let c = lines("Intro.\n\nUse `cargo check`.\n\n- bullet\n\n~~~sh\necho hi\n~~~");
    assert_eq!(
        get_docs_protected_projection(&a),
        get_docs_protected_projection(&b)
    );
    assert_ne!(
        get_docs_protected_projection(&a),
        get_docs_protected_projection(&c)
    );
    assert!(get_docs_protected_projection(&lines("```rs\n~~~nested\n```")).is_none());
    assert!(get_docs_protected_projection(&lines("unmatched `backtick")).is_none());
    assert!(get_docs_protected_projection(&lines("bad {{ template }}")).is_none());
    assert!(get_docs_protected_projection(&lines(&"a".repeat(262_145))).is_none());
}

#[test]
fn reviewed_closure_passes_valid_schema2_and_rejects_mutations() {
    let files = vec!["README.md".to_owned()];
    let (mut c, policy) = schema2_policy();
    assert!(test_ci_reviewed_closure(
        &mut c,
        &ClosureCheck {
            project_root: ".",
            repo_slug: REPO,
            sha: CUR_SHA,
            policy: &policy,
            files: &files,
            candidates: &[],
            branch: "main",
            ancestor: ANC_SHA,
        }
    ));

    let bad_cases = [
        ("schema", json!(1)),
        ("repository", json!("other/repo")),
        ("verdict", json!("semantic")),
        ("results", json!([])),
        ("rationale", json!("   ")),
        ("destinationBranches", json!(["dev"])),
        ("documents", json!(["../README.md"])),
        ("documents", json!([])),
        ("inventory", json!({"sha256": "0".repeat(64), "count": 1})),
    ];
    for (k, v) in bad_cases {
        let mut p = policy.clone();
        p[k] = v;
        let (mut cc, _) = schema2_policy();
        assert!(
            !test_ci_reviewed_closure(
                &mut cc,
                &ClosureCheck {
                    project_root: ".",
                    repo_slug: REPO,
                    sha: CUR_SHA,
                    policy: &p,
                    files: &files,
                    candidates: &[],
                    branch: "main",
                    ancestor: ANC_SHA,
                }
            ),
            "expected rejection for {k}"
        );
    }

    let (mut cc, _) = schema2_policy();
    assert!(!test_ci_reviewed_closure(
        &mut cc,
        &ClosureCheck {
            project_root: ".",
            repo_slug: REPO,
            sha: CUR_SHA,
            policy: &policy,
            files: &["OTHER.md".to_owned()],
            candidates: &[],
            branch: "main",
            ancestor: ANC_SHA,
        }
    ));
}

#[test]
fn check_closure_doc_validates_schema3_document_contracts_against_git_show() {
    let dir = TempDir::new().unwrap();
    git(dir.path(), &["init", "-b", "main"]);
    let doc_text = "Heading.\n\n```text\nkeep me\n```";
    fs::write(dir.path().join("README.md"), doc_text).unwrap();
    git(dir.path(), &["add", "README.md"]);
    git(
        dir.path(),
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.com",
            "commit",
            "-m",
            "doc",
        ],
    );
    let sha = git(dir.path(), &["rev-parse", "HEAD"]);
    let lines: Vec<String> = doc_text.lines().map(str::to_owned).collect();
    let expected_hash = get_docs_protected_projection(&lines).unwrap();
    let mut c = ctx();
    let root = dir.path().to_string_lossy().into_owned();

    let good = json!({
        "schema": 3,
        "documents": ["README.md"],
        "documentContracts": [{"path": "README.md", "sha256": expected_hash}]
    });
    assert!(check_closure_doc(&mut c, &root, &sha, "README.md", &good));

    let wrong_hash = json!({
        "schema": 3,
        "documents": ["README.md"],
        "documentContracts": [{"path": "README.md", "sha256": "0".repeat(64)}]
    });
    assert!(!check_closure_doc(
        &mut c,
        &root,
        &sha,
        "README.md",
        &wrong_hash
    ));

    let count_mismatch = json!({
        "schema": 3,
        "documents": ["README.md", "EXTRA.md"],
        "documentContracts": [{"path": "README.md", "sha256": expected_hash}]
    });
    assert!(!check_closure_doc(
        &mut c,
        &root,
        &sha,
        "README.md",
        &count_mismatch
    ));

    let missing_contracts = json!({"schema": 3, "documents": ["README.md"]});
    assert!(!check_closure_doc(
        &mut c,
        &root,
        &sha,
        "README.md",
        &missing_contracts
    ));
}

#[test]
fn regression_ci165_review_candidates() {
    let (mut ctx, mut policy) = schema2_policy();
    let files = vec!["README.md".to_owned()];
    let reader = json!({"path":"src/lib.rs","blob":BLOB_SHA,"bytes":12,"operations":["reader"]});
    policy["candidates"] = json!([reader.clone()]);
    let assess = |ctx: &mut CiRuntimeCtx, policy: &Value, candidates: &[Value]| {
        test_ci_reviewed_closure(
            ctx,
            &ClosureCheck {
                project_root: ".",
                repo_slug: REPO,
                sha: CUR_SHA,
                policy,
                files: &files,
                candidates,
                branch: "main",
                ancestor: ANC_SHA,
            },
        )
    };
    assert!(assess(&mut ctx, &policy, std::slice::from_ref(&reader)));
    assert!(!assess(&mut ctx, &policy, &[]));
    let mut changed = reader.clone();
    changed["blob"] = json!("a".repeat(40));
    assert!(!assess(&mut ctx, &policy, &[changed]));
    assert!(!assess(
        &mut ctx,
        &policy,
        &[
            reader.clone(),
            json!({"path":"extra.rs","blob":BLOB_SHA,"bytes":12,"operations":["reader"]})
        ]
    ));
    policy["schema"] = json!(9);
    assert!(!assess(&mut ctx, &policy, &[reader]));
}
