use std::fs;

use serde_json::{Value, json};
use tempfile::TempDir;

use super::{
    convert_from_ci_reviewed_policy, get_ci_reviewed_expectation,
    get_ci_reviewed_input_fingerprint, test_ci_enrollment_binding, test_ci_reviewed_tree_binding,
};
use crate::ci_status_check::api::{CiRuntimeCtx, repo_identity_hash};
use nhm_protocol::client::HookInput;

const REPO: &str = "Acme/Fixture";
const SHA: &str = "0123456789abcdef0123456789abcdef01234567";
const TREE: &str = "1111111111111111111111111111111111111111";
const BLOB: &str = "fedcba9876543210fedcba9876543210fedcba98";
const WF: &str = ".github/workflows/ci.yml";

fn ctx() -> CiRuntimeCtx {
    let input = HookInput::from_value(json!({"session_id": "sess-rev"})).unwrap();
    CiRuntimeCtx::new(30, "", ".", REPO, &input)
}

fn cache_git(c: &mut CiRuntimeCtx, args: &[&str], lines: &[&str]) {
    c.git_cache.insert(
        format!(".|{}", args.join("\x1f")),
        lines.iter().map(|s| (*s).to_owned()).collect(),
    );
}

fn schema3_policy() -> Value {
    json!({
        "schema": 3,
        "repository": REPO,
        "rationale": "Full context review",
        "objectFormat": "sha1",
        "tree": TREE,
        "sources": [{"path": WF, "blob": BLOB, "mode": "100644"}],
        "contextReview": {
            "conditions": "ok",
            "checkout": "ok",
            "scripts": "ok",
            "envInputs": "ok",
            "permissionsSecrets": "ok",
            "artifactsCache": "ok",
            "concurrency": "ok",
            "dependencies": "ok"
        },
        "workflows": [{
            "path": WF,
            "id": "17",
            "event": "push",
            "branch": "dev",
            "branchEquivalent": true,
            "branchRationale": "Equivalence reviewed",
            "equivalentTo": ["main"],
            "jobs": [{"name": "Tests", "steps": ["Run tests"]}]
        }]
    })
}

#[test]
fn reviewed_expectation_reads_runtime_and_committed_paths_and_rejects_oversized() {
    let dir = TempDir::new().unwrap();
    let policy_path = dir.path().join("policy.json");
    let mut c = ctx();
    let mut present = false;

    assert!(
        get_ci_reviewed_expectation(&mut c, ".", REPO, SHA, "main", &mut present, &policy_path)
            .is_none()
    );
    assert!(!present);

    // Oversized file marks review_present and returns None
    fs::write(&policy_path, "x".repeat(65_537)).unwrap();
    assert!(
        get_ci_reviewed_expectation(&mut c, ".", REPO, SHA, "main", &mut present, &policy_path)
            .is_none()
    );
    assert!(present);

    // Directory path marks review_present and returns None
    let sub = dir.path().join("dir-policy");
    fs::create_dir_all(&sub).unwrap();
    assert!(
        get_ci_reviewed_expectation(&mut c, ".", REPO, SHA, "main", &mut present, &sub).is_none()
    );
    assert!(present);
}

#[test]
fn schema3_policy_and_tree_binding_validate_modes_and_branch_equivalence() {
    let policy = schema3_policy();
    let raw = policy.to_string();
    let mut c = ctx();
    cache_git(
        &mut c,
        &["rev-parse", "--show-object-format=storage"],
        &["sha1"],
    );
    cache_git(
        &mut c,
        &[
            "rev-parse",
            "--verify",
            "--end-of-options",
            &format!("{SHA}^{{tree}}"),
        ],
        &[TREE],
    );
    cache_git(
        &mut c,
        &["ls-tree", "-r", SHA, "--", &format!(":(literal){WF}")],
        &[&format!("100644 blob {BLOB}\t{WF}")],
    );
    cache_git(
        &mut c,
        &[
            "ls-tree",
            "-r",
            "--name-only",
            SHA,
            "--",
            ".github/workflows",
        ],
        &[WF],
    );

    assert!(test_ci_reviewed_tree_binding(&mut c, ".", SHA, &policy));
    assert!(convert_from_ci_reviewed_policy(&mut c, &raw, ".", REPO, SHA, "main", false).is_none());
    let exp = convert_from_ci_reviewed_policy(&mut c, &raw, ".", REPO, SHA, "main", true).unwrap();
    assert_eq!(exp.workflows.len(), 1);
    assert_eq!(exp.source_fingerprint.len(), 64);

    // Bad mode rejected
    let mut bad_mode = policy.clone();
    bad_mode["sources"][0]["mode"] = json!("120000");
    assert!(
        convert_from_ci_reviewed_policy(
            &mut c,
            &bad_mode.to_string(),
            ".",
            REPO,
            SHA,
            "main",
            true
        )
        .is_none()
    );

    // Missing contextReview dimension rejected
    let mut bad_ctx = policy.clone();
    bad_ctx["contextReview"]["dependencies"] = json!("   ");
    assert!(!test_ci_reviewed_tree_binding(&mut c, ".", SHA, &bad_ctx));

    // Wrong object format rejected
    let mut bad_fmt = policy.clone();
    bad_fmt["objectFormat"] = json!("md5");
    assert!(!test_ci_reviewed_tree_binding(&mut c, ".", SHA, &bad_fmt));

    // Non-matching branchEquivalence rejected
    let mut bad_eq = policy.clone();
    bad_eq["workflows"][0]["equivalentTo"] = json!(["other"]);
    assert!(
        convert_from_ci_reviewed_policy(&mut c, &bad_eq.to_string(), ".", REPO, SHA, "main", true)
            .is_none()
    );

    // All-skipped jobs rejected
    let mut all_skip = policy;
    all_skip["workflows"][0]["jobs"] =
        json!([{"name": "Only", "disposition": "skipped", "rationale": "x", "steps": []}]);
    assert!(
        convert_from_ci_reviewed_policy(
            &mut c,
            &all_skip.to_string(),
            ".",
            REPO,
            SHA,
            "main",
            true
        )
        .is_none()
    );
}

#[test]
fn input_fingerprint_strips_enrollment_and_rejects_mismatched_binding() {
    let mut p = schema3_policy();
    let fp1 = get_ci_reviewed_input_fingerprint(&p).unwrap();
    p["enrollment"] = json!({
        "version": 1,
        "repository": REPO,
        "commit": SHA,
        "branch": "main",
        "remote": "origin",
        "root": ".",
        "remoteFingerprint": repo_identity_hash("x"),
        "reviewFingerprint": fp1
    });
    let fp2 = get_ci_reviewed_input_fingerprint(&p).unwrap();
    assert_eq!(fp1, fp2);

    let mut c = ctx();
    assert!(!test_ci_enrollment_binding(
        &mut c,
        &json!({"version": 2}),
        ".",
        REPO,
        SHA,
        "main"
    ));
    assert!(!test_ci_enrollment_binding(
        &mut c,
        &json!({"version": 1, "repository": "other/repo", "commit": SHA, "branch": "main"}),
        ".",
        REPO,
        SHA,
        "main"
    ));
}
