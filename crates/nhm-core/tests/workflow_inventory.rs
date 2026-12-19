use nhm_core::manual_workflow::{
    get_manual_workflow_state, get_workflow_runner_facts, get_workflow_top_triggers,
    test_manual_ci_repository,
};
use std::fs;
use tempfile::TempDir;

const REUSABLE: &str = r"
on: workflow_call
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - name: Validate workspace
        run: |
          echo starting
          cargo test --workspace --locked
";

const ROOT: &str = r"
on:
  workflow_dispatch:
jobs:
  verify:
    uses: ./.github/workflows/checks.yml
";

fn repo(workflows: &[(&str, &[u8])]) -> TempDir {
    let dir = TempDir::new().expect("temporary repository");
    let path = dir.path().join(".github/workflows");
    fs::create_dir_all(&path).expect("workflows directory");
    for (name, data) in workflows {
        fs::write(path.join(name), data).expect("write fixture");
    }
    dir
}

fn root(dir: &TempDir) -> &str {
    dir.path().to_str().expect("UTF-8 test path")
}

#[test]
fn manual_entry_can_reach_an_unconditional_validation_job() {
    let dir = repo(&[
        ("manual.yml", ROOT.as_bytes()),
        ("checks.yml", REUSABLE.as_bytes()),
    ]);
    let answer = get_manual_workflow_state(root(&dir));
    assert!(answer.complete && answer.has_validation && answer.compliant);
    assert!(answer.problems.is_empty());
    assert!(answer.automatic_workflows.is_empty());
    assert!(test_manual_ci_repository(root(&dir)));
}

#[test]
fn skipped_validation_does_not_certify_the_repository() {
    let conditional = REUSABLE.replace("        run: |", "        if: false\n        run: |");
    let dir = repo(&[
        ("manual.yml", ROOT.as_bytes()),
        ("checks.yml", conditional.as_bytes()),
    ]);
    let answer = get_manual_workflow_state(root(&dir));
    assert!(answer.complete);
    assert!(!answer.has_validation && !answer.compliant);
}

#[test]
fn broken_reusable_references_and_cycles_do_not_certify() {
    let child_calls_root =
        b"on: workflow_call\njobs:\n  recurse:\n    uses: ./.github/workflows/manual.yml\n";
    let callable_root = ROOT.replace(
        "  workflow_dispatch:",
        "  workflow_dispatch:\n  workflow_call:",
    );
    let missing = repo(&[("manual.yml", ROOT.as_bytes())]);
    let cyclic = repo(&[
        ("manual.yml", callable_root.as_bytes()),
        ("checks.yml", child_calls_root),
    ]);
    for dir in [missing, cyclic] {
        let answer = get_manual_workflow_state(root(&dir));
        assert!(!answer.complete && !answer.compliant);
        assert!(
            answer
                .problems
                .iter()
                .any(|issue| issue.contains("UNKNOWN"))
        );
    }
}

#[test]
fn invalid_utf8_fails_closed_even_with_a_valid_manual_workflow() {
    let dir = repo(&[
        ("manual.yml", ROOT.as_bytes()),
        ("checks.yml", REUSABLE.as_bytes()),
        ("unreadable.yml", b"\xff\xfe\0"),
    ]);
    let answer = get_manual_workflow_state(root(&dir));
    assert!(!answer.complete && !answer.compliant);
    assert!(!answer.problems.is_empty());
}

#[test]
fn automatic_ci_and_runner_facts_are_reported() {
    let automatic = b"on: [push, pull_request]\njobs:\n  check:\n    runs-on: [self-hosted, Linux]\n    steps:\n      - run: cargo test\n";
    let dir = repo(&[
        ("manual.yml", ROOT.as_bytes()),
        ("checks.yml", REUSABLE.as_bytes()),
        ("automatic.yaml", automatic),
    ]);
    let answer = get_manual_workflow_state(root(&dir));
    assert!(answer.complete && answer.has_validation && !answer.compliant);
    assert_eq!(answer.automatic_workflows.len(), 1);
    let workflows = get_workflow_runner_facts(root(&dir));
    assert_eq!(workflows.len(), 3);
    let automatic = workflows
        .iter()
        .find(|workflow| workflow.self_hosted)
        .expect("self-hosted runner fact");
    assert_eq!(automatic.triggers, ["pull_request", "push"]);
    assert_eq!(
        get_workflow_top_triggers("on: [push, pull_request]"),
        ["pull_request", "push"],
    );
}
