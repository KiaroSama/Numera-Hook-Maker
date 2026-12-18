use serde_json::json;

use super::{closure, docs_carryover, literal};

const PATH: &str = ".github/workflows/test.yml";
const WORKFLOW: &str = r#"name: Tests
on: [workflow_dispatch]
permissions:
  contents: read
env:
  CI: true
concurrency:
  group: ${{ github.ref }}
  cancel-in-progress: false
jobs:
  test:
    name: Test ${{ matrix.os }}
    runs-on: ${{ matrix.os }}
    timeout-minutes: 10
    strategy:
      fail-fast: false
      matrix:
        os: [ubuntu-24.04, windows-2022, macos-15]
    steps:
      - name: Checkout
        uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
        with:
          persist-credentials: false
      - name: Rust tests
        run: cargo test
      - name: Windows reporting
        if: runner.os == 'Windows'
        run: |
          echo Windows
          echo Done
"#;

#[test]
fn literal_matrix_projects_only_required_steps_for_each_runner() {
    let report = literal::get_ci_literal_workflow(WORKFLOW, PATH, "main")
        .expect("static workflow should yield complete evidence");
    assert_eq!(report["Event"], "workflow_dispatch");
    assert_eq!(report["Path"], PATH);
    assert_eq!(report["Branch"], "main");
    let jobs = report["Jobs"].as_array().unwrap();
    assert_eq!(jobs.len(), 3);
    for (job, label, windows) in [
        (&jobs[0], "ubuntu-24.04", false),
        (&jobs[1], "windows-2022", true),
        (&jobs[2], "macos-15", false),
    ] {
        assert_eq!(job["Name"], format!("Test {label}"));
        assert_eq!(job["Labels"], json!([label]));
        let expected = if windows {
            json!(["Checkout", "Rust tests", "Windows reporting"])
        } else {
            json!(["Checkout", "Rust tests"])
        };
        assert_eq!(job["Steps"], expected);
        assert_eq!(job["MainSteps"][2]["Required"], windows);
    }
}

#[test]
fn literal_parser_fails_closed_for_ambiguous_or_unreviewable_evidence() {
    let cases = [
        ("[workflow_dispatch]", "[push]"),
        ("windows-2022", "ubuntu-24.04"),
        ("macos-15", "self-hosted"),
        ("fail-fast: false", "fail-fast: unknown"),
        ("timeout-minutes: 10", "timeout-minutes: 0"),
        ("0123456789abcdef0123456789abcdef01234567", "v4"),
        ("name: Rust tests", "name: Checkout"),
        ("name: Rust tests", "name: Set up job"),
        ("runner.os == 'Windows'", "success()"),
        ("  contents: read", "\tcontents: read"),
        ("group: ${{ github.ref }}", "group: [ambiguous]"),
    ];
    for (old, new) in cases {
        assert!(WORKFLOW.contains(old));
        assert!(
            literal::get_ci_literal_workflow(&WORKFLOW.replace(old, new), PATH, "main").is_none(),
            "{old} -> {new} must not produce evidence"
        );
    }
    let long_input = format!("{WORKFLOW}# {}", "x".repeat(262_144));
    assert!(literal::get_ci_literal_workflow(&long_input, PATH, "main").is_none());
}

fn lines(text: &str) -> Vec<String> {
    text.lines().map(str::to_owned).collect()
}

#[test]
fn docs_policy_does_not_confuse_fixtures_and_workflow_files_with_prose() {
    for path in ["README.md", "docs\\Guide.TXT", "docs/Guide.md"] {
        assert!(docs_carryover::test_documentation_only_path(path), "{path}");
    }
    for path in [
        "scripts/guide.txt",
        ".github/README.md",
        "docs/client.example.md",
        "src/lib.rs",
    ] {
        assert!(
            !docs_carryover::test_documentation_only_path(path),
            "{path}"
        );
    }
    assert!(docs_carryover::test_commit_has_skip_marker(
        "Docs [SKIP CI]"
    ));
    assert!(!docs_carryover::test_commit_has_skip_marker(
        "Explain CI skipping"
    ));
}

#[test]
fn cargo_lock_parser_requires_complete_unique_package_fields() {
    let complete = r#"version = 4
[[package]]
name = "app"
version = "1.0.0"
dependencies = [
 "helper",
]
[[package]]
name = "helper"
version = "2.0.0"
"#;
    assert!(docs_carryover::test_docs_cargo_lock_data(
        "Cargo.lock",
        &lines(complete)
    ));
    assert!(!docs_carryover::test_docs_cargo_lock_data(
        "Cargo.toml",
        &lines(complete)
    ));
    for broken in [
        complete.replace("version = 4", "version = 5"),
        complete.replace("name = \"app\"", "name = \"app\"\nname = \"other\""),
        complete.replace("version = \"2.0.0\"", ""),
        complete.replace("\n]\n", "\n"),
        complete.replace("\"1.0.0\"", "\"not-a-version\""),
        complete.replace(" \"helper\",", " helper,"),
    ] {
        assert!(!docs_carryover::test_docs_cargo_lock_data(
            "Cargo.lock",
            &lines(&broken)
        ));
    }
}

#[test]
fn docs_projection_preserves_code_and_rejects_unbalanced_fences() {
    let a = lines("Short introductory prose.\n\n```text\ncargo test\n```");
    let b = lines("Reworded introductory prose.\n\n```text\ncargo test\n```");
    let c = lines("Short introductory prose.\n\n```text\ncargo fmt\n```");
    let p = closure::get_docs_protected_projection(&a).unwrap();
    assert_eq!(
        closure::get_docs_protected_projection(&b).as_deref(),
        Some(p.as_str())
    );
    assert_ne!(
        closure::get_docs_protected_projection(&c).as_deref(),
        Some(p.as_str())
    );
    assert!(closure::get_docs_protected_projection(&lines("```text\nfirst")).is_none());
}

#[test]
fn wait_receipt_continues_once_and_rejects_mismatched_sha() {
    use super::wait_state::{WaitAction, get_ci_wait_path, update_ci_wait_receipt};

    let dir = tempfile::TempDir::new().unwrap();
    let sha = "0123456789abcdef0123456789abcdef01234567";
    let path = get_ci_wait_path(dir.path(), "Acme/Project", sha);
    assert_eq!(path, get_ci_wait_path(dir.path(), "acme/project", sha));

    let empty = update_ci_wait_receipt(&path, sha, WaitAction::Observe);
    assert!(empty.ok);
    assert!(!empty.admitted && empty.receipt.is_none() && !path.exists());

    let disabled = update_ci_wait_receipt(
        &path,
        sha,
        WaitAction::Continue {
            no_continuation: true,
        },
    );
    assert!(disabled.ok && !disabled.admitted);
    assert!(!disabled.receipt.unwrap().continued);

    let action = || WaitAction::Continue {
        no_continuation: false,
    };
    let first = update_ci_wait_receipt(&path, sha, action());
    assert!(first.ok && first.admitted);
    assert!(first.receipt.unwrap().continued);
    let repeat = update_ci_wait_receipt(&path, sha, action());
    assert!(repeat.ok && !repeat.admitted);
    let rejected = update_ci_wait_receipt(&path, "other", WaitAction::Observe);
    assert!(!rejected.ok && rejected.receipt.is_none());

    let close = update_ci_wait_receipt(
        &path,
        sha,
        WaitAction::Close {
            owner_pid: 0,
            owner_started: None,
            outcome: "failed",
        },
    );
    assert!(close.ok && close.admitted);
    assert_eq!(close.receipt.unwrap().outcome, "failed");
    let terminal = update_ci_wait_receipt(&path, sha, action());
    assert!(terminal.ok && !terminal.admitted);
    assert_eq!(terminal.receipt.unwrap().outcome, "failed");
}
