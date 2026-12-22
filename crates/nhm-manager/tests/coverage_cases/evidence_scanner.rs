use super::*;
use std::fs;
use std::process::Command;

#[test]
fn protected_paths_containment_and_categories_classify_accurately() {
    for secret in [
        ".ai/memory.md",
        ".specify/feature.json",
        "specs/001/spec.md",
        "plans/a.md",
        ".claude/settings.local.json",
        ".codex/hooks.json",
        ".env",
        ".env.production",
        "secrets.md",
        "keys/server.pem",
        "cert.pfx",
    ] {
        assert!(is_evidence_protected_path(secret), "{secret}");
    }
    for public in ["src/main.rs", "README.md", ".github/workflows/ci.yml"] {
        assert!(!is_evidence_protected_path(public), "{public}");
    }

    assert_eq!(evidence_category(".github/workflows/ci.yml"), "workflow");
    assert_eq!(evidence_category("sub/Cargo.toml"), "build-manifest");
    assert_eq!(evidence_category("package-lock.json"), "build-manifest");
    assert_eq!(evidence_category("Makefile"), "build-manifest");
    assert_eq!(evidence_category("docs/guide.md"), "reader-reference");

    let tmp = tempfile::tempdir().unwrap();
    let root = dunce::canonicalize(tmp.path()).unwrap();
    let root_str = root.to_string_lossy().into_owned();
    assert!(is_path_inside(&root, &root_str));
    assert!(is_path_inside(&root.join("sub").join("file.rs"), &root_str));
    assert!(!is_path_inside(
        &root.with_file_name("other-sibling"),
        &root_str
    ));
}

#[test]
fn scan_evidence_operations_detects_all_kinds_and_respects_bounds() {
    let deadline = Instant::now() + Duration::from_secs(5);
    let sample = "\
let x = fs::read_to_string(\"a\");
let y = walkdir::WalkDir::new(\".\");
const S: &str = include_str!(\"b\");
let c = Command::new(\"git\");
[dev-dependencies]
  - uses: actions/checkout@v4
  - run: cargo test
";
    let (ops, truncated) = scan_evidence_operations(sample, "workflow", deadline);
    assert_eq!(truncated, None);
    let kinds: Vec<&str> = ops.iter().map(|o| o.kind.as_str()).collect();
    for expected in [
        "file-read",
        "path-discovery",
        "embedded-input",
        "external-execution",
        "dependency-declaration",
        "workflow-action",
        "workflow-command",
    ] {
        assert!(kinds.contains(&expected), "missing {expected} in {kinds:?}");
    }

    // Past deadline truncates immediately
    let expired = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    let (empty_ops, hit_limit) =
        scan_evidence_operations("readFile('a')", "reader-reference", expired);
    assert!(empty_ops.is_empty());
    assert_eq!(hit_limit, Some(ScanStop::Deadline));

    // Exceeding MAX_OPS_PER_FILE sets truncated
    let exact = "readFile('a')\n".repeat(MAX_OPS_PER_FILE);
    let (_, stop) = scan_evidence_operations(&exact, "reader-reference", deadline);
    assert_eq!(stop, None);
    let many = "readFile('a')\n".repeat(MAX_OPS_PER_FILE + 1);
    let (capped, hit_cap) = scan_evidence_operations(&many, "reader-reference", deadline);
    assert_eq!(capped.len(), MAX_OPS_PER_FILE);
    assert_eq!(hit_cap, Some(ScanStop::OperationLimit));
}

#[test]
fn invoke_evidence_git_handles_deadline_valid_call_and_error_exit() {
    let tmp = tempfile::tempdir().unwrap();
    let expired = Instant::now()
        .checked_sub(Duration::from_secs(1))
        .unwrap_or_else(Instant::now);
    assert!(
        invoke_evidence_git(
            &tmp.path().to_string_lossy(),
            &["status".to_owned()],
            expired,
            false
        )
        .unwrap_err()
        .contains("deadline")
    );

    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let init = Command::new("git")
        .arg("-C")
        .arg(&repo)
        .arg("init")
        .output()
        .unwrap();
    assert!(init.status.success());
    fs::write(repo.join("a.txt"), "hi\n").unwrap();
    assert!(
        Command::new("git")
            .arg("-C")
            .arg(&repo)
            .args(["add", "a.txt"])
            .status()
            .unwrap()
            .success()
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    let out = invoke_evidence_git(
        &repo.to_string_lossy(),
        &["ls-files".to_owned()],
        deadline,
        false,
    )
    .unwrap();
    assert_eq!(String::from_utf8_lossy(&out).trim(), "a.txt");

    // Non-zero exit fails unless allow_exit_1 is true
    let err = invoke_evidence_git(
        &repo.to_string_lossy(),
        &[
            "diff".to_owned(),
            "--quiet".to_owned(),
            "--cached".to_owned(),
        ],
        deadline,
        false,
    );
    assert!(err.is_err());
    assert!(
        invoke_evidence_git(
            &repo.to_string_lossy(),
            &[
                "diff".to_owned(),
                "--quiet".to_owned(),
                "--cached".to_owned()
            ],
            deadline,
            true,
        )
        .is_ok()
    );
}
