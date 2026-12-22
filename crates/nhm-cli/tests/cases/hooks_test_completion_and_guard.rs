use crate::common::{IsolatedEnv, git_commit_all, init_git_repo};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;

#[test]
fn test_completion_check_stop_and_cli_flags_validate_strictly() {
    let env = IsolatedEnv::new();
    init_git_repo(&env.project);
    fs::write(env.project.join("README.md"), "# Seed\n").expect("seed");
    git_commit_all(&env.project, "chore: seed");

    let stop = json!({
        "session_id": "tc-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "Stop",
        "stop_hook_active": false
    })
    .to_string();
    let out = env.run(
        &["hook", "Test-Completion-Check", "--client", "claude"],
        &stop,
        None,
    );
    assert_eq!(out.code, 0);

    // `--resolve-incident` enforces >= 80 byte reason and 10-hex incident key.
    let short_reason = env.run(
        &[
            "hook",
            "Test-Completion-Check",
            "--resolve-incident",
            "0123456789",
            "--recovery-run-id",
            "run-1",
            "--project-root",
            &env.project.to_string_lossy(),
            "--reason",
            "too short",
        ],
        "",
        None,
    );
    assert_ne!(short_reason.code, 0);

    let long_reason = "Verified exact suite run pass after fixing root cause and re-running integration suite cleanly.";
    let unseeded = env.run(
        &[
            "hook",
            "Test-Completion-Check",
            "--resolve-incident",
            "0123456789",
            "--recovery-run-id",
            "run-42",
            "--project-root",
            &env.project.to_string_lossy(),
            "--reason",
            long_reason,
        ],
        "",
        None,
    );
    assert_eq!(unseeded.code, 1);
    assert!(unseeded.stderr.contains("bounded original group"));

    let audit_out = env.root.join("completion-audit.json");
    let audit = env.run(
        &[
            "hook",
            "Test-Completion-Check",
            "--audit-evidence",
            &audit_out.to_string_lossy(),
            "--project-root",
            &env.project.to_string_lossy(),
        ],
        "",
        None,
    );
    assert_eq!(audit.code, 0, "audit stderr: {}", audit.stderr);
    assert!(audit_out.is_file());
}

#[test]
fn test_run_guard_catches_bare_cargo_clean_and_allows_workspace_clean() {
    let env = IsolatedEnv::new();
    let bare_clean = json!({
        "session_id": "trg-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "cargo clean" }
    })
    .to_string();

    let deny_out = env.run(
        &["hook", "Test-Run-Guard", "--client", "claude"],
        &bare_clean,
        None,
    );
    assert_eq!(deny_out.code, 0);
    let parsed = deny_out.stdout_json().expect("json");
    assert_eq!(
        parsed["hookSpecificOutput"]["permissionDecision"].as_str(),
        Some("deny")
    );

    // Scoped `cargo clean --workspace` is NOT denied as bare clean.
    let scoped_clean = json!({
        "session_id": "trg-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "cargo clean --workspace --dry-run" }
    })
    .to_string();
    let allow_out = env.run(
        &["hook", "Test-Run-Guard", "--client", "claude"],
        &scoped_clean,
        None,
    );
    assert_eq!(allow_out.code, 0);
    assert_ne!(
        allow_out
            .stdout_json()
            .and_then(|v| v["hookSpecificOutput"]["permissionDecision"]
                .as_str()
                .map(str::to_owned)),
        Some("deny".to_owned())
    );

    // Also verify PostToolUse works cleanly.
    fs::write(env.project.join("dummy.txt"), "ok\n").expect("dummy");
    let post = json!({
        "session_id": "trg-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "PostToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "echo ok" },
        "tool_response": { "stdout": "ok" }
    })
    .to_string();
    assert_eq!(
        env.run_with_env(
            &["hook", "Test-Run-Guard"],
            &post,
            None,
            &BTreeMap::from([("NHM_CLIENT", "codex")]),
        )
        .code,
        0
    );
}

mod recovery_coverage {
    use crate::common::{IsolatedEnv, NhlOutput, git_commit_all, init_git_repo};
    use nhm_core::hash::short_hash;
    use nhm_core::paths::normalize_path;
    use serde_json::{Value, json};
    use std::{fs, path::PathBuf};

    struct RecoveryFixture {
        env: IsolatedEnv,
        state: PathBuf,
        key: String,
        incident: String,
    }

    impl RecoveryFixture {
        fn new() -> Self {
            let env = IsolatedEnv::new();
            init_git_repo(&env.project);
            fs::write(env.project.join("README.md"), "# Test project\n").unwrap();
            git_commit_all(&env.project, "seed test project");
            let state = env.state_dir.clone();
            fs::create_dir_all(&state).unwrap();
            let key = nhm_protocol::stop_ledger::get_local_project_key(&normalize_path(
                env.project.to_str().unwrap(),
            ));
            let incident = short_hash("suite-id|fail||");
            Self {
                env,
                state,
                key,
                incident,
            }
        }

        fn receipt(&self, id: &str, success: bool) -> Value {
            let (start, end) = if success {
                ("2020-01-01T10:30:01Z", "2020-01-01T10:35:00Z")
            } else {
                ("2020-01-01T10:00:00Z", "2020-01-01T10:30:00Z")
            };
            json!({
                "runId": id,
                "commandFingerprint": "suite-id",
                "projectFingerprint": "project-fixture",
                "workingDirectory": self.env.project,
                "startedUtc": start,
                "endedUtc": end,
                "overall": if success {"ok"} else {"fail"},
                "exitCode": if success {0} else {1},
                "terminated": false,
                "leakedProcessIds": [],
            })
        }

        fn write(&self, file_id: &str, doc: &Value) -> PathBuf {
            let p = self
                .state
                .join(format!("TestRunGuard-result-{}-{file_id}.json", self.key));
            fs::write(&p, serde_json::to_vec(doc).unwrap()).unwrap();
            p
        }

        fn resolve(&self, id: &str) -> NhlOutput {
            self.env.run(
                &[
                    "hook", "Test-Completion-Check", "--resolve-incident", &self.incident,
                    "--recovery-run-id", id, "--project-root", self.env.project.to_str().unwrap(),
                    "--reason", "The same integration suite was rerun on this disposable project after correcting its fixture and completed successfully.",
                ],
                "",
                None,
            )
        }

        fn ledger(&self) -> PathBuf {
            self.state
                .join(format!("TestCompletionCheck-{}.json", self.key))
        }
    }

    #[test]
    fn completion_recovery_refuses_incomplete_or_inconsistent_evidence() {
        let f = RecoveryFixture::new();
        let original = f.write("original", &f.receipt("original", false));
        let original_bytes = fs::read(&original).unwrap();
        let clean = f.receipt("recovery", true);
        let cases = [
            ("workingDirectory", json!(f.env.root), "exact project"),
            (
                "commandFingerprint",
                json!(""),
                "commandFingerprint missing",
            ),
            (
                "projectFingerprint",
                json!(""),
                "projectFingerprint missing",
            ),
            ("exitCode", json!(1), "Recovery requires overall=ok"),
            ("terminated", json!(true), "Recovery requires overall=ok"),
            (
                "startedUtc",
                json!("invalid"),
                "valid ordered nonfuture timestamps",
            ),
            (
                "endedUtc",
                json!("2020-01-01T10:00:00Z"),
                "valid ordered nonfuture timestamps",
            ),
            (
                "startedUtc",
                json!("2020-01-01T10:30:00Z"),
                "strictly after ALL incident originals",
            ),
        ];
        for (field, invalid, expected) in cases {
            let mut receipt = clean.clone();
            receipt[field] = invalid;
            let evidence = f.write("recovery", &receipt);
            let bytes = fs::read(&evidence).unwrap();
            let out = f.resolve("recovery");
            assert_eq!(out.code, 1, "field {field}: {} {}", out.stdout, out.stderr);
            assert!(
                out.stderr.contains(expected),
                "field {field}: {}",
                out.stderr
            );
            assert!(!f.ledger().exists());
            assert_eq!(fs::read(evidence).unwrap(), bytes);
            assert_eq!(fs::read(&original).unwrap(), original_bytes);
        }
        f.write("recovery", &clean);
        let malformed = f
            .state
            .join(format!("TestRunGuard-result-{}-invalid.json", f.key));
        fs::write(&malformed, "{").unwrap();
        let out = f.resolve("recovery");
        assert_eq!(out.code, 1);
        assert!(out.stderr.contains("Malformed evidence"), "{}", out.stderr);
        assert_eq!(fs::read(&malformed).unwrap(), b"{");
        assert!(!f.ledger().exists());
    }
}
