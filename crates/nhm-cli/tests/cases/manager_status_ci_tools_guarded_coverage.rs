use crate::common::{IsolatedEnv, git_commit_all, init_git_repo};
use serde_json::json;
use std::fs;
use std::path::PathBuf;

#[test]
fn ci_evidence_reports_committed_inputs_and_budget_without_waiving_gate() {
    let env = IsolatedEnv::new();
    init_git_repo(&env.project);
    fs::create_dir_all(env.project.join(".github/workflows")).unwrap();
    fs::write(env.project.join("Guide.md"), "public guide").unwrap();
    fs::write(
        env.project.join(".env.fixture"),
        "SYNTHETIC_PROTECTED_MARKER",
    )
    .unwrap();
    fs::write(
        env.project.join(".github/workflows/local.yml"),
        "steps:\n  - uses: local/action\n  - run: echo Guide.md\n",
    )
    .unwrap();
    fs::write(env.project.join("Cargo.toml"), "[dependencies]\n").unwrap();
    fs::write(
        env.project.join("reader.rs"),
        "read_to_string(\"Guide.md\");\nread_dir(\"docs\");\ninclude_str!(\"Guide.md\");",
    )
    .unwrap();
    fs::write(env.project.join("package.json"), [0xff, 0xfe, 0x00]).unwrap();
    let staged = std::process::Command::new("git")
        .current_dir(&env.project)
        .args(["add", "-f", "--", ".env.fixture"])
        .output()
        .unwrap();
    assert!(staged.status.success());
    git_commit_all(&env.project, "add fixture inputs");
    let head = std::process::Command::new("git")
        .current_dir(&env.project)
        .args(["rev-parse", "HEAD"])
        .output()
        .unwrap();
    assert!(head.status.success());
    let sha = String::from_utf8_lossy(&head.stdout);
    fs::write(env.project.join("reader.rs"), "// uncommitted edit").unwrap();

    let invoke = |result: &std::path::Path, document: &str, max: &str| {
        env.run(
            &[
                "ci-evidence",
                "--project-root",
                env.project.to_str().unwrap(),
                "--commit",
                sha.trim(),
                "--document",
                document,
                "--result-path",
                result.to_str().unwrap(),
                "--tool-root",
                env.tool_root.to_str().unwrap(),
                "--max-candidates",
                max,
            ],
            "",
            None,
        )
    };
    let report_path = env.root.join("discovery.json");
    let scan = invoke(&report_path, "Guide.md", "20");
    assert_eq!(scan.code, 2, "{} {}", scan.stdout, scan.stderr);
    let bytes = fs::read(&report_path).unwrap();
    let report: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(report["discovery"], "partial");
    assert_eq!(report["gateWaived"], false);
    assert_eq!(report["verdict"], "UNKNOWN");
    assert_eq!(report["commit"], sha.trim());
    assert_eq!(report["coverage"]["protectedInputs"], 1);
    let inputs = report["inputs"].as_array().unwrap();
    assert!(!inputs.iter().any(|entry| entry["path"] == ".env.fixture"));
    assert!(!String::from_utf8_lossy(&bytes).contains("SYNTHETIC_PROTECTED_MARKER"));
    assert!(
        inputs.iter().any(|entry| {
            entry["path"] == "package.json" && entry["inspection"] == "unavailable"
        })
    );
    let reader = inputs
        .iter()
        .find(|row| row["path"] == "reader.rs")
        .unwrap();
    assert_eq!(
        reader["operations"],
        json!([
            {"line":1, "kind":"file-read"},
            {"line":2, "kind":"path-discovery"},
            {"line":3, "kind":"embedded-input"}
        ]),
    );
    let workflow = inputs
        .iter()
        .find(|row| row["path"] == ".github/workflows/local.yml")
        .unwrap();
    assert_eq!(
        workflow["operations"],
        json!([
            {"line":2, "kind":"workflow-action"},
            {"line":3, "kind":"workflow-command"}
        ]),
    );

    let limited = env.root.join("budget.json");
    assert_eq!(invoke(&limited, "Guide.md", "1").code, 2);
    let report: serde_json::Value = serde_json::from_slice(&fs::read(limited).unwrap()).unwrap();
    assert_eq!(report["coverage"]["inspected"], 1);
    assert!(
        report["inputs"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["inspection"] == "budget")
    );
    assert_eq!(invoke(&report_path, "Guide.md", "20").code, 1);
    assert_eq!(fs::read(report_path).unwrap(), bytes);
    let missing = env.root.join("no-report.json");
    assert_eq!(invoke(&missing, "Missing.md", "20").code, 1);
    assert!(!missing.exists());
}

#[test]
fn report_cost_preserves_missing_samples_and_prefers_stop_timeout() {
    let env = IsolatedEnv::new();
    let command = r#"pwsh -File "C:/fixture/Rules-Check.ps1""#;
    let settings = env.project.join(".claude");
    fs::create_dir(&settings).unwrap();
    fs::write(
        settings.join("settings.local.json"),
        json!({"hooks":{
            "SessionStart":[{"hooks":[{"command":command,"timeout":5}]}],
            "Stop":[{"hooks":[{"command":command,"timeout":0.5}]}]
        }})
        .to_string(),
    )
    .unwrap();
    let transcript = env.root.join("mixed.jsonl");
    let summary = json!({"subtype":"stop_hook_summary","hookInfos":[
        {"command":command,"durationMs":100},
        {"command":command,"durationMs":500},
        {"command":command,"durationMs":900},
        {"command":command},
        {}
    ]});
    fs::write(
        &transcript,
        format!("not a summary\n{{\"subtype\":\"stop_hook_summary\"}}\n{{broken stop_hook_summary\n{summary}\n"),
    ).unwrap();
    let args = [
        "report-cost",
        "--transcript-path",
        transcript.to_str().unwrap(),
    ];
    let json_args = [args[0], args[1], args[2], "--json"];
    let result = env.run(&json_args, "", None);
    assert_eq!(result.code, 0, "{}", result.stderr);
    let output = result.stdout_json().unwrap();
    assert_eq!(output["FilesRead"], 1);
    assert_eq!(output["RecordCount"], 1);
    assert_eq!(output["SkippedLines"], 2);
    let rows = output["Rows"].as_array().unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["Hook"], "Rules-Check");
    assert_eq!(rows[0]["Count"], 4);
    assert_eq!(rows[0]["NoDuration"], 1);
    assert_eq!(rows[0]["MedianMs"].as_f64(), Some(500.0));
    assert_eq!(rows[0]["P95Ms"].as_f64(), Some(900.0));
    assert_eq!(rows[0]["MaxMs"].as_f64(), Some(900.0));
    assert_eq!(rows[0]["TimeoutSeconds"].as_f64(), Some(0.5));
    assert_eq!(rows[0]["AtOrOverTimeout"], 2);
    assert_eq!(rows[1]["Hook"], "(other)");
    assert!(rows[1]["MedianMs"].is_null());
    let text = env.run(&args, "", None);
    assert_eq!(text.code, 0);
    assert!(text.stdout.contains("Rules-Check"));
    assert!(text.stdout.contains("skipped lines: 2"));
}

#[test]
#[cfg(unix)]
fn report_cost_discovers_only_newest_project_transcripts() {
    use std::fs::{File, FileTimes};
    use std::time::{Duration, SystemTime};

    let env = IsolatedEnv::new();
    let project = env.project.to_str().unwrap();
    let args = [
        "report-cost",
        "--project-root",
        project,
        "--newest",
        "1",
        "--json",
    ];
    let absent = env.run(&args, "", None);
    assert_eq!(absent.code, 0, "{}", absent.stderr);
    assert!(absent.stdout.contains("No transcript folder found"));

    let folder_name: String = project
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect();
    let folder = env.home_dir.join(".claude/projects").join(folder_name);
    fs::create_dir_all(folder.join("directory.jsonl")).unwrap();
    let put = |name, duration, age| {
        let path = folder.join(name);
        let sample = json!({"subtype":"stop_hook_summary","hookInfos":[
            {"command":"pwsh -File 'Example.ps1'","durationMs":duration}
        ]});
        fs::write(&path, format!("{sample}\n")).unwrap();
        File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_times(
                FileTimes::new().set_modified(SystemTime::UNIX_EPOCH + Duration::from_secs(age)),
            )
            .unwrap();
    };
    put("old.jsonl", 200, 1_600_000_000);
    put("new.JSONL", 800, 1_600_010_000);
    put("ignore.txt", 999, 1_600_020_000);
    let newest = env.run(&args, "", None);
    assert_eq!(newest.code, 0, "{}", newest.stderr);
    let data = newest.stdout_json().unwrap();
    assert_eq!(data["FilesRead"], 1);
    assert_eq!(data["RecordCount"], 1);
    assert_eq!(data["Rows"][0]["Hook"], "Example");
    assert_eq!(data["Rows"][0]["MaxMs"].as_f64(), Some(800.0));
    let all = env.run(
        &[
            "report-cost",
            "--project-root",
            project,
            "--newest",
            "10",
            "--json",
        ],
        "",
        None,
    );
    let data = all.stdout_json().expect(&all.stderr);
    assert_eq!(data["FilesRead"], 2);
    assert_eq!(data["Rows"][0]["MedianMs"].as_f64(), Some(500.0));
}

#[test]
fn report_cost_reports_missing_paths_and_empty_transcripts_distinctly() {
    let env = IsolatedEnv::new();
    let transcript = env.root.join("empty.jsonl");
    let path = transcript.to_str().unwrap();
    let args = ["report-cost", "--transcript-path", path];
    let absent = env.run(&args, "", None);
    assert_eq!(absent.code, 1);
    assert!(absent.stderr.contains("Transcript file not found"));
    fs::write(
        &transcript,
        "{\"subtype\":\"other\",\"text\":\"stop_hook_summary\"}\n",
    )
    .unwrap();
    let empty = env.run(&args, "", None);
    assert_eq!(empty.code, 0, "{}", empty.stderr);
    assert!(empty.stdout.contains("No stop_hook_summary records found."));
    let json = env
        .run(
            &["report-cost", "--transcript-path", path, "--json"],
            "",
            None,
        )
        .stdout_json()
        .unwrap();
    assert_eq!(json["FilesRead"], 1);
    assert_eq!(json["SkippedLines"], 0);
    assert_eq!(json["RecordCount"], 0);
    assert_eq!(json["Rows"], serde_json::json!([]));
}

fn scan_status_fixture(
    env: &IsolatedEnv,
    root: &std::path::Path,
    options: &[&str],
) -> serde_json::Value {
    scan_status_with_exit(env, root, options, 0)
}

fn scan_status_with_exit(
    env: &IsolatedEnv,
    root: &std::path::Path,
    options: &[&str],
    expected: i32,
) -> serde_json::Value {
    let report = env.root.join("reports/status.json");
    let result_path = report.to_string_lossy();
    let tool_root = env.tool_root.to_string_lossy();
    let scan_root = root.to_string_lossy();
    let mut args = vec![
        "status",
        "--scan-root",
        &scan_root,
        "--result-path",
        &result_path,
        "--tool-root",
        &tool_root,
    ];
    args.extend_from_slice(options);
    let output = env.run(&args, "", None);
    assert_eq!(output.code, expected, "{}", output.stderr);
    serde_json::from_slice(&fs::read(report).unwrap()).unwrap()
}

fn write_status_settings(
    project: &std::path::Path,
    relative_path: &str,
    settings: &serde_json::Value,
) -> PathBuf {
    let path = project.join(relative_path);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, settings.to_string()).unwrap();
    path
}

#[test]
fn status_groups_inert_client_registrations_and_prunes_dependency_directories() {
    let env = IsolatedEnv::new();
    let claude = json!({"hooks": {
        "Stop": [{"hooks": [{"type": "command", "command": "external-note-helper.exe"}]}],
        "SessionStart": [{"matcher": "startup", "hooks": [
            {"type": "command", "commandWindows": "external-note-helper.exe"}
        ]}]
    }});
    let codex = json!({"hooks": {
        "SessionStart": [{"hooks": [
            {"type": "command", "command": "external-catalog-helper.exe"}
        ]}]
    }});
    let claude_path = write_status_settings(&env.project, ".claude/settings.local.json", &claude);
    let codex_path = write_status_settings(&env.project, ".codex/hooks.json", &codex);
    let excluded = env.project.join("node_modules/example");
    write_status_settings(&excluded, ".claude/settings.local.json", &claude);
    let before = [
        fs::read(&claude_path).unwrap(),
        fs::read(&codex_path).unwrap(),
    ];
    let report = scan_status_fixture(&env, &env.project, &["--no-persist"]);
    assert_eq!(report["overall"], "partial", "{report}");
    assert_eq!(report["coverage"]["complete"], false);
    assert_eq!(report["coverage"]["prunedNames"], json!(["node_modules"]));
    assert_eq!(report["counts"]["settingsFiles"], 2);
    assert_eq!(report["counts"]["logicalHooks"], 2);
    let findings = report["findings"].as_array().unwrap();
    let summary = findings
        .iter()
        .find(|f| f["hookType"] == "ClaudeRegistration")
        .unwrap();
    assert_eq!(summary["managedBy"], "external");
    assert_eq!(summary["removalPolicy"], "unavailable");
    assert_eq!(
        summary["clients"][0]["events"],
        json!(["SessionStart", "Stop"])
    );
    assert_eq!(
        summary["clients"][0]["commandFieldNames"],
        json!(["command", "commandWindows"])
    );
    assert_eq!(
        summary["clients"][0]["parsedTargets"],
        json!(["external-note-helper.exe"])
    );
    assert!(
        findings
            .iter()
            .any(|f| f["hookType"] == "CodexRegistration")
    );
    assert!(!env.state_dir.join("install-registry.d").exists());
    assert_eq!(
        [
            fs::read(claude_path).unwrap(),
            fs::read(codex_path).unwrap()
        ],
        before
    );
}

#[test]
fn status_marks_absent_records_only_after_a_complete_scan_of_their_root() {
    let env = IsolatedEnv::new();
    let nested = env.project.join("src/nested");
    let sibling = env.root.join("project-other");
    let settings = json!({"hooks": {"Stop": [{"hooks": [
        {"type": "command", "command": "external-note-helper.exe"}
    ]}]}});
    let path = write_status_settings(&nested, ".claude/settings.local.json", &settings);
    write_status_settings(&sibling, ".claude/settings.local.json", &settings);
    let initial = scan_status_fixture(&env, &env.project, &[]);
    let siblings = scan_status_fixture(&env, &sibling, &[]);
    assert_eq!(initial["recordsAdded"], 1, "{initial}");
    assert_eq!(siblings["recordsAdded"], 1, "{siblings}");
    let record_path = |report: &serde_json::Value| {
        let id = report["findings"][0]["id"].as_str().unwrap();
        env.state_dir
            .join("install-registry.d")
            .join(format!("{id}.json"))
    };
    let record = |path: &std::path::Path| -> serde_json::Value {
        serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
    };
    let nested_record = record_path(&initial);
    let sibling_record = record_path(&siblings);
    let first = record(&nested_record);
    assert_eq!(first["status"], "active");
    fs::remove_file(&path).unwrap();
    let partial = scan_status_fixture(&env, &env.project, &["--max-depth", "1"]);
    assert_eq!(partial["overall"], "partial", "{partial}");
    assert_eq!(partial["coverage"]["complete"], false);
    assert_eq!(partial["recordsUpdated"], 0);
    assert_eq!(record(&nested_record)["status"], "active");
    let complete = scan_status_fixture(&env, &env.project, &[]);
    assert_eq!(complete["coverage"]["complete"], true);
    assert_eq!(complete["recordsUpdated"], 1, "{complete}");
    assert_eq!(record(&nested_record)["status"], "notSeen");
    assert_eq!(record(&sibling_record)["status"], "active");
    write_status_settings(&nested, ".claude/settings.local.json", &settings);
    let reappeared = scan_status_fixture(&env, &env.project, &[]);
    assert_eq!(reappeared["recordsUpdated"], 1, "{reappeared}");
    assert_eq!(record(&nested_record)["status"], "active");
    assert_eq!(
        record(&nested_record)["firstSeenUtc"],
        nhm_manager::registry::model::normalize_utc_timestamp(
            first["firstSeenUtc"].as_str().unwrap()
        )
    );
}

#[test]
fn status_reports_findings_without_overwriting_an_unreadable_registry() {
    let env = IsolatedEnv::new();
    let registry = env.state_dir.join("install-registry.json");
    fs::write(&registry, b"not-json").unwrap();
    write_status_settings(
        &env.project,
        ".claude/settings.local.json",
        &json!({"hooks": {"Stop": [{"hooks": [{"command": "external-note-helper.exe"}]}]}}),
    );
    let report = scan_status_with_exit(&env, &env.project, &[], 1);
    assert_eq!(report["persisted"], false);
    assert_eq!(report["overall"], "partial");
    assert_eq!(report["counts"]["logicalHooks"], 1, "{report}");
    assert_eq!(report["recordsAdded"], 0);
    assert!(
        report["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|warning| {
                warning
                    .as_str()
                    .unwrap()
                    .contains("no scan results were persisted")
            }),
        "{report}"
    );
    assert_eq!(fs::read(registry).unwrap(), b"not-json");
    assert!(!env.state_dir.join("install-registry.d").exists());
}

#[test]
fn status_surfaces_malformed_settings_and_keeps_other_findings_visible() {
    let env = IsolatedEnv::new();
    let invalid = env.project.join(".claude/settings.local.json");
    fs::create_dir_all(invalid.parent().unwrap()).unwrap();
    fs::write(&invalid, b"{").unwrap();
    write_status_settings(
        &env.project,
        ".codex/hooks.json",
        &json!({"hooks": {"Stop": [{"hooks": [{"command": "external-note-helper.exe"}]}]}}),
    );
    let report = scan_status_fixture(&env, &env.project, &["--no-persist"]);
    assert_eq!(report["overall"], "partial", "{report}");
    assert_eq!(report["counts"]["settingsFiles"], 2);
    assert_eq!(report["counts"]["logicalHooks"], 1);
    assert_eq!(report["findings"][0]["hookType"], "CodexRegistration");
    assert!(
        report["warnings"].as_array().unwrap().iter().any(|entry| {
            let text = entry.as_str().unwrap();
            text.contains("Invalid JSON") && text.contains("settings.local.json")
        }),
        "{report}"
    );
    assert_eq!(fs::read(invalid).unwrap(), b"{");
}
