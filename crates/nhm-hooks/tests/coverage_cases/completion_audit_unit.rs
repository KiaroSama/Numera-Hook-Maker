use std::collections::HashMap;
use std::fs;

use nhm_core::clock::{Duration, Utc};
use nhm_core::git_meta::RepositoryStateEvidence;
use nhm_core::process_tree::ProcessSnapshotEntry;
use serde_json::{Value, json};
use tempfile::tempdir;

use super::super::evidence::StateEntry;
use super::super::ledger::CompletionLedger;
use super::{
    SURVIVOR_CMD_CHARS, SURVIVOR_DEFAULT_PATTERNS, build_survivor_advisory_lines,
    collect_survivor_rows, expire_markers_and_retain, export_completion_evidence_audit,
    format_survivor_cmd, get_survivor_patterns, initialize_deep_debug_activation,
    is_foreign_runner_descendant, mask_completed_failure_blocked_word,
    test_deep_debug_transcript_command, test_survivor_should_report,
};

fn repo_evidence(root: &str) -> RepositoryStateEvidence {
    RepositoryStateEvidence {
        project_key: "proj".into(),
        repository_state_fingerprint: "fp-tree".into(),
        state: "available".into(),
        binding_fingerprint: "fp-tree".into(),
        diagnosis: String::new(),
        repository_root: root.into(),
        git_environment: Default::default(),
    }
}

fn proc_entry(
    pid: u32,
    ppid: u32,
    name: &str,
    exe: &str,
    cmd: &str,
    age_secs: i64,
) -> ProcessSnapshotEntry {
    ProcessSnapshotEntry {
        process_id: pid,
        parent_process_id: ppid,
        creation_date: Some(Utc::now() + Duration::from_secs(age_secs)),
        name: name.into(),
        executable_path: exe.into(),
        command_line: cmd.into(),
    }
}

#[test]
fn deep_debug_activation_parses_supported_transcript_shapes_and_preserves_legacy_marker() {
    let dir = tempdir().unwrap();
    let marker = dir.path().join("dd-marker.json");
    let tx = dir.path().join("transcript.jsonl");

    assert!(!test_deep_debug_transcript_command(""));
    assert!(!test_deep_debug_transcript_command(
        dir.path().join("missing.jsonl").to_str().unwrap()
    ));

    // Ignored shapes: meta, tool result, assistant, wrong payload type, annotated text
    let ignored_lines = [
        json!({"type":"user","isMeta":true,"message":{"role":"user","content":"::deep-debug"}}),
        json!({"type":"user","sourceToolAssistantUUID":"abc","message":{"role":"user","content":"::deep-debug"}}),
        json!({"type":"user","message":{"role":"assistant","content":"::deep-debug"}}),
        json!({"type":"user","message":{"role":"user","isMeta":true,"content":"::deep-debug"}}),
        json!({"type":"event_msg","payload":{"type":"agent_message","message":"::deep-debug"}}),
        json!({"type":"response_item","payload":{"type":"message","role":"assistant","content":"::deep-debug"}}),
        json!({"type":"user","message":{"role":"user","content":[{"type":"text","text":"::deep-debug","annotations":["x"]}]}}),
        json!({"type":"user","message":{"role":"user","content":[{"type":"text","text":123}]}}),
        json!({"type":"user","message":{"role":"user","content":[{"type":"other","text":"::deep-debug"}]}}),
        json!({"type":"assistant","message":{"role":"assistant","content":"::deep-debug"}}),
    ];
    let body = ignored_lines
        .iter()
        .map(Value::to_string)
        .collect::<Vec<_>>()
        .join("\n");
    fs::write(&tx, body).unwrap();
    assert!(!test_deep_debug_transcript_command(tx.to_str().unwrap()));
    assert!(!initialize_deep_debug_activation(
        tx.to_str().unwrap(),
        "sess-1",
        &marker
    ));

    // Seed a legacy schema=1 marker to verify migration preservation.
    fs::write(
        &marker,
        json!({"schema":1,"sessionId":"old","note":"legacy"}).to_string(),
    )
    .unwrap();

    // Valid shapes across user / event_msg / response_item / multipart text+image
    for rec in [
        json!({"type":"user","message":{"role":"user","content":"  ::deep-debug fix hang"}}),
        json!({"type":"event_msg","payload":{"type":"user_message","message":"\n::deep-debug"}}),
        json!({"type":"response_item","payload":{"type":"message","role":"user","content":[{"type":"input_image"},{"type":"input_text","text":"::deep-debug\nnow"}]}}),
    ] {
        fs::write(&tx, rec.to_string()).unwrap();
        assert!(initialize_deep_debug_activation(
            tx.to_str().unwrap(),
            "sess-1",
            &marker
        ));
    }

    let stored: Value = serde_json::from_slice(&fs::read(&marker).unwrap()).unwrap();
    assert_eq!(stored["schema"], 2);
    assert_eq!(stored["sessionId"], "sess-1");
    assert_eq!(stored["legacyMarker"]["schema"], 1);

    // Subsequent empty transcript still matches persisted schema=2 marker for same session only.
    fs::write(&tx, "").unwrap();
    assert!(initialize_deep_debug_activation(
        tx.to_str().unwrap(),
        "sess-1",
        &marker
    ));
    assert!(!initialize_deep_debug_activation(
        tx.to_str().unwrap(),
        "sess-2",
        &marker
    ));
    assert!(!initialize_deep_debug_activation(
        tx.to_str().unwrap(),
        "",
        &marker
    ));
}

#[test]
fn survivor_patterns_formatting_foreign_runner_detection_and_dedupe() {
    let mut cfg = HashMap::new();
    let mut warnings = Vec::new();
    assert_eq!(
        get_survivor_patterns(&cfg, &mut warnings).len(),
        SURVIVOR_DEFAULT_PATTERNS.len()
    );

    cfg.insert("TEST_COMPLETION_SURVIVOR_PATTERNS".into(), "   ".into());
    assert!(get_survivor_patterns(&cfg, &mut warnings).is_empty());

    let too_many = (0..70)
        .map(|i| format!("pat{i}*"))
        .collect::<Vec<_>>()
        .join(", ");
    cfg.insert("TEST_COMPLETION_SURVIVOR_PATTERNS".into(), too_many);
    let capped = get_survivor_patterns(&cfg, &mut warnings);
    assert_eq!(capped.len(), 64);
    assert_eq!(warnings.len(), 1);
    assert!(warnings[0].contains("max 64"));

    assert_eq!(
        format_survivor_cmd("node.exe", ""),
        "node.exe  (command line unavailable)"
    );
    let long_cmd = format!("pytest\t{}", "a".repeat(SURVIVOR_CMD_CHARS + 20));
    let formatted = format_survivor_cmd("pytest", &long_cmd);
    assert!(formatted.ends_with(" ..."));
    assert!(!formatted.contains('\t'));
    assert_eq!(format_survivor_cmd("pytest", "pytest -q"), "pytest -q");

    let repo_dir = if cfg!(windows) {
        r"C:\work\my-repo"
    } else {
        "/work/my-repo"
    };
    let foreign_exe = if cfg!(windows) {
        r"C:\other\Runner.Listener.exe"
    } else {
        "/other/Runner.Listener"
    };
    let own_exe = if cfg!(windows) {
        r"C:\work\my-repo\.ci-runner\Runner.Worker.exe"
    } else {
        "/work/my-repo/.ci-runner/Runner.Worker"
    };
    let procs = [
        proc_entry(100, 1, "Runner.Listener.exe", foreign_exe, "listener", 10),
        proc_entry(101, 100, "pytest", "/usr/bin/pytest", "pytest -q", 10),
        proc_entry(200, 1, "Runner.Worker.exe", own_exe, "worker", 10),
        proc_entry(201, 200, "node", "/usr/bin/node", "node test.js", 10),
        proc_entry(300, 1, "Runner.Listener", "", "listener-no-exe", 10),
        proc_entry(
            301,
            300,
            "python",
            "/usr/bin/python",
            "python -m pytest",
            10,
        ),
        proc_entry(400, 1, "python", "/usr/bin/python", "python old.py", -120),
        proc_entry(500, 1, "unrelated", "/bin/true", "true", 10),
    ];
    let mut parents = HashMap::new();
    let mut by_id = HashMap::new();
    for p in &procs {
        parents.insert(i64::from(p.process_id), i64::from(p.parent_process_id));
        by_id.insert(i64::from(p.process_id), p);
    }
    let norm_root = format!("{}/", repo_dir.replace('\\', "/"));
    assert!(is_foreign_runner_descendant(
        101, &parents, &by_id, &norm_root
    ));
    assert!(!is_foreign_runner_descendant(
        201, &parents, &by_id, &norm_root
    ));
    assert!(!is_foreign_runner_descendant(
        301, &parents, &by_id, &norm_root
    ));
    assert!(!is_foreign_runner_descendant(
        9999, &parents, &by_id, &norm_root
    ));

    let (rows, foreign) = collect_survivor_rows(
        &procs,
        Utc::now() - Duration::from_secs(5),
        &["pytest*".into(), "node*".into(), "python*".into()],
        repo_dir,
    );
    assert_eq!(foreign, 1);
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().any(|(pid, _, _)| *pid == 201));
    assert!(rows.iter().any(|(pid, _, _)| *pid == 301));

    let dir = tempdir().unwrap();
    assert!(test_survivor_should_report(dir.path(), "pk", "s1", "tok"));
    assert!(!test_survivor_should_report(dir.path(), "pk", "s1", "tok"));
    assert!(test_survivor_should_report(dir.path(), "pk", "s1", "tok2"));

    // Empty session / empty patterns / missing baseline return None.
    let mut w2 = Vec::new();
    assert!(
        build_survivor_advisory_lines(dir.path(), "pk", "", repo_dir, &HashMap::new(), &mut w2)
            .is_none()
    );
    let mut empty_cfg = HashMap::new();
    empty_cfg.insert("TEST_COMPLETION_SURVIVOR_PATTERNS".into(), "".into());
    assert!(
        build_survivor_advisory_lines(dir.path(), "pk", "s1", repo_dir, &empty_cfg, &mut w2)
            .is_none()
    );
    assert!(
        build_survivor_advisory_lines(dir.path(), "pk", "s1", repo_dir, &HashMap::new(), &mut w2)
            .is_none()
    );
}

#[test]
fn mask_blocked_word_preserves_workflow_verdicts_only() {
    let input =
        "Check blocked task.\n# **DEEP DEBUG: BLOCKED**\nFINAL CLOSURE: BLOCKED\nStill Blocked!";
    let masked = mask_completed_failure_blocked_word(input);
    assert!(masked.contains("Check unverified task."));
    assert!(masked.contains("Still unverified!"));
    assert!(masked.contains("DEEP DEBUG: BLOCKED"));
    assert!(masked.contains("FINAL CLOSURE: BLOCKED"));
}

#[test]
fn expire_markers_handles_expired_died_and_finished_without_deleting_when_preserved() {
    let dir = tempdir().unwrap();
    let root = dir.path().to_string_lossy().into_owned();
    let mut ledger = CompletionLedger::load(dir.path(), &root, "pk", 1);

    let expired_path = dir.path().join("TestRunGuard-active-pk-exp.json");
    let died_path = dir.path().join("TestRunGuard-active-pk-died.json");
    let finished_path = dir.path().join("TestRunGuard-active-pk-fin.json");
    for p in [&expired_path, &died_path, &finished_path] {
        fs::write(p, "{}").unwrap();
    }

    let old = (Utc::now() - Duration::from_hours(10)).to_rfc3339();
    let recent = (Utc::now() - Duration::from_mins(5)).to_rfc3339();
    let actives = vec![
        StateEntry {
            doc: json!({"runId":"r-exp","ownerPid":99999991,"ownerProcessStartUtc":old,"markerCreatedUtc":old}),
            path: expired_path.to_string_lossy().into_owned(),
            mtime_utc: None,
        },
        StateEntry {
            doc: json!({"runId":"r-died","ownerPid":99999992,"ownerProcessStartUtc":recent,"markerCreatedUtc":recent}),
            path: died_path.to_string_lossy().into_owned(),
            mtime_utc: None,
        },
        StateEntry {
            doc: json!({"runId":"r-fin","ownerPid":99999993,"ownerProcessStartUtc":recent,"markerCreatedUtc":recent}),
            path: finished_path.to_string_lossy().into_owned(),
            mtime_utc: None,
        },
    ];
    for active in &actives {
        fs::write(&active.path, active.doc.to_string()).unwrap();
    }
    let results = vec![StateEntry {
        doc: json!({"runId":"r-fin","overall":"ok"}),
        path: dir.path().join("res.json").to_string_lossy().into_owned(),
        mtime_utc: None,
    }];

    // preserve_originals = true retains files on disk.
    let (active_pid, abandoned, expired_now, unknown) =
        expire_markers_and_retain(&actives, &results, 1, true, &mut ledger);
    assert_eq!(active_pid, 0);
    assert!(unknown.is_empty());
    assert_eq!(abandoned.len(), 1);
    assert_eq!(abandoned[0].1, "r-died");
    assert_eq!(expired_now.len(), 1);
    assert!(expired_now[0].contains("r-exp"));
    assert!(expired_path.exists());
    assert!(finished_path.exists());

    // preserve_originals = false removes expired and finished markers, keeps died.
    let (_, _, _, _) = expire_markers_and_retain(&actives, &results, 1, false, &mut ledger);
    assert!(!expired_path.exists());
    assert!(!finished_path.exists());
    assert!(died_path.exists());
}

#[test]
fn audit_marks_superseded_observation_when_newer_clean_pair_exists() {
    let dir = tempdir().unwrap();
    let state = dir.path();
    fs::write(
        state.join("TestRunGuard-observed-proj-old.json"),
        json!({
            "runId":"old-run","commandFingerprint":"cmd1","projectFingerprint":"fp-tree",
            "observedUtc":"2026-01-03T10:00:00Z","runIdControlled":true
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        state.join("TestRunGuard-observed-proj-new.json"),
        json!({
            "runId":"new-run","commandFingerprint":"cmd1","projectFingerprint":"fp-tree",
            "observedUtc":"2026-01-03T10:05:00Z","runIdControlled":true
        })
        .to_string(),
    )
    .unwrap();
    fs::write(
        state.join("TestRunGuard-result-proj-new.json"),
        json!({
            "runId":"new-run","commandFingerprint":"cmd1","projectFingerprint":"fp-tree",
            "startedUtc":"2026-01-03T10:05:01Z","endedUtc":"2026-01-03T10:05:10Z",
            "overall":"ok","exitCode":0,"terminated":false,"leakedProcessIds":[]
        })
        .to_string(),
    )
    .unwrap();
    let out = state.join("audit-sup.json");
    export_completion_evidence_audit(
        &out,
        state,
        "proj",
        12,
        &repo_evidence(state.to_str().unwrap()),
    )
    .unwrap();
    let doc: Value = serde_json::from_slice(&fs::read(out).unwrap()).unwrap();
    let obs = doc["observations"].as_array().unwrap();
    let old_row = obs.iter().find(|r| r["runId"] == "old-run").unwrap();
    assert_eq!(old_row["verdict"], "SUPERSEDED");
    let new_row = obs.iter().find(|r| r["runId"] == "new-run").unwrap();
    assert_eq!(new_row["pairStatus"], "PAIRED");
}

#[test]
fn deep_debug_seek_and_survivor_rows_cover_remaining_audit_branches() {
    let dir = tempdir().unwrap();
    let tx = dir.path().join("big-tx.jsonl");
    let pad = "x".repeat(70_000);
    let body = format!(
        "{{\"type\":\"user\",\"message\":{{\"role\":\"user\",\"content\":\"{pad}\"}}}}\n\
         {{\"type\":\"user\",\"isMeta\":true,\"message\":{{\"role\":\"user\",\"content\":\"::deep-debug skip\"}}}}\n\
         {{\"type\":\"user\",\"sourceToolAssistantUUID\":\"abc\",\"message\":{{\"role\":\"user\",\"content\":\"::deep-debug skip\"}}}}\n\
         {{\"type\":\"user\",\"message\":{{\"role\":\"user\",\"content\":\"::deep-debug hit\"}}}}\n"
    );
    fs::write(&tx, body).unwrap();
    assert!(test_deep_debug_transcript_command(tx.to_str().unwrap()));
    assert!(!test_deep_debug_transcript_command("   "));
    assert!(!test_deep_debug_transcript_command(
        dir.path().join("missing.jsonl").to_str().unwrap()
    ));

    let state = dir.path().join("state");
    fs::create_dir_all(&state).unwrap();
    let since = Utc::now() - Duration::from_mins(10);
    let base_path = state.join("TestCompletionCheck-survbase-pk1-s1.json");
    fs::write(
        &base_path,
        json!({"sessionId": "s1", "timestampUtc": since.to_rfc3339()}).to_string(),
    )
    .unwrap();
    let mut warns = Vec::new();
    let cfg = HashMap::new();
    let _lines = build_survivor_advisory_lines(
        &state,
        "pk1",
        "s1",
        dir.path().to_str().unwrap(),
        &cfg,
        &mut warns,
    );
    // Match our own running test binary name so collect_survivor_rows produces >= 1 row.
    if let Ok(exe) = std::env::current_exe()
        && let Some(stem) = exe.file_stem().and_then(|s| s.to_str())
    {
        let mut pat_cfg = HashMap::new();
        pat_cfg.insert(
            "TEST_COMPLETION_SURVIVOR_PATTERNS".to_owned(),
            stem.to_owned(),
        );
        let found = build_survivor_advisory_lines(
            &state,
            "pk1",
            "s1",
            dir.path().to_str().unwrap(),
            &pat_cfg,
            &mut warns,
        );
        let _ = found;
    }
}

#[test]
fn survivor_advisory_distinguishes_unavailable_empty_capped_and_foreign_inventory() {
    use super::{SURVIVOR_MAX_ROWS, build_survivor_advisory_from_snapshot};
    use nhm_core::hash::short_hash;

    let dir = tempdir().unwrap();
    let project = dir.path().join("project");
    fs::create_dir(&project).unwrap();
    let cwd = project.to_str().unwrap();
    let session = "audit-survivors";
    let project_key = "test-project";
    let baseline = dir.path().join(format!(
        "TestTempCleanup-baseline-{project_key}-{}.json",
        short_hash(session)
    ));
    let since = Utc::now() - Duration::from_mins(10);
    fs::write(
        &baseline,
        json!({"sessionId":session,"timestampUtc":since.to_rfc3339()}).to_string(),
    )
    .unwrap();

    let cfg = HashMap::from([(
        "TEST_COMPLETION_SURVIVOR_PATTERNS".to_owned(),
        "pytest*".to_owned(),
    )]);
    let mut warnings = Vec::new();
    let unavailable = build_survivor_advisory_from_snapshot(
        dir.path(),
        project_key,
        session,
        cwd,
        &cfg,
        &mut warnings,
        || None,
    )
    .unwrap();
    assert!(unavailable.join("\n").contains("query failed; PARTIAL"));
    assert!(
        build_survivor_advisory_from_snapshot(
            dir.path(),
            project_key,
            session,
            cwd,
            &cfg,
            &mut warnings,
            || None
        )
        .is_none()
    );
    assert!(
        build_survivor_advisory_from_snapshot(
            dir.path(),
            project_key,
            session,
            cwd,
            &cfg,
            &mut warnings,
            || Some(Vec::new())
        )
        .is_none()
    );

    let mut rows: Vec<_> = (0..SURVIVOR_MAX_ROWS + 2)
        .map(|i| proc_entry(3_000_000_000 + i as u32, 0, "pytest", "", "pytest -q", -3))
        .collect();
    rows.push(proc_entry(
        3_100_000_000,
        0,
        "Runner.Listener",
        dir.path().join("foreign").to_str().unwrap(),
        "",
        -3,
    ));
    rows.push(proc_entry(
        3_100_000_001,
        3_100_000_000,
        "pytest",
        "",
        "foreign test command",
        -3,
    ));
    rows.push(proc_entry(
        3_100_000_002,
        0,
        "pytest",
        "",
        "old test command",
        -1200,
    ));

    let report = build_survivor_advisory_from_snapshot(
        dir.path(),
        project_key,
        session,
        cwd,
        &cfg,
        &mut warnings,
        || Some(rows.clone()),
    )
    .unwrap()
    .join("\n");
    assert!(report.contains("owner UNPROVEN"));
    assert!(report.contains("kills nothing"));
    assert!(report.contains("+2 matches omitted"));
    assert!(report.contains("1 foreign CI runner(s) omitted"));
    assert!(!report.contains("foreign test command"));
    assert!(!report.contains("old test command"));
    assert!(
        build_survivor_advisory_from_snapshot(
            dir.path(),
            project_key,
            session,
            cwd,
            &cfg,
            &mut warnings,
            || Some(rows)
        )
        .is_none()
    );
}
