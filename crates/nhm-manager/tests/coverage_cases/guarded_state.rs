use super::*;

fn sample_result(cwd: &str, run_id: &str) -> GuardedRunResult {
    GuardedRunResult {
        schema: 1,
        overall: "ok".to_owned(),
        file_name: "cargo".to_owned(),
        argument_count: 1,
        working_directory: cwd.to_owned(),
        run_id: run_id.to_owned(),
        project_key: derive_project_key(cwd),
        project_fingerprint: "f".repeat(64),
        repository_state: "available".to_owned(),
        repository_root: cwd.to_owned(),
        command_fingerprint: derive_command_fingerprint("cargo", &["test".to_owned()]),
        process_ownership: "owned".to_owned(),
        exit_code: Some(0),
        terminated: false,
        terminate_reason: String::new(),
        terminate_detail: String::new(),
        elapsed_seconds: 1.5,
        no_progress_seconds: 0.2,
        heartbeats: 2,
        peak_memory_mb: Some(12.5),
        cpu_seconds: Some(0.4),
        peak_tree_size: Some(1),
        memory_scope: "fixture".to_owned(),
        leaked_process_ids: Vec::new(),
        leaked_process_identities: Vec::new(),
        leak_check_complete: true,
        stdout_truncated: false,
        stderr_truncated: false,
        last_progress: "done".to_owned(),
        stdout_bytes: 10,
        stderr_bytes: 0,
        worker_budget: 2,
        started_utc: "2026-01-01T00:00:00Z".to_owned(),
        ended_utc: "2026-01-01T00:00:01Z".to_owned(),
    }
}

#[test]
fn derivations_markers_and_result_persistence_roundtrip() {
    let fp1 = derive_command_fingerprint("CARGO", &["test".to_owned()]);
    let fp2 = derive_command_fingerprint("cargo", &["test".to_owned()]);
    assert_eq!(fp1, fp2);
    assert_eq!(fp1.len(), 32);
    assert_eq!(derive_project_key("a/b/"), derive_project_key("a/b"));
    assert_eq!(
        derive_project_key("a/b") == derive_project_key("A/B"),
        cfg!(windows)
    );
    assert_eq!(derive_state_key("a/b/"), derive_project_key("a/b/"));
    assert_ne!(
        derive_safe_run_id("Run-12_AB"),
        derive_safe_run_id("Run12AB")
    );
    assert_ne!(derive_safe_run_id("---"), derive_safe_run_id("..."));
    assert!(!hookmaker_app_state_dir().as_os_str().is_empty());

    let tmp = tempfile::tempdir().unwrap();
    let cwd = tmp.path().to_string_lossy().into_owned();
    let res = sample_result(&cwd, "run-1");
    let marker = active_marker_path(tmp.path(), &cwd, "run-1");
    let payload = build_active_marker_payload(&res, 42);
    assert_eq!(payload["ownerPid"], 42);
    assert_eq!(payload["runId"], "run-1");
    write_active_marker(&marker, &payload).unwrap();
    assert!(marker.is_file());
    remove_active_marker(&marker);
    assert!(!marker.exists());
    remove_active_marker(&marker);

    let result_path = default_result_json(tmp.path(), &cwd, "run-1");
    write_guarded_result(&res, &result_path).unwrap();
    let loaded: GuardedRunResult =
        serde_json::from_slice(&fs::read(&result_path).unwrap()).unwrap();
    assert_eq!(loaded.run_id, "run-1");
    assert_eq!(loaded.command_fingerprint, fp1);
}
