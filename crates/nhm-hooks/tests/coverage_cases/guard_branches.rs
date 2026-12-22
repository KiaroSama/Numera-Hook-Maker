use super::*;

#[test]
fn guards_unit_branches_are_thoroughly_exercised() {
    let now = Utc::now();
    let snap = vec![
        ProcessSnapshotEntry {
            process_id: 500,
            parent_process_id: 1,
            creation_date: Some(now),
            name: "p".into(),
            executable_path: String::new(),
            command_line: String::new(),
        },
        ProcessSnapshotEntry {
            process_id: 501,
            parent_process_id: 1,
            creation_date: None,
            name: "p2".into(),
            executable_path: String::new(),
            command_line: String::new(),
        },
    ];
    let ts = now.to_rfc3339();
    assert!(test_active_marker_owner_live(
        &json!({"pid": "500", "ownerProcessStartUtc": ts}),
        &snap
    ));
    for dead in [
        json!({"ownerPid": 0, "ownerProcessStartUtc": ts}),
        json!({"ownerPid": "bad", "ownerProcessStartUtc": ts}),
        json!({"ownerPid": 500}),
        json!({"ownerPid": 999, "ownerProcessStartUtc": ts}),
        json!({"ownerPid": 501, "ownerProcessStartUtc": ts}),
        json!({"ownerPid": 500, "ownerProcessStartUtc": (now - Duration::from_secs(5)).to_rfc3339()}),
    ] {
        assert!(!test_active_marker_owner_live(&dead, &snap), "{dead}");
    }
    #[cfg(not(windows))]
    if let Some(live) = get_process_snapshot(5)
        && let Some(me) = live.iter().find(|e| e.process_id == std::process::id())
        && let Some(start) = me.creation_date
    {
        let bad_exe = json!({"ownerPid": me.process_id, "ownerProcessStartUtc": start.to_rfc3339(), "ownerExecutablePath": "/definitely/not/me"});
        assert!(!test_active_marker_owner_live(&bad_exe, &live));
    }

    let entries = vec![StateEntry {
        doc: json!({"ownerPid": 500, "ownerProcessStartUtc": ts, "runId": "R1", "projectFingerprint": "PF", "commandFingerprint": "CF"}),
        path: "a.json".into(),
        age_minutes: 0.1,
        mtime_utc: Some(now),
    }];
    assert!(get_deferring_active_run(&entries, "R1", "", "", None, &snap).is_some());
    assert!(get_deferring_active_run(&entries, "r1", "", "", None, &snap).is_none());
    assert!(
        get_deferring_active_run(&entries, "", "", "", Some(&json!({"runId": "R1"})), &snap)
            .is_some()
    );
    assert!(get_deferring_active_run(&entries, "", "cf", "pf", None, &snap).is_some());
    assert!(get_deferring_active_run(&entries, "", "", "pf", None, &snap).is_none());
    assert!(get_deferring_active_run(&entries, "r1", "", "", None, &[]).is_none());

    assert_eq!(get_bound_execution_session_id(&json!({})), "");
    assert_eq!(
        get_bound_execution_session_id(&json!({"session_id": "s1"})),
        ""
    );
    assert_eq!(
        get_bound_execution_session_id(
            &json!({"session_id": "s1", "tool_input": {"session_id": "", "sessionId": "exec-2", "client_session_id": "s1"}})
        ),
        "exec-2"
    );
    assert_eq!(
        get_bound_execution_session_id(
            &json!({"session_id": "s1", "tool_input": {"session_id": 99}})
        ),
        "99"
    );

    assert!(test_token_in("\"--headed\"", &["--headed"]) && !test_token_in("quiet", &["--headed"]));
    assert!(get_visible_invocation_finding(&[]).is_none());
    for silent in [
        "Start-Process pytest -Wait",
        "Start-Process pytest -NoNewWindow",
        "Start-Process pytest -WindowStyle Hidden",
    ] {
        assert!(
            get_visible_invocation_finding(&tokenize_command(silent)).is_none(),
            "{silent}"
        );
    }
    let sp = get_visible_invocation_finding(&tokenize_command(
        "Start-Process -FilePath pytest -ArgumentList '-q'",
    ))
    .unwrap();
    assert_eq!(sp.inner_tokens.unwrap().len(), 2);
    for vis in [
        "node --no-headless test.js",
        "cmd.exe /k start",
        "powershell.exe -NoExit",
    ] {
        assert!(
            get_visible_invocation_finding(&tokenize_command(vis)).is_some(),
            "{vis}"
        );
    }

    assert!(
        test_runner_image_token("other,Runner.Worker.exe") && test_runner_image_token("runner?*")
    );
    assert!(!test_runner_image_token("   "));
    assert!(
        test_runner_service_wildcard("actions.runner.foo?")
            && !test_runner_service_wildcard("actions.runner.exact")
    );
    assert_eq!(
        get_runner_segment_program_index(&tokenize_command(
            "& sudo -u root -x wsl -d Ubuntu --cd /a -- echo"
        )),
        11
    );
    assert_eq!(
        get_runner_segment_program_index(&tokenize_command("wsl -d Ubuntu")),
        0
    );
    assert_eq!(get_runner_segment_program_index(&tokenize_command("&")), -1);
    assert_eq!(get_runner_repository_slug("/opt/--My Repo--///"), "my-repo");
    assert!(get_runner_stop_replacement("", false).contains(".ci-runner-win\\*"));
    assert!(get_runner_stop_replacement(r"C:\a[b]*?'c", false).contains("`["));

    for cmd in [
        "stop-process -Name Runner*",
        "get-process Runner* | spps",
        "pkill -f runner.listener",
        "killall run.sh",
        "stop-service actions.runner.*",
        "get-service actions.runner.* | restart-service",
        "sc stop actions.runner.*",
        "net stop actions.runner.*",
        "systemctl kill actions.runner.*",
    ] {
        assert!(
            get_runner_stop_finding(&tokenize_command(cmd), "/opt/demo").is_some_and(|f| f.deny),
            "{cmd}"
        );
    }
    assert!(
        get_runner_stop_finding(
            &tokenize_command("pkill -f /srv/ci/runners/demo/run.sh"),
            "/opt/demo"
        )
        .is_none()
    );
    assert!(
        get_runner_stop_finding(&tokenize_command("wsl --terminate Ubuntu"), "/opt/demo")
            .is_some_and(|f| !f.deny)
    );
}
