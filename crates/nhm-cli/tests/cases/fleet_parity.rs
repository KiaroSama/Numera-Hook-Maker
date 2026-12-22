use crate::common::IsolatedEnv;
use nhm_manager::registry::storage::read_install_registry;
use std::fs;

#[test]
fn scoped_update_rechecks_markers_and_preserves_other_projects() {
    let env = IsolatedEnv::new();
    let tool = env.tool_root.to_str().unwrap();
    let other = env.root.join("other");
    fs::create_dir(&other).unwrap();
    let run = |args: &[&str]| env.run(&[args, &["--tool-root", tool]].concat(), "", None);
    for project in [&env.project, &other] {
        let result = run(&[
            "install",
            "--hook",
            "Session-Summary-Check",
            "--target-project",
            project.to_str().unwrap(),
            "--clients",
            "claude,codex",
        ]);
        assert_eq!(result.code, 0, "{}", result.stderr);
        fs::write(project.join(".codex/hooks.json"), "{}").unwrap();
    }
    let log = env.root.join("audit/log.txt");
    let preview = run(&[
        "update-fleet",
        "--only-project",
        if cfg!(windows) { "PROJECT" } else { "project" },
        "--compare",
        "--what-if",
        "--json",
        "--log-path",
        log.to_str().unwrap(),
    ]);
    assert_eq!(preview.code, 1, "{}", preview.stderr);
    let summary = preview.stdout_json().unwrap();
    assert_eq!(summary["totalManaged"], 1);
    assert_eq!(summary["mismatched"], 1);
    let counts = summary["comparison"]
        .as_object()
        .unwrap()
        .values()
        .next()
        .unwrap();
    assert_eq!(counts["registrations"], 2);
    assert_eq!(counts["files"], 2);
    assert_eq!(counts["missing"], 0);
    assert!(
        fs::read_to_string(log)
            .unwrap()
            .contains("update-registration")
    );
    let settings = env.project.join(".codex/hooks.json");
    assert_eq!(fs::read_to_string(&settings).unwrap(), "{}");
    let apply = run(&[
        "update-fleet",
        "--only-project",
        env.project.to_str().unwrap(),
        "--apply",
        "--compare",
        "--json",
    ]);
    assert_eq!(apply.code, 0, "{} {}", apply.stdout, apply.stderr);
    assert_eq!(apply.stdout_json().unwrap()["updated"], 1);
    assert_eq!(
        fs::read_to_string(other.join(".codex/hooks.json")).unwrap(),
        "{}"
    );
    let marker = env.tool_root.join("bin/version.txt");
    fs::write(marker, "version:2").unwrap();
    let check = |marker: &str| {
        run(&[
            "update-fleet",
            "--json",
            "--only-project",
            "project",
            "--marker",
            "version.txt",
            "--marker",
            marker,
        ])
    };
    assert_eq!(
        check("version.txt:version:2").stdout_json().unwrap()["current"],
        1
    );
    assert_eq!(
        check("version.txt:Version").stdout_json().unwrap()["stale"],
        1
    );
    assert_ne!(check("../outside").code, 0);
    assert_ne!(run(&["update-fleet", "--apply", "--what-if"]).code, 0);
    assert_ne!(
        run(&["update-fleet", "--apply", "--only-project", "absent"]).code,
        0
    );
    let failed = run(&[
        "update-fleet",
        "--apply",
        "--only-project",
        "project",
        "--marker",
        "missing",
        "--json",
    ]);
    assert_ne!(failed.code, 0);
    assert_eq!(failed.stdout_json().unwrap()["updated"], 0);
    assert_eq!(
        fs::read_to_string(other.join(".codex/hooks.json")).unwrap(),
        "{}"
    );
}

#[test]
fn selected_repair_previews_then_repairs_only_one_client() {
    let env = IsolatedEnv::new();
    let tool = env.tool_root.to_str().unwrap();
    let run = |args: &[&str]| env.run(&[args, &["--tool-root", tool]].concat(), "", None);
    let install = |timeout: &str| {
        run(&[
            "install",
            "--hook",
            "Ci-Status-Check",
            "--target-project",
            env.project.to_str().unwrap(),
            "--timeout",
            timeout,
        ])
    };
    for timeout in ["4", "601"] {
        assert_ne!(install(timeout).code, 0);
    }
    assert!(!env.project.join(".claude").exists());
    assert_eq!(install("120").code, 0);
    let reg = read_install_registry(&env.tool_root);
    let id = reg.installs[0].id();
    let codex = env.project.join(".codex/hooks.json");
    let claude = env.project.join(".claude/settings.local.json");
    for path in [&codex, &claude] {
        fs::write(path, "{}").unwrap();
    }
    let repair =
        |tail: &[&str]| run(&[&["repair", "--record-id", id, "--client"][..], tail].concat());
    assert_ne!(repair(&["opencode", "--apply"]).code, 0);
    assert_eq!(repair(&["codex"]).code, 0);
    assert_eq!(fs::read_to_string(&codex).unwrap(), "{}");
    assert_eq!(repair(&["codex", "--apply"]).code, 0);
    assert!(
        fs::read_to_string(codex)
            .unwrap()
            .contains("Ci-Status-Check")
    );
    assert_eq!(fs::read_to_string(claude).unwrap(), "{}");
}

#[test]
fn sync_install_validates_and_runs_only_its_bound_profile_and_config() {
    use serde_json::json;
    let env = IsolatedEnv::new();
    let src = env.root.join("source");
    fs::create_dir_all(src.join(".ai")).unwrap();
    fs::create_dir_all(env.project.join(".ai")).unwrap();
    fs::write(src.join(".ai/one.md"), "one").unwrap();
    let config = env.tool_root.join("alternate path.json");
    let path = config.to_str().unwrap();
    let hook = "Cross-Project-.ai-Knowledge-Sync";
    let install = |id: &str| {
        env.run(
            &[
                "install",
                "--hook",
                hook,
                "--target-project",
                env.project.to_str().unwrap(),
                "--tool-root",
                env.tool_root.to_str().unwrap(),
                "--config-path",
                path,
                "--profile",
                id,
                "--clients",
                "claude",
            ],
            "",
            None,
        )
    };
    assert_ne!(install("pair").code, 0);
    let route = json!({"id":"r","source":{"root":src,"name":"source"},"destination":{"root":env.project,"name":"dest"}});
    let cfg = json!({"defaults":{"initialSyncMode":"review"},"profiles":[{"id":"empty","name":"Empty","routes":[]},{"id":"pair","name":"Pair","routes":[route]}]});
    fs::write(&config, cfg.to_string()).unwrap();
    for id in ["missing", "empty"] {
        assert_ne!(install(id).code, 0);
    }
    assert!(!env.project.join(".claude").exists());
    let result = install("pair");
    assert_eq!(result.code, 0, "{}", result.stderr);
    let reg = read_install_registry(&env.tool_root);
    let record = reg.installs[0].as_managed().unwrap();
    let cmd = &record.clients["claude"].as_ref().unwrap().command;
    assert!(cmd.contains("--profile \"pair\" --config-path"));
    assert!(cmd.contains("alternate path.json"));
    let event=json!({"session_id":"sync","cwd":env.project,"hook_event_name":"SessionStart","source":"startup","profile":"pair"}).to_string();
    let launch = |profile: &str, route: &str| {
        env.run(
            &[
                "hook",
                hook,
                "--client",
                "claude",
                "--profile",
                profile,
                "--route",
                route,
                "--config-path",
                path,
            ],
            &event,
            None,
        )
    };
    let ignored = launch("empty", "r");
    assert_eq!(ignored.code, 0);
    assert!(!ignored.stdout.contains("one.md"));
    assert!(!launch("pair", "other").stdout.contains("one.md"));
    let active = launch("pair", "r");
    assert!(
        active.stdout.contains("one.md"),
        "{} {}",
        active.stdout,
        active.stderr
    );
    fs::write(&config, r#"{"profiles":[]}"#).unwrap();
    let skipped = env.run(
        &[
            "update-fleet",
            "--apply",
            "--json",
            "--tool-root",
            env.tool_root.to_str().unwrap(),
        ],
        "",
        None,
    );
    assert_eq!(skipped.stdout_json().unwrap()["skipped"], 1);
    fs::write(&config, cfg.to_string()).unwrap();
    let new = env.root.join("renamed");
    fs::rename(&env.project, &new).unwrap();
    let moved = env.run(
        &[
            "update-fleet",
            "--tool-root",
            env.tool_root.to_str().unwrap(),
            "--apply",
            "--compare",
        ],
        "",
        Some(&env.root),
    );
    assert_eq!(moved.code, 0, "{} {}", moved.stdout, moved.stderr);
    let cfg: serde_json::Value = serde_json::from_slice(&fs::read(&config).unwrap()).unwrap();
    let destination = cfg["profiles"][1]["routes"][0]["destination"]["root"]
        .as_str()
        .unwrap();
    assert_eq!(
        fs::canonicalize(destination).unwrap(),
        fs::canonicalize(new).unwrap()
    );
    let registry = read_install_registry(&env.tool_root);
    assert_eq!(
        fs::canonicalize(&registry.installs[0].as_managed().unwrap().config_path).unwrap(),
        fs::canonicalize(path).unwrap()
    );
}

#[test]
fn moved_project_requires_one_match_and_keeps_client_bindings() {
    let env = IsolatedEnv::new();
    let tool = env.tool_root.to_str().unwrap();
    let run = |args: &[&str]| {
        env.run(
            &[args, &["--tool-root", tool]].concat(),
            "",
            Some(&env.root),
        )
    };
    for (client, event, timeout) in [("claude", "SessionStart", "100"), ("codex", "Stop", "130")] {
        let install = run(&[
            "install",
            "--hook",
            "Session-Summary-Check",
            "--target-project",
            env.project.to_str().unwrap(),
            "--clients",
            client,
            "--events",
            event,
            "--timeout",
            timeout,
        ]);
        assert_eq!(install.code, 0, "{}", install.stderr);
    }
    let new = env.root.join("renamed");
    fs::rename(&env.project, &new).unwrap();
    let duplicate = env.root.join("copy/.codex");
    fs::create_dir_all(&duplicate).unwrap();
    fs::copy(new.join(".codex/hooks.json"), duplicate.join("hooks.json")).unwrap();
    let ambiguous = run(&["update-fleet", "--apply", "--json"]);
    assert_eq!(ambiguous.stdout_json().unwrap()["unreachable"], 1);
    fs::remove_file(duplicate.join("hooks.json")).unwrap();
    let preview = run(&["update-fleet", "--only-project", "renamed", "--json"]);
    assert_eq!(
        preview.stdout_json().unwrap()["relocations"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(!env.project.exists());
    let applied = run(&[
        "update-fleet",
        "--only-project",
        "project",
        "--apply",
        "--compare",
        "--json",
    ]);
    assert_eq!(applied.code, 0, "{} {}", applied.stdout, applied.stderr);
    let reg = read_install_registry(&env.tool_root);
    assert_eq!(reg.installs.len(), 1);
    let rec = reg.installs[0].as_managed().unwrap();
    assert_eq!(
        fs::canonicalize(&rec.target_project_root).unwrap(),
        fs::canonicalize(new).unwrap()
    );
    for (client, event, timeout) in [("claude", "SessionStart", 100), ("codex", "Stop", 130)] {
        let sub = rec.clients[client].as_ref().unwrap();
        assert_eq!(sub.events, [event]);
        assert_eq!(sub.timeout, timeout);
    }
}

#[test]
fn update_reports_invalid_bridge_without_erasing_other_settings() {
    let env = IsolatedEnv::new();
    let tool = env.tool_root.to_str().unwrap();
    let run = |args: &[&str]| env.run(&[args, &["--tool-root", tool]].concat(), "", None);
    let install = run(&[
        "install",
        "--hook",
        "Session-Summary-Check",
        "--clients",
        "claude",
        "--target-project",
        env.project.to_str().unwrap(),
    ]);
    assert_eq!(install.code, 0);
    let bridge = env.project.join(".agents/hooks.json");
    let malformed = r#"{"other": [ "#;
    fs::write(&bridge, malformed).unwrap();
    let result = run(&["update-fleet", "--apply", "--json"]);
    assert_ne!(result.code, 0);
    assert!(result.stdout.contains("Bridge sync failed"));
    assert_eq!(fs::read_to_string(bridge).unwrap(), malformed);
}

#[cfg(unix)]
#[test]
fn selected_repair_refuses_redirected_settings() {
    let env = IsolatedEnv::new();
    let tool = env.tool_root.to_str().unwrap();
    let run = |args: &[&str]| env.run(&[args, &["--tool-root", tool]].concat(), "", None);
    let install = run(&[
        "install",
        "--hook",
        "Ci-Status-Check",
        "--clients",
        "codex",
        "--target-project",
        env.project.to_str().unwrap(),
    ]);
    assert_eq!(install.code, 0);
    let reg = read_install_registry(&env.tool_root);
    let settings = env.project.join(".codex");
    let other = env.root.join("other");
    fs::rename(&settings, &other).unwrap();
    fs::write(other.join("hooks.json"), "{}").unwrap();
    std::os::unix::fs::symlink(&other, &settings).unwrap();
    let result = run(&[
        "repair",
        "--client",
        "codex",
        "--record-id",
        reg.installs[0].id(),
        "--apply",
    ]);
    assert_ne!(result.code, 0);
    assert_eq!(fs::read_to_string(other.join("hooks.json")).unwrap(), "{}");
}

#[test]
fn registration_drift_is_scoped_and_malformed_settings_survive_failed_repair() {
    let env = IsolatedEnv::new();
    let tool = env.tool_root.to_str().unwrap();
    let run = |args: &[&str]| env.run(&[args, &["--tool-root", tool]].concat(), "", None);
    let install = |client: &str, event: &str| {
        run(&[
            "install",
            "--hook",
            "Session-Summary-Check",
            "--clients",
            client,
            "--events",
            event,
            "--target-project",
            env.project.to_str().unwrap(),
        ])
    };
    assert_ne!(install("unknown", "Stop").code, 0);
    assert_ne!(install("codex", "UnknownEvent").code, 0);
    assert_eq!(install("codex", "Stop").code, 0);
    let path = env.project.join(".codex/hooks.json");
    let doc: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    for field in ["commandWindows", "type"] {
        let mut changed = doc.clone();
        changed["hooks"]["Stop"][0]["hooks"][0][field] = serde_json::json!("wrong");
        fs::write(&path, changed.to_string()).unwrap();
        let preview = run(&["update-fleet", "--compare"]);
        assert_eq!(preview.code, 1);
        assert!(preview.stderr.contains("registration drifted"));
    }
    let mut extra = doc.clone();
    extra["hooks"]["SessionStart"] = doc["hooks"]["Stop"].clone();
    fs::write(&path, extra.to_string()).unwrap();
    assert!(
        run(&["update-fleet", "--compare"])
            .stderr
            .contains("unexpected registration")
    );
    assert_eq!(run(&["update-fleet", "--apply", "--compare"]).code, 0);
    let refreshed: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    assert_eq!(refreshed["hooks"], doc["hooks"]);
    fs::write(&path, "{broken").unwrap();
    let failed = run(&["update-fleet", "--apply", "--json"]);
    assert_ne!(failed.code, 0);
    assert_eq!(failed.stdout_json().unwrap()["failed"], 1);
    assert_eq!(fs::read_to_string(path).unwrap(), "{broken");
}

#[cfg(unix)]
#[test]
fn alias_preview_keeps_original_then_apply_tracks_real_project_only() {
    let env = IsolatedEnv::new();
    let tool = env.tool_root.to_str().unwrap();
    let run = |args: &[&str]| {
        env.run(
            &[args, &["--tool-root", tool]].concat(),
            "",
            Some(&env.root),
        )
    };
    let installed = run(&[
        "install",
        "--hook",
        "Session-Summary-Check",
        "--target-project",
        env.project.to_str().unwrap(),
        "--clients",
        "codex",
    ]);
    assert_eq!(installed.code, 0);
    let real = env.root.join("real");
    fs::rename(&env.project, &real).unwrap();
    std::os::unix::fs::symlink(&real, &env.project).unwrap();
    let settings = real.join(".codex/hooks.json");
    let before = fs::read(&settings).unwrap();
    let preview = run(&["update-fleet", "--what-if"]);
    assert!(preview.stdout.contains("Relocation (preview)"));
    assert_eq!(fs::read(&settings).unwrap(), before);
    let apply = run(&[
        "update-fleet",
        "--only-project",
        "real",
        "--apply",
        "--compare",
    ]);
    assert_eq!(apply.code, 0, "{} {}", apply.stdout, apply.stderr);
    let registry = read_install_registry(&env.tool_root);
    assert_eq!(registry.installs.len(), 1);
    assert_eq!(
        registry.installs[0]
            .as_managed()
            .unwrap()
            .target_project_root,
        real.to_str().unwrap()
    );
    assert!(env.project.is_symlink());
    assert!(
        fs::read_to_string(settings)
            .unwrap()
            .contains("Session-Summary-Check")
    );
}
