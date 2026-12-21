use crate::common::{IsolatedEnv, init_git_repo};
use nhm_manager::registry::storage::read_install_registry;
use std::fs;

#[test]
fn install_repair_and_uninstall_single_and_native_pre_push_roundtrip() {
    let env = IsolatedEnv::new();
    init_git_repo(&env.project);

    // Pre-existing non-NHM pre-push hook should be preserved as .hookmaker-existing and restored.
    let hooks_dir = env.project.join(".git").join("hooks");
    fs::create_dir_all(&hooks_dir).expect("hooks dir");
    let pre_push = hooks_dir.join("pre-push");
    fs::write(&pre_push, "#!/bin/sh\necho user-custom-hook\n").expect("existing pre-push");

    let tr = env.tool_root.to_string_lossy().into_owned();
    let proj = env.project.to_string_lossy().into_owned();

    let inst = env.run(
        &[
            "install",
            "--hook",
            "Ignore-Rules-Check",
            "--scope",
            "project",
            "--target-project",
            &proj,
            "--clients",
            "claude,codex",
            "--tool-root",
            &tr,
        ],
        "",
        None,
    );
    assert_eq!(inst.code, 0, "stderr: {}", inst.stderr);

    // Verify native git wrapper replaced pre-push and preserved old one.
    let wrapper_body = fs::read_to_string(&pre_push).expect("wrapper");
    assert!(wrapper_body.contains("# Numera Hook Maker: Ignore-Rules-Check"));
    assert!(hooks_dir.join("pre-push.hookmaker-existing").is_file());

    // Verify Claude & Codex settings files were created.
    assert!(
        env.project
            .join(".claude")
            .join("settings.local.json")
            .is_file()
    );
    assert!(env.project.join(".codex").join("hooks.json").is_file());

    // Verify Antigravity and OpenCode upstream bridges were auto-installed too!
    assert!(env.project.join(".agents").join("hooks.json").is_file());
    assert!(
        env.project
            .join(".opencode")
            .join("plugins")
            .join("numera-hook-maker-bridge")
            .join("index.js")
            .is_file()
    );

    let reg = read_install_registry(&env.tool_root);
    assert_eq!(reg.installs.len(), 1);
    let rec_id = reg.installs[0].id().to_owned();

    // Repair should succeed cleanly.
    let rep = env.run(
        &["repair", "--record-id", &rec_id, "--tool-root", &tr],
        "",
        None,
    );
    assert_eq!(rep.code, 0, "repair stderr: {}", rep.stderr);

    // Uninstall removes settings handlers, removes empty upstream bridges, and restores user pre-push.
    let uninst = env.run(
        &["uninstall", "--record-id", &rec_id, "--tool-root", &tr],
        "",
        None,
    );
    assert_eq!(uninst.code, 0, "uninstall stderr: {}", uninst.stderr);

    let restored = fs::read_to_string(&pre_push).expect("restored");
    assert!(restored.contains("user-custom-hook"));
    assert!(!hooks_dir.join("pre-push.hookmaker-existing").exists());
    assert!(!env.project.join(".agents").join("hooks.json").exists());
    assert!(
        !env.project
            .join(".opencode")
            .join("plugins")
            .join("numera-hook-maker-bridge")
            .exists()
    );
    assert!(read_install_registry(&env.tool_root).installs.is_empty());
}

#[test]
fn legacy_registry_is_migrated_with_both_installs_and_keeps_source_bytes() {
    use nhm_manager::registry::storage::{
        get_install_registry_dir, get_install_registry_path, record_path,
    };

    let env = IsolatedEnv::new();
    let tr = env.tool_root.to_str().unwrap();
    let project = env.project.to_str().unwrap();
    let install = |hook: &str| {
        let out = env.run(
            &[
                "install",
                "--hook",
                hook,
                "--scope",
                "project",
                "--target-project",
                project,
                "--clients",
                "codex",
                "--tool-root",
                tr,
            ],
            "",
            None,
        );
        assert_eq!(out.code, 0, "{}\n{}", out.stdout, out.stderr);
    };

    install("Rules-Check");
    let existing = read_install_registry(&env.tool_root);
    assert_eq!(existing.installs.len(), 1);
    let id = existing.installs[0].id().to_owned();
    let legacy_path = get_install_registry_path(&env.tool_root);
    let mut legacy_bytes = vec![0xef, 0xbb, 0xbf];
    legacy_bytes.extend(serde_json::to_vec_pretty(&existing).unwrap());
    fs::remove_dir_all(get_install_registry_dir(&env.tool_root)).unwrap();
    fs::write(&legacy_path, &legacy_bytes).unwrap();

    install("Utf8-Encoding-Check");
    let migrated = read_install_registry(&env.tool_root);
    assert_eq!(migrated.installs.len(), 2);
    assert!(migrated.installs.iter().any(|r| r.id() == id));
    for record in &migrated.installs {
        assert!(record_path(&env.tool_root, record.id()).unwrap().is_file());
    }
    assert_eq!(fs::read(legacy_path).unwrap(), legacy_bytes);
}

#[test]
fn registry_restores_a_saved_generation_and_keeps_failed_bytes_separate() {
    use nhm_manager::registry::{
        model::RegistryStateKind,
        storage::{
            REGISTRY_META_NAME, REGISTRY_TX_NAME, get_install_registry_dir, get_install_state_dir,
            read_install_registry_state, restore_registry_journal,
        },
    };

    let env = IsolatedEnv::new();
    let state = get_install_state_dir(&env.tool_root);
    let active = get_install_registry_dir(&env.tool_root);
    assert_eq!(
        read_install_registry_state(&env.tool_root).state,
        RegistryStateKind::Missing
    );
    assert!(!restore_registry_journal(&env.tool_root).unwrap());
    let generation = "d".repeat(32);
    let saved = state.join(format!("install-registry-backup-{generation}.d"));
    fs::create_dir_all(&saved).unwrap();
    fs::create_dir_all(&active).unwrap();
    let original = br#"{"version":1}"#;
    let interrupted = br#"{"version":2}"#;
    fs::write(saved.join(REGISTRY_META_NAME), original).unwrap();
    fs::write(active.join(REGISTRY_META_NAME), interrupted).unwrap();
    let tx = state.join(REGISTRY_TX_NAME);
    fs::write(
        &tx,
        serde_json::to_vec(&serde_json::json!({
            "schema":1, "generation":generation, "hadDirectory":true,
            "beforeFiles":[{"name":REGISTRY_META_NAME,"sha256":nhm_core::hash::sha256_hex(original)}],
            "expectedFiles":[], "expectedRecords":[]
        }))
        .unwrap(),
    )
    .unwrap();

    let previous = read_install_registry_state(&env.tool_root);
    assert_eq!(previous.state, RegistryStateKind::Ok);
    assert_eq!(previous.registry.version, 1);
    assert!(previous.warning.contains("Previous committed snapshot"));
    assert!(restore_registry_journal(&env.tool_root).unwrap());
    assert_eq!(
        read_install_registry_state(&env.tool_root).state,
        RegistryStateKind::Ok
    );
    assert_eq!(fs::read(active.join(REGISTRY_META_NAME)).unwrap(), original);
    assert!(!tx.exists());
    assert!(!saved.exists());
    let quarantines = fs::read_dir(state)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("install-registry-failed-")
        })
        .collect::<Vec<_>>();
    assert_eq!(quarantines.len(), 1);
    assert_eq!(
        fs::read(quarantines[0].path().join(REGISTRY_META_NAME)).unwrap(),
        interrupted
    );
}
