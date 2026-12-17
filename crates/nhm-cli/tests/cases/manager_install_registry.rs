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
