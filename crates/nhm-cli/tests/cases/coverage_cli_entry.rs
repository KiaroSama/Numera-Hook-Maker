use crate::common::{IsolatedEnv, git_commit_all, init_git_repo};
use std::fs;
use std::path::PathBuf;

#[test]
fn cli_verify_binary_accepts_valid_elf64_and_rejects_bad_inputs() {
    let env = IsolatedEnv::new();
    let logo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../assets/logo.png");
    let logo_bytes = fs::read(&logo).expect("read logo");

    let mut elf = vec![0u8; 64];
    elf[0..4].copy_from_slice(&[0x7F, b'E', b'L', b'F']);
    elf[4] = 2;
    elf[5] = 1;
    elf[18..20].copy_from_slice(&0x003Eu16.to_le_bytes());
    elf.extend_from_slice(&logo_bytes);
    let bin = env.root.join("fake-linux-x64");
    fs::write(&bin, &elf).expect("write elf");

    let ok = env.run(
        &[
            "verify-binary",
            "--executable",
            bin.to_str().expect("bin"),
            "--target",
            "linux-x64",
            "--logo",
            logo.to_str().expect("logo"),
        ],
        "",
        None,
    );
    assert_eq!(ok.code, 0, "stderr: {}", ok.stderr);
    assert!(ok.stdout.contains("Verified"), "stdout: {}", ok.stdout);

    let bad = env.run(
        &[
            "verify-binary",
            "--executable",
            bin.to_str().expect("bin"),
            "--target",
            "bogus-target",
            "--logo",
            logo.to_str().expect("logo"),
        ],
        "",
        None,
    );
    assert_eq!(bad.code, 1);
    assert!(
        bad.stderr.contains("Unsupported target"),
        "stderr: {}",
        bad.stderr
    );
}

#[test]
fn cli_relocate_covers_empty_selection_cancel_and_direct_paths() {
    let env = IsolatedEnv::new();
    let cfg = env.tool_root.join("sync-hooks.json");
    fs::write(&cfg, r#"{"groups":{}}"#).expect("write cfg");

    let empty = env.run(
        &[
            "relocate",
            "--tool-root",
            env.tool_root.to_str().expect("tool root"),
            "--config-path",
            cfg.to_str().expect("cfg"),
        ],
        "",
        None,
    );
    assert_eq!(empty.code, 0, "{}", empty.stderr);
    assert!(
        empty.stdout.contains("No relocation candidates found."),
        "{}",
        empty.stdout
    );

    let old_root = env.root.join("old-proj");
    let new_root = env.root.join("new-proj");
    fs::create_dir_all(&new_root).expect("new root");
    let direct = env.run(
        &[
            "relocate",
            "--tool-root",
            env.tool_root.to_str().expect("tool root"),
            "--config-path",
            cfg.to_str().expect("cfg"),
            "--old-root",
            old_root.to_str().expect("old"),
            "--new-root",
            new_root.to_str().expect("new"),
        ],
        "",
        None,
    );
    assert_eq!(direct.code, 0, "{}", direct.stderr);
    assert!(direct.stdout.contains("Relocated "), "{}", direct.stdout);
}

#[test]
fn cli_uninstall_discovered_repair_and_ci_review_error_paths() {
    let env = IsolatedEnv::new();
    let tr = env.tool_root.to_str().expect("tool root");

    let disc = env.run(
        &[
            "uninstall-discovered",
            "--record-id",
            "missing-record-id",
            "--tool-root",
            tr,
        ],
        "",
        None,
    );
    assert_eq!(disc.code, 1);
    assert!(!disc.stderr.trim().is_empty());

    let repair = env.run(
        &[
            "repair",
            "--record-id",
            "missing-record-id",
            "--tool-root",
            tr,
        ],
        "",
        None,
    );
    assert_eq!(repair.code, 1);

    let policy = env.root.join("ci-policy.json");
    fs::write(&policy, "{}").expect("write policy");
    let review = env.run(
        &[
            "ci-review",
            "--record-id",
            "missing",
            "--client",
            "claude",
            "--policy-path",
            policy.to_str().expect("policy"),
            "--repository",
            "owner/repo",
            "--commit",
            "1111111111111111111111111111111111111111",
            "--branch",
            "main",
            "--expected-policy-hash",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "--tool-root",
            tr,
        ],
        "",
        None,
    );
    assert_ne!(review.code, 0);
    assert!(!review.stderr.trim().is_empty());
}

#[test]
fn cli_repo_trust_wizard_exit_fleet_text_and_guarded_bad_json() {
    let env = IsolatedEnv::new();
    let tr = env.tool_root.to_str().expect("tool root");
    init_git_repo(&env.project);
    fs::write(env.project.join("a.txt"), "ok\n").expect("write a");
    git_commit_all(&env.project, "init");
    let proj = env.project.to_str().expect("proj");

    // repo-trust invalid combo returns exit code 3.
    let invalid = env.run(
        &["repo-trust", "--project-root", proj, "--tool-root", tr],
        "",
        None,
    );
    assert_eq!(invalid.code, 3);
    assert!(invalid.stderr.contains("Choose exactly one"));

    let approve = env.run(
        &[
            "repo-trust",
            "--project-root",
            proj,
            "--approve",
            "--owner-confirmed",
            "--tool-root",
            tr,
        ],
        "",
        None,
    );
    assert_eq!(approve.code, 0, "{}", approve.stderr);

    let status = env.run(
        &[
            "repo-trust",
            "--project-root",
            proj,
            "--status",
            "--tool-root",
            tr,
        ],
        "",
        None,
    );
    assert_eq!(status.code, 0, "{}", status.stderr);

    let revoke = env.run(
        &[
            "repo-trust",
            "--project-root",
            proj,
            "--revoke",
            "--tool-root",
            tr,
        ],
        "",
        None,
    );
    assert_eq!(revoke.code, 0, "{}", revoke.stderr);

    // update-fleet plain-text preview (no --json).
    let fleet = env.run(&["update-fleet", "--tool-root", tr], "", None);
    assert_eq!(fleet.code, 0, "{}", fleet.stderr);
    assert!(fleet.stdout.contains("Fleet preview:"), "{}", fleet.stdout);
    assert!(
        fleet.stdout.contains("No changes made. Use --apply"),
        "{}",
        fleet.stdout
    );

    // run-tests-guarded invalid --arguments-json.
    let bad_guard = env.run(
        &[
            "run-tests-guarded",
            "--file-path",
            "missing-bin",
            "--arguments-json",
            "{not-array",
        ],
        "",
        None,
    );
    assert_eq!(bad_guard.code, 1);
    assert!(bad_guard.stderr.contains("Invalid --arguments-json array"));

    // wizard exits cleanly on choice "0".
    let cfg = env.tool_root.join("sync-hooks.json");
    let wiz = env.run(
        &[
            "wizard",
            "--no-install",
            "--tool-root",
            tr,
            "--config-path",
            cfg.to_str().expect("cfg"),
        ],
        "0\n",
        None,
    );
    assert_eq!(wiz.code, 0, "stderr: {}", wiz.stderr);
}

#[test]
fn cli_hook_unknown_pre_push_unknown_hook_and_validate_config_err() {
    let env = IsolatedEnv::new();
    let tr = env.tool_root.to_str().expect("tool root");

    let pre = env.run(&["hook", "Unknown-Hook-Name", "--git-pre-push"], "", None);
    assert_eq!(pre.code, 1);
    assert!(pre.stderr.contains("does not implement --git-pre-push"));

    let unknown = env.run(
        &[
            "hook",
            "Definitely-Not-A-Hook",
            "--client",
            "claude",
            "--profile",
            "demo",
            "--config-path",
            env.tool_root.join("sync-hooks.json").to_str().expect("cfg"),
        ],
        "{}",
        None,
    );
    assert_eq!(unknown.code, 1);

    let bad_cfg = env.tool_root.join("broken-sync.json");
    fs::write(&bad_cfg, "{broken").expect("write bad cfg");
    let vc = env.run(
        &[
            "validate-config",
            "--config-path",
            bad_cfg.to_str().expect("bad cfg"),
            "--tool-root",
            tr,
        ],
        "",
        None,
    );
    assert_eq!(vc.code, 1);
    assert!(!vc.stderr.trim().is_empty());
}
