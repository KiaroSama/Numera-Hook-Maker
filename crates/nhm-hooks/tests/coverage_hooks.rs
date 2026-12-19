use std::{fs, path::Path};

use nhm_hooks::{
    dispatch_hook, docs_freshness_check, install_location_check::recognizers::get_install_findings,
};
use nhm_protocol::client::{HookInput, HookResultKind};

fn write(root: &Path, relative: &str, content: impl AsRef<[u8]>) {
    let path = root.join(relative);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, content).unwrap();
}

#[test]
fn installer_recognizer_carries_explicit_targets_and_does_not_count_options_as_packages() {
    let root = tempfile::tempdir().unwrap();
    let cases: &[(&[&str], &str, &str, &str)] = &[
        (
            &[
                "winget",
                "install",
                "--id",
                "Vendor.App",
                "--location",
                "D:/My Tools",
            ],
            "winget",
            "Vendor.App",
            "D:/My Tools",
        ),
        (
            &[
                "choco",
                "install",
                "fixture",
                "--install-directory",
                "D:/My Tools",
            ],
            "choco",
            "fixture",
            "D:/My Tools",
        ),
        (
            &[
                "sudo",
                "cargo",
                "install",
                "fixture",
                "--version",
                "1.2.3",
                "--root",
                "D:/My Tools",
            ],
            "cargo",
            "fixture",
            "D:/My Tools",
        ),
        (
            &[
                "dotnet",
                "tool",
                "install",
                "fixture",
                "--tool-path",
                "D:/My Tools",
            ],
            "dotnet",
            "fixture",
            "D:/My Tools",
        ),
        (
            &[
                "hf",
                "download",
                "owner/fixture",
                "--cache-dir",
                "D:/My Tools",
                "--revision",
                "main",
            ],
            "huggingface",
            "owner/fixture",
            "D:/My Tools",
        ),
    ];
    for &(args, family, package, target) in cases {
        let tokens: Vec<String> = args.iter().map(|arg| (*arg).into()).collect();
        let findings = get_install_findings(
            &tokens,
            &tokens,
            root.path().to_str().unwrap(),
            &mut Vec::new(),
        );
        assert_eq!(findings.len(), 1, "{args:?}");
        assert_eq!(
            (&*findings[0].family, &*findings[0].package),
            (family, package)
        );
        assert_eq!(findings[0].target.as_deref(), Some(target), "{args:?}");
        assert!(findings[0].query.is_none(), "{args:?}");
    }
}

#[test]
fn installer_recognizer_distinguishes_local_or_query_commands_from_global_installs() {
    let root = tempfile::tempdir().unwrap();
    let cases: &[&[&str]] = &[
        &[],
        &["sudo"],
        &["winget", "list"],
        &["winget", "upgrade", "--all"],
        &["npm", "install", "fixture"],
        &["pnpm", "add", "fixture"],
        &["dotnet", "tool", "install", "fixture"],
        &["cargo", "test"],
        &[
            "hf",
            "download",
            "owner/fixture",
            "--local-dir",
            "./artifacts",
        ],
    ];
    for &args in cases {
        let tokens: Vec<String> = args.iter().map(|arg| (*arg).into()).collect();
        let findings = get_install_findings(
            &tokens,
            &tokens,
            root.path().to_str().unwrap(),
            &mut Vec::new(),
        );
        assert!(findings.is_empty(), "{args:?}: {findings:?}");
    }
}

#[test]
fn documentation_manifest_validation_detects_missing_invalid_and_mismatched_metadata() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path();
    assert!(docs_freshness_check::get_skill_manifest_details(dir).is_none());
    write(dir, "skills/widget/SKILL.md", "# Widget");
    let missing = docs_freshness_check::get_skill_manifest_details(dir).unwrap();
    assert_eq!(missing.len(), 17);
    for filename in [
        ".claude-plugin/plugin.json",
        ".claude-plugin/marketplace.json",
        ".cursor-plugin/plugin.json",
        ".codex-plugin/plugin.json",
        ".antigravity-plugin/plugin.json",
        ".agents/plugins/marketplace.json",
        ".copilot-plugin/plugin.json",
        ".devin-plugin/plugin.json",
        ".kimi-plugin/plugin.json",
        ".muse-plugin/plugin.json",
        ".muse-plugin/marketplace.json",
        "plugin.json",
        "gemini-extension.json",
    ] {
        write(dir, filename, "\u{feff}{\"version\":\"1.2.3\"}");
    }
    write(
        dir,
        ".hermes-plugin/plugin.yaml",
        "name: widget\nversion: 1.2.3\n",
    );
    std::fs::create_dir_all(dir.join(".opencode")).unwrap();
    std::fs::create_dir_all(dir.join(".pi/extensions")).unwrap();
    write(
        dir,
        "Cargo.toml",
        "[package]\nname = \"widget\"\nversion = \"1.2.3\"\n",
    );
    assert!(
        docs_freshness_check::get_skill_manifest_details(dir)
            .unwrap()
            .is_empty()
    );

    write(
        dir,
        ".claude-plugin/marketplace.json",
        r#"{"version":"1.2.3","plugins":[{"version":"1.2.4"}],"metadata":{"version":13}}"#,
    );
    write(dir, ".cursor-plugin/plugin.json", "[]");
    write(dir, ".codex-plugin/plugin.json", r#"{"version":true}"#);
    let problems = docs_freshness_check::get_skill_manifest_details(dir).unwrap();
    for needle in [
        "plugins[0].version=1.2.4",
        "metadata.version invalid version",
        ".cursor-plugin/plugin.json invalid JSON",
        ".codex-plugin/plugin.json:version invalid version",
        ".codex-plugin/plugin.json missing version",
    ] {
        assert!(
            problems.iter().any(|message| message.contains(needle)),
            "{needle}: {problems:?}"
        );
    }
}

#[test]
fn acknowledgement_requires_existing_root_fingerprint_supported_result_and_concrete_reason() {
    let root = tempfile::tempdir().unwrap();
    let missing = root.path().join("not-created");
    let cases = [
        (
            missing.to_str().unwrap(),
            "abc",
            "NoUpdate",
            "",
            "Measured no user-visible change",
            "existing directory",
        ),
        (
            root.path().to_str().unwrap(),
            "",
            "NoUpdate",
            "",
            "Measured no user-visible change",
            "ImpactFingerprint",
        ),
        (
            root.path().to_str().unwrap(),
            "abc",
            "Other",
            "",
            "Measured no user-visible change",
            "Updated|NoUpdate",
        ),
        (
            root.path().to_str().unwrap(),
            "abc",
            "NoUpdate",
            "",
            "  Done  ",
            "Concrete",
        ),
        (
            root.path().to_str().unwrap(),
            "abc",
            "Updated",
            " ,",
            "User-guide description changed",
            "requires -Files",
        ),
    ];
    for (directory, fingerprint, result, files, reason, expected) in cases {
        let error =
            docs_freshness_check::acknowledge(directory, fingerprint, result, files, reason)
                .unwrap_err();
        assert!(error.contains(expected), "{error}");
    }
}

#[test]
fn test_plan_stands_down_outside_applicable_event_or_without_valid_root() {
    let root = tempfile::tempdir().unwrap();
    let absent = root.path().join("not-a-directory");
    let cases = [
        (root.path(), "UserPromptSubmit", Some(true), "SessionStart"),
        (root.path(), "PreToolUse", None, "PreToolUse"),
        (
            absent.as_path(),
            "UserPromptSubmit",
            None,
            "UserPromptSubmit",
        ),
    ];
    for (cwd, event, stop_hook_active, expected_event) in cases {
        let input = HookInput {
            cwd: Some(cwd.to_str().unwrap().to_owned()),
            hook_event_name: Some(event.to_owned()),
            stop_hook_active,
            ..HookInput::default()
        };
        let output = dispatch_hook("  TEST-PLAN-CHECK ", &input, None).unwrap();
        assert_eq!(output.kind, HookResultKind::Silent);
        assert_eq!(output.event_name, expected_event);
    }
}
