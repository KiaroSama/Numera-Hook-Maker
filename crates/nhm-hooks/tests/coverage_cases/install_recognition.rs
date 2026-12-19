use super::{InstallFinding, get_install_findings};

// These are inert argv fixtures; neither installers nor deferred queries run.
fn recognize(argv: &[&str]) -> Vec<InstallFinding> {
    let tokens: Vec<String> = argv.iter().map(|arg| (*arg).to_owned()).collect();
    get_install_findings(&tokens, &tokens, "fixture-workspace", &mut Vec::new())
}

#[test]
fn install_recognition_preserves_explicit_targets_and_package_names() {
    let target = "fixture path with spaces";
    let cargo = format!("--root={target}");
    type ExplicitCase<'a> = (&'a [&'a str], &'a str, &'a [&'a str]);
    let cases: [ExplicitCase<'_>; 5] = [
        (
            &[
                "winget",
                "install",
                "--id",
                "Fixture.Editor",
                "--location",
                target,
            ],
            "winget",
            &["Fixture.Editor"],
        ),
        (
            &[
                "choco",
                "install",
                "fixture-editor",
                "fixture-viewer",
                "--dir",
                target,
            ],
            "choco",
            &["fixture-editor", "fixture-viewer"],
        ),
        (
            &[
                "cargo",
                "install",
                &cargo,
                "--version",
                "1.2.3",
                "fixture-editor",
            ],
            "cargo",
            &["fixture-editor"],
        ),
        (
            &[
                "dotnet",
                "tool",
                "install",
                "fixture-editor",
                "--tool-path",
                target,
            ],
            "dotnet",
            &["fixture-editor"],
        ),
        (
            &[
                "uv",
                "python",
                "install",
                "--install-dir",
                target,
                "3.12",
                "3.13",
            ],
            "uv",
            &["python 3.12", "python 3.13"],
        ),
    ];
    for (argv, family, packages) in cases {
        let findings = recognize(argv);
        assert_eq!(
            findings
                .iter()
                .map(|f| f.package.as_str())
                .collect::<Vec<_>>(),
            packages
        );
        assert!(findings.iter().all(|finding| {
            finding.family == family
                && finding.target.as_deref() == Some(target)
                && finding.query.is_none()
        }));
    }
}

#[test]
fn install_recognition_preserves_python_targets_and_requirement_files() {
    for argv in [
        &[
            "pip3",
            "install",
            "--target",
            "fixture/lib",
            "-r",
            "requirements.txt",
            "fixture-lib",
        ][..],
        &[
            "python3",
            "-m",
            "pip",
            "install",
            "--target=fixture/lib",
            "--requirement=requirements.txt",
            "fixture-lib",
        ][..],
    ] {
        let findings = recognize(argv);
        assert_eq!(
            findings
                .iter()
                .map(|finding| finding.package.as_str())
                .collect::<Vec<_>>(),
            ["fixture-lib", "requirements.txt"]
        );
        assert!(findings.iter().all(|finding| {
            finding.family == "pip"
                && finding.target.as_deref() == Some("fixture/lib")
                && finding.query.is_none()
        }));
    }
}

#[test]
fn install_recognition_reports_tools_without_invoking_them() {
    let cases: [(&[&str], &str, &str); 8] = [
        (
            &["scoop", "install", "--arch", "64bit", "fixture-editor"],
            "scoop",
            "fixture-editor",
        ),
        (
            &["pnpm", "add", "--global", "fixture-editor"],
            "pnpm",
            "fixture-editor",
        ),
        (
            &["yarn", "global", "add", "fixture-editor"],
            "yarn",
            "fixture-editor",
        ),
        (
            &["pipx", "install", "--python", "3.12", "fixture-editor"],
            "pipx",
            "fixture-editor",
        ),
        (
            &[
                "uv",
                "tool",
                "install",
                "--with",
                "fixture-extra",
                "fixture-editor",
            ],
            "uv",
            "fixture-editor",
        ),
        (
            &["go", "install", "fixture.invalid/editor@v1.0.0"],
            "go",
            "fixture.invalid/editor@v1.0.0",
        ),
        (
            &[
                "Install-Module",
                "-Name",
                "FixtureEditor",
                "-Scope",
                "AllUsers",
            ],
            "PowerShell",
            "FixtureEditor",
        ),
        (
            &["dotnet", "tool", "install", "--global", "fixture-editor"],
            "dotnet",
            "fixture-editor",
        ),
    ];
    for (argv, family, package) in cases {
        let findings = recognize(argv);
        assert_eq!(findings.len(), 1, "{argv:?}: {findings:?}");
        let finding = &findings[0];
        assert_eq!(finding.family, family, "{argv:?}");
        assert_eq!(finding.package, package, "{argv:?}");
        assert!(
            finding.target.is_some() && finding.query.is_none(),
            "{argv:?}"
        );
        if family == "uv" {
            assert_eq!(finding.extra_targets.len(), 1, "{argv:?}");
        }
    }
    let npm = recognize(&["npm", "install", "--location=global", "fixture-editor"]);
    assert_eq!(npm.len(), 1);
    assert_eq!(npm[0].package, "fixture-editor");
    if let Some(query) = &npm[0].query {
        assert_eq!(query.kind, "npm-prefix");
        assert!(npm[0].target.is_none());
    } else {
        assert!(npm[0].target.is_some());
    }
}

#[test]
fn install_recognition_does_not_confuse_project_local_or_list_operations_for_global_installs() {
    for argv in [
        &[][..],
        &["npm", "install", "fixture-lib"],
        &["pnpm", "list", "--global"],
        &["dotnet", "tool", "install", "fixture-editor"],
        &["cargo", "install", "--list"],
        &["winget", "upgrade", "--all"],
        &["pip", "list"],
    ] {
        assert!(recognize(argv).is_empty(), "{argv:?}");
    }
}
