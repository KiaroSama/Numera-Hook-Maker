use super::*;

#[test]
fn does_not_treat_pip_options_or_comments_as_dependencies() {
    for s in [
        "",
        " # notes",
        "-r requirements-base.txt",
        "-e ./sample",
        "@invalid",
    ] {
        assert_eq!(get_requirement_name(s), "", "{s}");
    }
    for (name, expected) in [
        (
            "My_Package[fast]>=1.2 ; python_version >= '3.10'",
            "my-package",
        ),
        (
            "Some...Package @ https://example.invalid/package.zip",
            "some-package",
        ),
        ("HeLLo__World==1 # pin", "hello-world"),
    ] {
        assert_eq!(get_requirement_name(name), expected);
    }
}

#[test]
fn gathers_declared_packages_and_marks_unreadable_manifests() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::write(
        root.join("requirements-dev.txt"),
        "Proto_Name==1\n# comment\n--index-url ignored\n",
    )
    .unwrap();
    fs::write(root.join("requirements-invalid.txt"), [0xff]).unwrap();
    fs::write(
        root.join("requirements-over.txt"),
        "x".repeat(MAX_MANIFEST_BYTES as usize + 1),
    )
    .unwrap();
    fs::write(
        root.join("Pipfile"),
        "[packages]\nFlask = \"*\"\nPython = \"3.11\"\n",
    )
    .unwrap();
    fs::write(
        root.join("setup.cfg"),
        "[options]\ninstall_requires=\n click\n",
    )
    .unwrap();
    fs::write(
        root.join("pyproject.toml"),
        r#"[project]
dependencies = [
  "Widget_Plus>=1",
]
[project.optional-dependencies]
tests = ["PyTest"]
[tool.poetry.group.tiny.dependencies]
Tiny_Helper = { path = "../tiny" }
python = "^3.11"
"#,
    )
    .unwrap();
    let (names, mut issues) = get_declared_python_packages(root);
    for expected in [
        "proto-name",
        "flask",
        "click",
        "widget-plus",
        "pytest",
        "tiny-helper",
    ] {
        assert!(names.contains(expected), "{expected}: {names:?}");
    }
    assert!(!names.contains("python"));
    issues.sort();
    assert_eq!(
        issues,
        ["requirements-invalid.txt", "requirements-over.txt"]
    );

    fs::write(root.join("setup.cfg"), "[options]\n").unwrap();
    fs::write(root.join("pyproject.toml"), "[project]\nname = 'fixture'\n").unwrap();
    let (_, issues) = get_declared_python_packages(root);
    assert!(issues.contains(&"setup.cfg".to_owned()));
    assert!(issues.contains(&"pyproject.toml".to_owned()));
}

#[test]
fn resolves_a_declared_venv_before_the_configured_interpreter() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let fake = root.join("custom-python");
    fs::write(&fake, "").unwrap();
    let venv = root.join(".venv");
    let primary = venv.join("bin").join("python3");
    fs::create_dir_all(primary.parent().unwrap()).unwrap();
    fs::write(&primary, "").unwrap();
    let config = HashMap::from([(
        "PYTHON_EXECUTABLE".to_owned(),
        fake.to_string_lossy().to_string(),
    )]);
    assert_eq!(find_project_python(root, &config), Some(fake));
    fs::write(venv.join("pyvenv.cfg"), "home = fixture").unwrap();
    assert_eq!(find_project_python(root, &config), Some(primary));
    assert!(find_project_python(root, &HashMap::new()).is_some());
    assert_eq!(
        find_project_python(&root.join("missing"), &HashMap::new()),
        None
    );
    assert!(
        expand_python_closure(root, &HashSet::new())
            .unwrap()
            .is_empty()
    );
    assert!(
        expand_python_closure(
            &root.join("missing"),
            &HashSet::from(["example".to_owned()])
        )
        .is_none()
    );
}

#[test]
fn classifies_update_risk_and_loads_only_complete_cache_headers() {
    for (from, to, expected) in [
        ("v1.2.3", "2.0.0", "major"),
        ("1.2.3", "1.3.0", "minor"),
        ("1.2.3", "1.2.4+local", "patch"),
        ("1.2.3", "1.2.3", "unknown"),
        ("1.2.3", "2.0.0-rc1", "prerelease"),
    ] {
        assert_eq!(update_classification(from, to), expected);
    }
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("dependency.cache");
    assert!(read_cached_state(&file).is_none());
    fs::write(&file, "digest\n2026-01-03T11:00:00Z\n").unwrap();
    assert!(read_cached_state(&file).is_none());
    fs::write(
        &file,
        format!("digest\n2026-01-03T11:00:00Z\n{COMPLETE_EMPTY_REPORT}"),
    )
    .unwrap();
    assert!(read_cached_state(&file).unwrap().report.is_empty());
    fs::write(&file, " digest \n 2026-01-03T11:00:00Z \nfirst\nsecond\n").unwrap();
    let report = read_cached_state(&file).unwrap();
    assert_eq!(report.fingerprint, "digest");
    assert_eq!(report.checked_iso, "2026-01-03T11:00:00Z");
    assert_eq!(report.report, "first\nsecond");
}

#[test]
fn python_scope_handles_windows_venv_layout_and_manifest_edge_cases() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    assert_eq!(get_normalized_python_name("   "), "");
    assert!(read_bounded_text(&root.join("missing.txt")).is_none());

    let venv = root.join("venv");
    fs::create_dir_all(venv.join("Scripts")).unwrap();
    fs::write(venv.join("pyvenv.cfg"), "home = fixture\n").unwrap();
    let win_py = venv.join("Scripts").join("python.exe");
    fs::write(&win_py, "").unwrap();
    assert_eq!(find_project_python(root, &HashMap::new()), Some(win_py));

    // Config pointing to missing executable falls through to None.
    let empty = tempfile::tempdir().unwrap();
    let cfg = HashMap::from([(
        "PYTHON_EXECUTABLE".to_owned(),
        empty.path().join("absent").to_string_lossy().into_owned(),
    )]);
    assert_eq!(find_project_python(empty.path(), &cfg), None);

    // Oversized Pipfile/setup.cfg/pyproject.toml are marked unreadable.
    let big = "a".repeat(MAX_MANIFEST_BYTES as usize + 1);
    for leaf in ["Pipfile", "setup.cfg", "pyproject.toml"] {
        fs::write(empty.path().join(leaf), &big).unwrap();
    }
    let (names, mut issues) = get_declared_python_packages(empty.path());
    assert!(names.is_empty());
    issues.sort();
    assert_eq!(issues, ["Pipfile", "pyproject.toml", "setup.cfg"]);

    // Single-quoted pyproject.toml deps & Poetry table.
    fs::write(
        empty.path().join("pyproject.toml"),
        "[project]\ndependencies = ['Alpha_Lib>=1.0']\n[tool.poetry.dependencies]\nBeta.Lib = \"^2.0\"\n",
    )
    .unwrap();
    fs::remove_file(empty.path().join("Pipfile")).unwrap();
    fs::remove_file(empty.path().join("setup.cfg")).unwrap();
    let (names, issues) = get_declared_python_packages(empty.path());
    assert!(issues.is_empty(), "{issues:?}");
    assert!(names.contains("alpha-lib"));
    assert!(names.contains("beta-lib"));
}

#[test]
fn expand_python_closure_parses_json_and_rejects_bad_interpreter_output() {
    let dir = tempfile::tempdir().unwrap();
    let ok_script = if cfg!(windows) {
        let candidates = ["python", "python3"];
        let found = candidates.iter().find_map(|cmd| {
            std::process::Command::new(cmd)
                .arg("--version")
                .output()
                .ok()
                .filter(|o| o.status.success())
                .map(|_| std::path::PathBuf::from(cmd))
        });
        let Some(py) = found else {
            return;
        };
        let expanded =
            expand_python_closure(&py, &HashSet::from(["nonexistent-fixture-pkg".to_owned()]))
                .expect("closure parses JSON from python");
        assert!(expanded.contains("nonexistent-fixture-pkg"));
        let bad = dir.path().join("py_bad.cmd");
        fs::write(&bad, "@echo off\r\necho not-json\r\n").unwrap();
        assert!(expand_python_closure(&bad, &HashSet::from(["x".to_owned()])).is_none());
        let fail = dir.path().join("py_fail.cmd");
        fs::write(&fail, "@echo off\r\nexit /b 1\r\n").unwrap();
        assert!(expand_python_closure(&fail, &HashSet::from(["x".to_owned()])).is_none());
        return;
    } else {
        let p = dir.path().join("py_ok.sh");
        fs::write(&p, "#!/bin/sh\nprintf '[\"Foo_Bar\",\"baz\"]\\n'\n").unwrap();
        set_exec(&p);
        p
    };
    let expanded = expand_python_closure(&ok_script, &HashSet::from(["foo-bar".to_owned()]))
        .expect("closure parses JSON");
    assert_eq!(
        expanded,
        HashSet::from(["foo-bar".to_owned(), "baz".to_owned()])
    );

    let bad_script = if cfg!(windows) {
        let p = dir.path().join("py_bad.cmd");
        fs::write(&p, "@echo off\r\necho not-json\r\n").unwrap();
        p
    } else {
        let p = dir.path().join("py_bad.sh");
        fs::write(&p, "#!/bin/sh\necho not-json\n").unwrap();
        set_exec(&p);
        p
    };
    assert!(expand_python_closure(&bad_script, &HashSet::from(["x".to_owned()])).is_none());

    let fail_script = if cfg!(windows) {
        let p = dir.path().join("py_fail.cmd");
        fs::write(&p, "@echo off\r\nexit /b 1\r\n").unwrap();
        p
    } else {
        let p = dir.path().join("py_fail.sh");
        fs::write(&p, "#!/bin/sh\nexit 1\n").unwrap();
        set_exec(&p);
        p
    };
    assert!(expand_python_closure(&fail_script, &HashSet::from(["x".to_owned()])).is_none());
}

#[cfg(unix)]
fn set_exec(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut perms = fs::metadata(path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(path, perms).unwrap();
}

#[cfg(not(unix))]
fn set_exec(_path: &Path) {}
