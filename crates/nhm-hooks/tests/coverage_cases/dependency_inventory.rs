use super::*;

#[test]
fn regression_dependency_reports_partial_inventories_and_invalidates_lock_cache() {
    const CHILD: &str = "NHM_CI165_DEP_PARTIAL";
    if let Some(sandbox) = child_root::resolve(CHILD) {
        let root = Path::new(&sandbox);
        let bin = root.join("bin");
        write_shim(
            &bin,
            "npm",
            "echo queried >> invocations.txt\ncat npm-fixture.json\nexit $(cat npm-fixture.rc)",
            "echo queried>>invocations.txt\r\ntype npm-fixture.json\r\nset /p code=<npm-fixture.rc\r\nexit /b %code%",
        );
        let py = write_shim(
            &bin,
            "fake_dependency_python",
            "dir=$(dirname \"$0\")\nif [ \"$1\" = \"-m\" ]; then cat \"$dir/pip.json\"; exit $(cat \"$dir/pip.rc\"); fi\ncat \"$dir/closure.json\"",
            "if \"%1\"==\"-m\" goto pip\r\ntype \"%~dp0closure.json\"\r\nexit /b 0\r\n:pip\r\ntype \"%~dp0pip.json\"\r\nset /p code=<\"%~dp0pip.rc\"\r\nexit /b %code%",
        );
        let config = format!(
            "MAX_FINDINGS=20\nCOOLDOWN_MINUTES=120\nPYTHON_EXECUTABLE={}\n",
            py.display()
        );
        write(root, "hmroot/hooks/Dependency-Version-Check/.env", &config);
        let run = |proj: &Path| {
            let input=HookInput::from_value(json!({"cwd":proj,"session_id":"dep-partial-fixture","hook_event_name":"SessionStart"})).unwrap();
            dependency_version_check::execute(&input, Some(ClientId::Claude))
        };
        let partial = root.join("partial");
        for (dir, output, code) in [
            (
                "",
                r#"{"a":{"current":"1.0","latest":"2.0"},"new":{"latest":"2.0"},"malformed":{"current":"1.0"}}"#,
                "1",
            ),
            ("a", "broken", "0"),
            ("b", "{}", "2"),
            ("c", r#"{"omitted":{"current":"1.0","latest":"3.0"}}"#, "0"),
        ] {
            let path = partial.join(dir);
            write(&path, "package.json", "{}");
            write(&path, "npm-fixture.json", output);
            write(&path, "npm-fixture.rc", code);
        }
        write(&partial, "requirements.txt", "included==1.0\n");
        write(&partial, "requirements_invalid.txt", [0xff, 0xfe]);
        write(&partial, "nested/requirements.txt", "nested==1.0\n");
        write(
            &bin,
            "pip.json",
            r#"[{"name":"outside","version":"1.0","latest_version":"2.0"},{"name":"included","version":"1.0","latest_version":"2.0"},{"name":"included","version":"","latest_version":"2.0"},{"name":"","version":"1.0","latest_version":"2.0"}]"#,
        );
        write(&bin, "pip.rc", "0");
        write(&bin, "closure.json", "not a JSON array");
        let report = run(&partial);
        assert_eq!(report.kind, HookResultKind::Context);
        for expected in [
            "npm: 1 inventory roots omitted",
            "malformed inventory",
            "inventory incomplete (exit 0)",
            "inventory incomplete (exit 2)",
            "new (not installed) -> 2.0",
            "Python: 1 nested inventory roots omitted",
            "Python declarations UNKNOWN",
            "transitive closure unavailable",
            "pip: included 1.0 -> 2.0",
            "malformed version evidence",
            "malformed inventory row",
        ] {
            assert!(
                report.message.contains(expected),
                "{expected}: {}",
                report.message
            );
        }
        assert!(!report.message.contains("pip: outside"));
        assert!(!partial.join("c/invocations.txt").exists());

        write(&bin, "pip.json", "[]");
        write(&bin, "pip.rc", "1");
        let failed = run(&partial);
        assert!(
            failed
                .message
                .contains("Python (pip) inventory incomplete (exit 1)"),
            "{}",
            failed.message
        );
        write(&bin, "pip.rc", "0");
        write(&bin, "pip.json", "{}");
        assert!(
            run(&partial)
                .message
                .contains("bad `pip list --outdated --format=json`")
        );

        let clean = root.join("clean");
        write(&clean, "package.json", "{}");
        write(&clean, "package-lock.json", r#"{"lockfileVersion":3}"#);
        write(&clean, "npm-fixture.json", "{}");
        write(&clean, "npm-fixture.rc", "0");
        let count = || {
            fs::read_to_string(clean.join("invocations.txt"))
                .unwrap()
                .lines()
                .count()
        };
        assert_eq!(run(&clean).kind, HookResultKind::Silent);
        assert_eq!(count(), 1);
        assert_eq!(run(&clean).kind, HookResultKind::Silent);
        write(&clean, "README.md", "Irrelevant prose.");
        assert_eq!(run(&clean).kind, HookResultKind::Silent);
        assert_eq!(count(), 1);
        write(
            &clean,
            "package-lock.json",
            r#"{"lockfileVersion":3,"packages":{}}"#,
        );
        assert_eq!(run(&clean).kind, HookResultKind::Silent);
        assert_eq!(count(), 2);
        write(&clean, "package-lock.json", [0xff, 0x00, 0x01]);
        assert_eq!(run(&clean).kind, HookResultKind::Silent);
        assert_eq!(count(), 3);
        write(&clean, "package-lock.json", vec![b'x'; 4_194_305]);
        let unavailable = run(&clean);
        assert_eq!(unavailable.kind, HookResultKind::Advisory);
        assert!(
            unavailable
                .message
                .contains("manifest evidence unavailable"),
            "{}",
            unavailable.message
        );
        assert_eq!(count(), 3);
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    run_isolated(
        "dependency_inventory::regression_dependency_reports_partial_inventories_and_invalidates_lock_cache",
        CHILD,
        tmp.path(),
        Some(&tmp.path().join("bin")),
    );
}
