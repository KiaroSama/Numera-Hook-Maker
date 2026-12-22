use std::{
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

use nhm_hooks::{
    dependabot_check, dependency_version_check, docs_freshness_check, github_baseline_check,
};
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use serde_json::json;

fn write(root: &Path, rel: &str, body: impl AsRef<[u8]>) {
    let p = root.join(rel);
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(p, body).unwrap();
}

fn run_git(root: &Path, args: &[&str]) -> String {
    fs::create_dir_all(root).unwrap();
    let out = Command::new("git")
        .current_dir(root)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", root.join("unused-git-cfg"))
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.autocrlf=false",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn init_github_repo(root: &Path, slug: &str) -> String {
    run_git(root, &["init", "-b", "main", "--object-format=sha1"]);
    run_git(
        root,
        &[
            "remote",
            "add",
            "origin",
            &format!("https://github.com/{slug}.git"),
        ],
    );
    write(root, "src/lib.rs", "pub fn demo() -> i32 { 1 }\n");
    write(root, "README.md", "# Demo\n");
    run_git(root, &["add", "."]);
    run_git(root, &["commit", "-m", "initial"]);
    run_git(root, &["rev-parse", "HEAD"])
}

fn write_shim(bin: &Path, name: &str, sh_body: &str, cmd_body: &str) -> PathBuf {
    fs::create_dir_all(bin).unwrap();
    if cfg!(windows) {
        let p = bin.join(format!("{name}.cmd"));
        fs::write(&p, format!("@echo off\r\n{cmd_body}\r\n")).unwrap();
        p
    } else {
        let p = bin.join(name);
        fs::write(&p, format!("#!/bin/sh\n{sh_body}\n")).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = fs::metadata(&p).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&p, perms).unwrap();
        }
        p
    }
}

fn run_isolated(test_name: &str, sentinel: &str, root: &Path, extra_bin: Option<&Path>) {
    let mut cmd = Command::new(env::current_exe().unwrap());
    cmd.args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(sentinel, root)
        .env("LOCALAPPDATA", root.join("localdata"))
        .env("XDG_DATA_HOME", root.join("xdgdata"))
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("HOOKMAKER_ROOT", root.join("hmroot"))
        .env("NHM_CLIENT", "claude")
        .env("GITHUB_BASELINE_SKIP_GH", "0");
    if let Some(bin) = extra_bin {
        let old = env::var_os("PATH").unwrap_or_default();
        let joined =
            env::join_paths(std::iter::once(bin.to_path_buf()).chain(env::split_paths(&old)))
                .unwrap();
        cmd.env("PATH", joined);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn github_baseline_execute_reports_workflow_dependabot_and_about_gaps_then_dedupes() {
    const CHILD: &str = "NHM_COV_GH_BASELINE";
    if let Some(sandbox) = child_root::resolve(CHILD) {
        let s = Path::new(&sandbox);
        let empty = s.join("empty");
        fs::create_dir_all(&empty).unwrap();
        assert_eq!(
            github_baseline_check::execute(&HookInput::default(), Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        assert_eq!(
            github_baseline_check::execute(
                &HookInput::from_value(json!({"cwd": empty, "hook_event_name": "Stop"})).unwrap(),
                Some(ClientId::Claude),
            )
            .kind,
            HookResultKind::Silent
        );
        // Non-git directory is silent.
        assert_eq!(
            github_baseline_check::execute(
                &HookInput::from_value(json!({"cwd": empty, "hook_event_name": "SessionStart"}))
                    .unwrap(),
                Some(ClientId::Claude),
            )
            .kind,
            HookResultKind::Silent
        );

        let repo = s.join("repo");
        init_github_repo(&repo, "owner/demo");
        write(
            &repo,
            "Cargo.toml",
            "[package]\nname=\"demo\"\nversion=\"0.1.0\"\n",
        );
        write(
            &repo,
            ".github/workflows/ci.yml",
            concat!(
                "name: CI\n",
                "on:\n  push:\n  pull_request_target:\n",
                "jobs:\n  test:\n    continue-on-error: true\n",
                "    steps:\n",
                "      - uses: actions/checkout@v4\n",
                "        with:\n          ref: ${{ github.event.pull_request.head.sha }}\n",
                "      - run: cargo test\n",
            ),
        );
        write(
            &repo,
            ".github/workflows/gitleaks.yml",
            concat!(
                "name: Gitleaks\n",
                "on:\n  push:\n    paths:\n      - 'src/**'\n",
                "jobs:\n  scan:\n    if: github.event_name == 'push'\n",
                "    steps:\n      - run: gitleaks detect\n",
            ),
        );
        write(&repo, ".github/dependabot.yml", "version: 1\nupdates: []\n");

        let inp = HookInput::from_value(json!({
            "cwd": repo,
            "session_id": "gb-1",
            "hook_event_name": "SessionStart"
        }))
        .unwrap();
        let first = github_baseline_check::execute(&inp, Some(ClientId::Claude));
        assert_eq!(first.kind, HookResultKind::Context);
        for needle in [
            "SECURITY:",
            "MANUAL CI",
            "continue-on-error",
            "pull_request_target + untrusted checkout",
            "push-skip defect",
            "dependabot.yml version:2/updates missing",
            "dependabot.yml lacks:",
            #[cfg(not(windows))]
            "GitHub About:",
            #[cfg(not(windows))]
            "empty description",
            #[cfg(not(windows))]
            "Website must match",
            "Urgent: pull_request_target",
        ] {
            assert!(
                first.message.contains(needle),
                "{needle}: {}",
                first.message
            );
        }

        // Immediate repeat in same session is deduplicated to Silent.
        let second = github_baseline_check::execute(&inp, Some(ClientId::Claude));
        assert_eq!(second.kind, HookResultKind::Silent, "{}", second.message);
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    let bin = tmp.path().join("bin");
    write(
        &bin,
        "gh_about.json",
        r#"{"description":"","homepageUrl":"https://wrong.invalid"}"#,
    );
    write_shim(
        &bin,
        "gh",
        "dir=$(dirname \"$0\")\ncat \"$dir/gh_about.json\"",
        "type \"%~dp0gh_about.json\"",
    );
    run_isolated(
        "github_baseline_execute_reports_workflow_dependabot_and_about_gaps_then_dedupes",
        CHILD,
        tmp.path(),
        Some(&bin),
    );
}

#[test]
fn dependabot_check_execute_reports_prs_limits_and_clears_cache_when_empty() {
    const CHILD: &str = "NHM_COV_DEPENDABOT";
    if let Some(sandbox) = child_root::resolve(CHILD) {
        let s = Path::new(&sandbox);
        write(
            s,
            "hmroot/hooks/Dependabot-Check/.env",
            "PR_LIMIT=2\nCOOLDOWN_MINUTES=60\n",
        );

        let repo = s.join("repo");
        init_github_repo(&repo, "owner/demo");
        assert_eq!(
            dependabot_check::execute(&HookInput::default(), Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        assert_eq!(
            dependabot_check::execute(
                &HookInput::from_value(json!({"cwd": repo, "hook_event_name": "Stop"})).unwrap(),
                Some(ClientId::Claude),
            )
            .kind,
            HookResultKind::Silent
        );
        let non_git = s.join("nongit");
        fs::create_dir_all(&non_git).unwrap();
        assert_eq!(
            dependabot_check::execute(
                &HookInput::from_value(json!({"cwd": non_git})).unwrap(),
                Some(ClientId::Claude),
            )
            .kind,
            HookResultKind::Silent
        );

        let bin = s.join("bin");
        let prs = json!([
            {
                "number": 12,
                "title": "Bump palette from 1.0.0 to 2.0.0 with a deliberately very long description exceeding seventy characters",
                "author": {"login": "dependabot[bot]"},
                "headRefName": "dep/12",
                "baseRefName": "main",
                "headRefOid": "1234567890abcdef1234567890abcdef12345678",
                "isDraft": true,
                "mergeStateStatus": "DIRTY",
                "labels": [{"name": "security"}],
                "statusCheckRollup": [{"status": "COMPLETED", "conclusion": "FAILURE"}]
            },
            {
                "number": 15,
                "title": "Bump tool from 1.1.0 to 1.2.0",
                "author": {"login": "app/dependabot"},
                "headRefName": "dep/15",
                "baseRefName": "main",
                "headRefOid": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "isDraft": false,
                "mergeStateStatus": "BEHIND",
                "labels": [],
                "statusCheckRollup": []
            },
            {
                "number": 20,
                "title": "Bump helper from 1.1.0 to 1.1.1",
                "author": {"login": "dependabot"},
                "headRefName": "dep/20",
                "baseRefName": "main",
                "headRefOid": "deadbeef01deadbeef01deadbeef01deadbeef01",
                "isDraft": false,
                "mergeStateStatus": "CLEAN",
                "labels": [],
                "statusCheckRollup": [{"status": "COMPLETED", "conclusion": "SUCCESS"}]
            },
            {
                "number": 99,
                "title": "Ignored human PR",
                "author": {"login": "alice"},
                "headRefName": "feat/99",
                "baseRefName": "main",
                "headRefOid": "ffff",
                "isDraft": false,
                "mergeStateStatus": "BLOCKED",
                "labels": [],
                "statusCheckRollup": []
            }
        ]);
        write(&bin, "prs.json", prs.to_string());
        write(&bin, "mode.txt", "ok");
        write_shim(
            &bin,
            "gh",
            "dir=$(dirname \"$0\")\nmode=$(cat \"$dir/mode.txt\")\nif [ \"$1\" = \"auth\" ]; then [ \"$mode\" != \"noauth\" ]; exit $?; fi\nif [ \"$mode\" = \"fail\" ]; then exit 1; fi\ncat \"$dir/prs.json\"",
            "set /p mode=<\"%~dp0mode.txt\"\r\nif \"%1\"==\"auth\" (\r\n  if \"%mode%\"==\"noauth\" exit /b 1\r\n  exit /b 0\r\n)\r\nif \"%mode%\"==\"fail\" exit /b 1\r\ntype \"%~dp0prs.json\"",
        );

        let inp =
            HookInput::from_value(json!({"cwd": repo, "hook_event_name": "SessionStart"})).unwrap();
        let out = dependabot_check::execute(&inp, Some(ClientId::Claude));
        assert_eq!(out.kind, HookResultKind::Context);
        #[cfg(windows)]
        {
            assert!(out.message.contains("DEPENDABOT CHECK"), "{}", out.message);
            return;
        }
        #[cfg(not(windows))]
        {
            for needle in [
                "3 pending Dependabot PR(s)",
                "[draft]",
                "...",
                "SECURITY",
                "MERGE CONFLICT",
                "behind base",
                "and 1 more",
            ] {
                assert!(out.message.contains(needle), "{needle}: {}", out.message);
            }
            assert!(!out.message.contains("#99"), "{}", out.message);
            // Same state within cooldown -> Silent.
            assert_eq!(
                dependabot_check::execute(&inp, Some(ClientId::Claude)).kind,
                HookResultKind::Silent
            );

            // Auth failure -> UNVERIFIED.
            write(&bin, "mode.txt", "noauth");
            let noauth = dependabot_check::execute(&inp, Some(ClientId::Claude));
            assert!(
                noauth.message.contains("not authenticated"),
                "{}",
                noauth.message
            );

            // Query failure -> UNVERIFIED.
            write(&bin, "mode.txt", "fail");
            let qfail = dependabot_check::execute(&inp, Some(ClientId::Claude));
            assert!(
                qfail.message.contains("could not query"),
                "{}",
                qfail.message
            );

            // Empty list clears cache and returns Silent.
            write(&bin, "mode.txt", "ok");
            write(&bin, "prs.json", "[]");
            assert_eq!(
                dependabot_check::execute(&inp, Some(ClientId::Claude)).kind,
                HookResultKind::Silent
            );
            return;
        }
    }
    let tmp = tempfile::tempdir().unwrap();
    run_isolated(
        "dependabot_check_execute_reports_prs_limits_and_clears_cache_when_empty",
        CHILD,
        tmp.path(),
        Some(&tmp.path().join("bin")),
    );
}

#[test]
fn dependency_version_check_execute_scans_ecosystems_pins_docker_and_stop_reminder() {
    const CHILD: &str = "NHM_COV_DEPVER";
    if let Some(sandbox) = child_root::resolve(CHILD) {
        let s = Path::new(&sandbox);
        let empty = s.join("empty");
        fs::create_dir_all(&empty).unwrap();
        assert_eq!(
            dependency_version_check::execute(&HookInput::default(), Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        assert_eq!(
            dependency_version_check::execute(
                &HookInput::from_value(json!({"cwd": empty, "hook_event_name": "PreToolUse"}))
                    .unwrap(),
                Some(ClientId::Claude),
            )
            .kind,
            HookResultKind::Silent
        );
        assert_eq!(
            dependency_version_check::execute(
                &HookInput::from_value(json!({
                    "cwd": empty,
                    "hook_event_name": "Stop",
                    "stop_hook_active": true
                }))
                .unwrap(),
                Some(ClientId::Claude),
            )
            .kind,
            HookResultKind::Silent
        );
        assert_eq!(
            dependency_version_check::execute(
                &HookInput::from_value(json!({"cwd": empty, "hook_event_name": "SessionStart"}))
                    .unwrap(),
                Some(ClientId::Claude),
            )
            .kind,
            HookResultKind::Silent
        );

        let proj = s.join("proj");
        write(&proj, "package.json", r#"{"engines":{"node":">=16"}}"#);
        write(
            &proj,
            "Cargo.toml",
            "[package]\nname=\"d\"\nversion=\"0.1.0\"\n",
        );
        write(&proj, "go.mod", "module example.com/demo\ngo 1.22\n");
        write(&proj, "requirements.txt", "my-pkg==1.0.0\n");
        write(&proj, ".nvmrc", "v14.21.0\n");
        write(&proj, ".python-version", "3.8.18\n");
        write(
            &proj,
            "Dockerfile",
            "FROM scratch\nFROM alpine:latest\nFROM ubuntu\nFROM node:16-alpine\n",
        );
        write(
            &proj,
            ".github/workflows/ci.yml",
            "steps:\n  - uses: actions/checkout@v2\n",
        );

        let bin = s.join("bin");
        write(
            &bin,
            "npm_out.json",
            r#"{"lodash":{"current":"4.17.0","latest":"5.0.0"}}"#,
        );
        write_shim(
            &bin,
            "npm",
            "dir=$(dirname \"$0\")\ncat \"$dir/npm_out.json\"\nexit 1",
            "type \"%~dp0npm_out.json\"\r\nexit /b 1",
        );
        write(
            &bin,
            "go_out.txt",
            "example.com/demo\ngolang.org/x/text v0.14.0 [v0.15.0]\n",
        );
        write_shim(
            &bin,
            "go",
            "dir=$(dirname \"$0\")\ncat \"$dir/go_out.txt\"",
            "type \"%~dp0go_out.txt\"",
        );
        let py_path = write_shim(
            &bin,
            "fake_py",
            "if [ \"$1\" = \"-m\" ]; then printf '[{\"name\":\"my_pkg\",\"version\":\"1.0.0\",\"latest_version\":\"1.1.0\"}]\\n'; else printf '[\"my-pkg\"]\\n'; fi",
            "if \"%1\"==\"-m\" (\r\n  echo [{\"name\":\"my_pkg\",\"version\":\"1.0.0\",\"latest_version\":\"1.1.0\"}]\r\n) else (\r\n  echo [\"my-pkg\"]\r\n)",
        );
        write(
            s,
            "hmroot/hooks/Dependency-Version-Check/.env",
            format!(
                "MAX_FINDINGS=20\nCOOLDOWN_MINUTES=60\nPYTHON_EXECUTABLE={}\n",
                py_path.display()
            ),
        );

        let ss_in = HookInput::from_value(json!({
            "cwd": proj,
            "session_id": "dv-1",
            "hook_event_name": "SessionStart"
        }))
        .unwrap();
        let report = dependency_version_check::execute(&ss_in, Some(ClientId::Claude));
        assert_eq!(report.kind, HookResultKind::Context);
        for needle in [
            "npm /: lodash 4.17.0 -> 5.0.0 [major]",
            "pip: my_pkg 1.0.0 -> 1.1.0 [minor]",
            #[cfg(not(windows))]
            "go /: golang.org/x/text v0.14.0 -> v0.15.0 [minor]",
            "cargo UNCHECKED",
            "actions/checkout@v2 old major",
            "runtime pin .nvmrc: Node 14.21.0",
            "engines.node",
            "runtime pin .python-version: Python 3.8",
            "alpine:latest",
            "ubuntu floating/untagged",
            "node:16-alpine known end-of-life",
        ] {
            assert!(
                report.message.contains(needle),
                "{needle}: {}",
                report.message
            );
        }

        // Cached cooldown returns same report without re-running tools.
        let cached = dependency_version_check::execute(&ss_in, Some(ClientId::Claude));
        assert_eq!(cached.message, report.message);

        // UserPromptSubmit includes dep-prompt header + cached report.
        let up = dependency_version_check::execute(
            &HookInput::from_value(json!({
                "cwd": proj,
                "session_id": "dv-1",
                "hook_event_name": "UserPromptSubmit",
                "prompt": "upgrade dependency package now"
            }))
            .unwrap(),
            Some(ClientId::Claude),
        );
        assert!(
            up.message.contains("BEFORE dependency/runtime"),
            "{}",
            up.message
        );

        // Stop closing reminder cites urgent EOL/major count, then dedupes.
        let stop_in = HookInput::from_value(json!({
            "cwd": proj,
            "session_id": "dv-1",
            "hook_event_name": "Stop"
        }))
        .unwrap();
        let close = dependency_version_check::execute(&stop_in, Some(ClientId::Claude));
        assert_eq!(close.kind, HookResultKind::Advisory);
        assert!(close.message.contains("EOL/old-major"), "{}", close.message);
        assert_eq!(
            dependency_version_check::execute(&stop_in, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    run_isolated(
        "dependency_version_check_execute_scans_ecosystems_pins_docker_and_stop_reminder",
        CHILD,
        tmp.path(),
        Some(&tmp.path().join("bin")),
    );
}

#[test]
fn docs_freshness_execute_and_acknowledge_cover_baseline_push_deny_and_stop() {
    const CHILD: &str = "NHM_COV_DOCS_FRESH";
    if let Some(sandbox) = child_root::resolve(CHILD) {
        let s = Path::new(&sandbox);
        let repo = s.join("repo");
        init_github_repo(&repo, "owner/demo");
        let root_str = repo.to_str().unwrap();

        // SessionStart writes baseline silently.
        let ss = HookInput::from_value(json!({
            "cwd": repo,
            "session_id": "df-1",
            "hook_event_name": "SessionStart"
        }))
        .unwrap();
        assert_eq!(
            docs_freshness_check::execute(&ss, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Unsupported event and missing cwd are silent.
        assert_eq!(
            docs_freshness_check::execute(&HookInput::default(), Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        assert_eq!(
            docs_freshness_check::execute(
                &HookInput::from_value(json!({"cwd": repo, "hook_event_name": "UserPromptSubmit"}))
                    .unwrap(),
                Some(ClientId::Claude),
            )
            .kind,
            HookResultKind::Silent
        );

        // Clean Stop returns Silent.
        let stop = HookInput::from_value(json!({
            "cwd": repo,
            "session_id": "df-1",
            "hook_event_name": "Stop"
        }))
        .unwrap();
        assert_eq!(
            docs_freshness_check::execute(&stop, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Modify source file (different byte length to avoid ext4 racy-git) -> Stop reports docs review.
        write(
            &repo,
            "src/lib.rs",
            "pub fn demo_updated_value() -> i32 { 42 }\n",
        );
        let stop_blk = docs_freshness_check::execute(&stop, Some(ClientId::Claude));
        assert_eq!(
            stop_blk.kind,
            HookResultKind::Advisory,
            "{}",
            stop_blk.message
        );
        assert!(
            stop_blk.message.contains("DOCS FRESHNESS CHECK"),
            "{}",
            stop_blk.message
        );

        let push = HookInput::from_value(json!({
            "cwd": repo,
            "session_id": "df-1",
            "hook_event_name": "PreToolUse",
            "tool_input": {"command": "git push origin main"}
        }))
        .unwrap();
        let held = docs_freshness_check::execute(&push, Some(ClientId::Claude));
        assert_eq!(held.kind, HookResultKind::Deny, "{}", held.reason);
        assert!(held.reason.contains("Push held once"), "{}", held.reason);
        // Retry with same fingerprint passes silently.
        assert_eq!(
            docs_freshness_check::execute(&push, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Acknowledge rejects bad doc paths, accepts tracked README.md.
        assert!(
            docs_freshness_check::acknowledge(
                root_str,
                "fp1",
                "Updated",
                "../escape.md",
                "Updated guide"
            )
            .is_err()
        );
        assert!(
            docs_freshness_check::acknowledge(
                root_str,
                "fp1",
                "Updated",
                "untracked.md",
                "Updated guide"
            )
            .is_err()
        );
        assert_eq!(
            docs_freshness_check::acknowledge(
                root_str,
                "fp1",
                "Updated",
                "README.md",
                "Synced usage section with new return value"
            )
            .unwrap(),
            "Docs review acknowledged."
        );

        // PreToolUse push with broken skill manifest denies with skill-manifest-parity.
        write(&repo, "skills/widget/SKILL.md", "# Widget");
        let m_deny = docs_freshness_check::execute(&push, Some(ClientId::Claude));
        assert_eq!(m_deny.kind, HookResultKind::Deny);
        assert!(
            m_deny.reason.contains("Skill manifests:"),
            "{}",
            m_deny.reason
        );
        assert_eq!(m_deny.condition, "skill-manifest-parity");
        return;
    }
    let tmp = tempfile::tempdir().unwrap();
    run_isolated(
        "docs_freshness_execute_and_acknowledge_cover_baseline_push_deny_and_stop",
        CHILD,
        tmp.path(),
        None,
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;

#[path = "coverage_cases/dependency_inventory.rs"]
mod dependency_inventory;
