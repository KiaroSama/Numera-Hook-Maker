use std::fs;
use std::process::Command;

use nhm_core::tokens::tokenize_command;
use nhm_hooks::github_baseline_check;
use nhm_hooks::rules_check;
use nhm_hooks::session_summary_check;
use nhm_hooks::session_summary_check::generation::test_generation_summary_text;
use nhm_hooks::skills_check;
use nhm_hooks::test_run_guard::local_build::get_local_heavy_build_finding;
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use serde_json::json;
use tempfile::tempdir;

#[test]
fn v110_session_summary_requires_two_separate_lines() {
    assert!(test_generation_summary_text(
        "**DONE: updated hooks**\n\n\n**REMAINING: none**"
    ));
    assert!(test_generation_summary_text(
        "\u{200f}\u{2067}**انجام شد: انجام شد**\u{2069}\n\n\n\u{200f}\u{2067}**باقی‌مانده: موردی نیست**\u{2069}"
    ));
    for inline in [
        "DONE: updated hooks | REMAINING: none",
        "DONE: updated hooks / REMAINING: none",
        "DONE: updated hooks ; REMAINING: none",
        "DONE: updated hooks | REMAINING - none",
        "DONE: updated hooks / REMAINING — none",
        "DONE: updated hooks ; REMAINING none",
        "DONE: انجام شد | باقی‌مانده: هیچ",
    ] {
        assert!(
            !test_generation_summary_text(inline),
            "should reject inline summary: {inline}"
        );
    }

    let tmp = tempdir().unwrap();
    let cwd = tmp.path().join("proj");
    fs::create_dir_all(&cwd).unwrap();
    let inp = HookInput::from_value(json!({
        "cwd": cwd,
        "session_id": "v110-sum-1",
        "hook_event_name": "SessionStart"
    }))
    .unwrap();
    let out = session_summary_check::execute(&inp, Some(ClientId::Claude));
    if out.kind == HookResultKind::Context {
        assert!(
            out.message.contains("plain Markdown paragraphs"),
            "{}",
            out.message
        );
        assert!(
            out.message.contains("2 full blank lines"),
            "{}",
            out.message
        );
    }
}

#[test]
fn v110_github_baseline_badges_and_workflow_linters() {
    let tmp = tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let wf_dir = repo.join(".github").join("workflows");
    let badge_dir = repo.join("assets").join("badges");
    fs::create_dir_all(&wf_dir).unwrap();
    fs::create_dir_all(&badge_dir).unwrap();
    let git_ok = Command::new("git")
        .args(["init", "-q"])
        .current_dir(&repo)
        .status()
        .is_ok_and(|s| s.success());
    assert!(git_ok, "git init failed");
    let remote_ok = Command::new("git")
        .args(["remote", "add", "origin", "https://github.com/o/r.git"])
        .current_dir(&repo)
        .status()
        .is_ok_and(|s| s.success());
    assert!(remote_ok, "git remote add failed");
    fs::write(repo.join("Cargo.toml"), "[package]\nname=\"demo\"\n").unwrap();
    fs::write(
        wf_dir.join("ci.yml"),
        "name: CI\non:\n  workflow_dispatch:\njobs:\n  test:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: cargo test\n",
    )
    .unwrap();
    fs::write(
        wf_dir.join("gitleaks.yml"),
        "name: Gitleaks\non:\n  push:\njobs:\n  scan:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: gitleaks git\n",
    )
    .unwrap();
    fs::write(
        badge_dir.join("coverage.svg"),
        "<svg><rect fill=\"#16a34a\"/><text>coverage</text><text>85.67%</text></svg>",
    )
    .unwrap();
    fs::write(
        repo.join("README.md"),
        concat!(
            "# Demo\n<div align=\"center\">\n\n",
            "[![CI](https://img.shields.io/github/actions/workflow/status/o/r/ci.yml?branch=main&label=CI&style=flat-square)](https://github.com/o/r/actions/workflows/ci.yml)\n",
            "[![coverage](assets/badges/coverage.svg)](https://github.com/o/r/actions/workflows/coverage.yml)\n",
            "[![Gitleaks](https://github.com/o/r/actions/workflows/gitleaks.yml/badge.svg?branch=main&event=push)](https://github.com/o/r/actions/workflows/gitleaks.yml)\n",
            "[![Lang](https://img.shields.io/badge/Rust-1.100.1-8b5cf6)](#top)\n",
            "[![OS](https://img.shields.io/badge/OS-Win%20%7C%20Linux-0891b2)](#top)\n",
            "[![Size](https://img.shields.io/badge/Size-1MB-ca8a04)](#top)\n",
            "[![Support donations](https://img.shields.io/badge/Support-donations-d04a9a)](#donate)\n\n",
            "</div>\n## Donate\n",
        ),
    )
    .unwrap();

    let inp = HookInput::from_value(json!({
        "cwd": repo,
        "session_id": "v110-gb-missing",
        "hook_event_name": "SessionStart"
    }))
    .unwrap();
    let res = github_baseline_check::execute(&inp, Some(ClientId::Claude));
    assert!(
        res.message
            .contains("Workflow linters missing (actionlint, zizmor)"),
        "{}",
        res.message
    );
    assert!(!res.message.contains("Badge #1 must be"), "{}", res.message);
    assert!(!res.message.contains("Badge #2 must be"), "{}", res.message);
    assert!(!res.message.contains("Badge #3 must be"), "{}", res.message);

    // Add both actionlint and zizmor -> workflow linter warning clears.
    fs::write(
        wf_dir.join("ci.yml"),
        "name: CI\non:\n  workflow_dispatch:\njobs:\n  test:\n    runs-on: ubuntu-24.04\n    steps:\n      - run: actionlint\n      - run: zizmor .github/workflows\n      - run: cargo test\n",
    )
    .unwrap();
    let inp2 = HookInput::from_value(json!({
        "cwd": repo,
        "session_id": "v110-gb-ok",
        "hook_event_name": "SessionStart"
    }))
    .unwrap();
    let res2 = github_baseline_check::execute(&inp2, Some(ClientId::Claude));
    assert!(
        !res2.message.contains("Workflow linters missing"),
        "{}",
        res2.message
    );

    // Static >85% SVG placeholder and wrong label= query parameters must be rejected.
    fs::write(
        badge_dir.join("coverage.svg"),
        "<svg><text>coverage</text><text>&gt;85%</text></svg>",
    )
    .unwrap();
    fs::write(
        repo.join("README.md"),
        concat!(
            "# Demo\n<div align=\"center\">\n\n",
            "[![CI](https://img.shields.io/github/actions/workflow/status/o/r/ci.yml?label=build&style=flat-square)](https://github.com/o/r/actions/workflows/ci.yml)\n",
            "[![coverage](assets/badges/coverage.svg)](https://github.com/o/r/actions/workflows/coverage.yml)\n",
            "[![Gitleaks](https://github.com/o/r/actions/workflows/gitleaks.yml/badge.svg)](https://github.com/o/r/actions/workflows/gitleaks.yml)\n",
            "[![Support donations](https://img.shields.io/badge/Support-donations-d04a9a)](#donate)\n\n",
            "</div>\n## Donate\n",
        ),
    )
    .unwrap();
    let inp3 = HookInput::from_value(json!({
        "cwd": repo,
        "session_id": "v110-gb-bad-badges",
        "hook_event_name": "SessionStart"
    }))
    .unwrap();
    let res3 = github_baseline_check::execute(&inp3, Some(ClientId::Claude));
    assert!(
        res3.message
            .contains("Badge #1 must be live linked CI status"),
        "{}",
        res3.message
    );
    assert!(
        res3.message.contains("Badge #2 must be live CI coverage %"),
        "{}",
        res3.message
    );

    // Endpoint badge with wrong label and static >85% alt text also fail.
    fs::write(
        repo.join("README.md"),
        concat!(
            "# Demo\n<div align=\"center\">\n\n",
            "[![CI](https://github.com/o/r/actions/workflows/ci.yml/badge.svg)](https://github.com/o/r/actions/workflows/ci.yml)\n",
            "[![coverage >85%](https://img.shields.io/endpoint?url=https://example.com/cov.json&label=cov&style=flat-square)](https://github.com/o/r/actions/workflows/coverage.yml)\n",
            "[![Gitleaks](https://github.com/o/r/actions/workflows/gitleaks.yml/badge.svg)](https://github.com/o/r/actions/workflows/gitleaks.yml)\n",
            "</div>\n",
        ),
    )
    .unwrap();
    let inp4 = HookInput::from_value(json!({
        "cwd": repo,
        "session_id": "v110-gb-bad-endpoint",
        "hook_event_name": "SessionStart"
    }))
    .unwrap();
    let res4 = github_baseline_check::execute(&inp4, Some(ClientId::Claude));
    assert!(
        res4.message.contains("Badge #2 must be live CI coverage %"),
        "{}",
        res4.message
    );

    // Local SVG missing numeric percentage fails.
    fs::write(
        badge_dir.join("coverage.svg"),
        "<svg><text>unknown</text></svg>",
    )
    .unwrap();
    fs::write(
        repo.join("README.md"),
        concat!(
            "# Demo\n<div align=\"center\">\n\n",
            "[![CI](https://github.com/o/r/actions/workflows/ci.yml/badge.svg)](https://github.com/o/r/actions/workflows/ci.yml)\n",
            "[![coverage](assets/badges/coverage.svg)](https://github.com/o/r/actions/workflows/coverage.yml)\n",
            "[![Gitleaks](https://github.com/o/r/actions/workflows/gitleaks.yml/badge.svg)](https://github.com/o/r/actions/workflows/gitleaks.yml)\n",
            "</div>\n",
        ),
    )
    .unwrap();
    let inp5 = HookInput::from_value(json!({
        "cwd": repo,
        "session_id": "v110-gb-no-pct",
        "hook_event_name": "SessionStart"
    }))
    .unwrap();
    let res5 = github_baseline_check::execute(&inp5, Some(ClientId::Claude));
    assert!(
        res5.message.contains("Badge #2 must be live CI coverage %"),
        "{}",
        res5.message
    );
}

#[test]
fn v110_rules_check_flags_eslint_prettier_and_python_alternatives() {
    let tmp = tempdir().unwrap();
    let js_repo = tmp.path().join("js-app");
    fs::create_dir_all(&js_repo).unwrap();
    fs::write(
        js_repo.join("package.json"),
        r#"{"name":"demo","devDependencies":{"eslint":"^9.0.0","prettier":"^3.0.0"}}"#,
    )
    .unwrap();

    // PreToolUse writing eslint.config.mjs triggers JS linter ban reminder.
    let pre = HookInput::from_value(json!({
        "cwd": js_repo,
        "session_id": "v110-rules-js-pre",
        "hook_event_name": "PreToolUse",
        "tool_name": "Write",
        "tool_input": { "file_path": js_repo.join("eslint.config.mjs"), "content": "export default [];" }
    }))
    .unwrap();
    let pre_out = rules_check::execute(&pre, Some(ClientId::Claude));
    assert_eq!(pre_out.kind, HookResultKind::Advisory);
    assert!(pre_out.message.contains("Oxlint"), "{}", pre_out.message);
    assert!(pre_out.message.contains("Oxfmt"), "{}", pre_out.message);
    assert!(
        pre_out
            .message
            .contains("oxlint-config:migrate-oxlint-config"),
        "{}",
        pre_out.message
    );

    // PreToolUse editing package.json adding prettier triggers once per session.
    let pre_pkg = HookInput::from_value(json!({
        "cwd": js_repo,
        "session_id": "v110-rules-js-pkg",
        "hook_event_name": "PreToolUse",
        "tool_name": "Edit",
        "tool_input": { "file_path": js_repo.join("package.json"), "new_string": "\"prettier\": \"3\"" }
    }))
    .unwrap();
    let pkg_out = rules_check::execute(&pre_pkg, Some(ClientId::Claude));
    assert_eq!(pkg_out.kind, HookResultKind::Advisory);
    assert!(
        pkg_out.message.contains("STRICTLY BANNED"),
        "{}",
        pkg_out.message
    );

    // Python repo mentioning flake8/black triggers Ruff reminder.
    let py_repo = tmp.path().join("py-app");
    fs::create_dir_all(&py_repo).unwrap();
    fs::write(py_repo.join("pyproject.toml"), "[project]\nname='demo'\n").unwrap();
    let py_pre = HookInput::from_value(json!({
        "cwd": py_repo,
        "session_id": "v110-rules-py",
        "hook_event_name": "PreToolUse",
        "tool_name": "Bash",
        "tool_input": { "command": "flake8 src" }
    }))
    .unwrap();
    let py_out = rules_check::execute(&py_pre, Some(ClientId::Claude));
    assert_eq!(py_out.kind, HookResultKind::Advisory);
    assert!(py_out.message.contains("Ruff"), "{}", py_out.message);
    assert!(
        py_out.message.contains("languages/python.md"),
        "{}",
        py_out.message
    );
}

#[test]
fn v110_test_run_guard_allows_fast_linters_and_safe_wrappers() {
    let root = "/opt/demo";
    for allowed in [
        "oxlint src",
        "oxfmt --check src",
        "vp lint",
        "vp fmt --check",
        "vp check",
        "ruff check .",
        "ruff format --check",
        "actionlint",
        "zizmor .github/workflows",
        "shellcheck run.sh",
        "shfmt -d run.sh",
        "hadolint Dockerfile",
        "taplo check Cargo.toml",
        "sqlfluff lint db.sql",
        "markdownlint-cli2 README.md",
        "typos",
        "cargo-deny check",
        "npx oxlint src",
        "pnpm exec oxfmt --check",
        "uv run ruff check .",
        "python -m ruff format --check",
    ] {
        let toks = tokenize_command(allowed);
        let hit = get_local_heavy_build_finding(&toks, root, None, false, &[]);
        assert!(hit.is_none(), "expected allowed: {allowed}, got {hit:?}");
    }

    // Coverage/all/test commands remain blocked even via allowed wrappers.
    for blocked in [
        "pytest --coverage",
        "npx vitest",
        "cargo test --workspace",
        "cargo build --release",
    ] {
        let toks = tokenize_command(blocked);
        let hit = get_local_heavy_build_finding(&toks, root, None, false, &[]);
        assert!(hit.is_some(), "expected blocked: {blocked}");
    }
}

#[test]
fn v110_skills_check_routes_prettier_and_oxfmt_prompts() {
    let tmp = tempdir().unwrap();
    let repo = tmp.path().join("web");
    fs::create_dir_all(&repo).unwrap();
    let inp = HookInput::from_value(json!({
        "cwd": repo,
        "session_id": "v110-skills-1",
        "hook_event_name": "UserPromptSubmit",
        "prompt": "migrate prettier and eslint to oxfmt and oxlint"
    }))
    .unwrap();
    // Smoke-execute to confirm no panics; matching_and_stop unit tests assert exact scoring.
    let _ = skills_check::execute(&inp, Some(ClientId::Claude));
}
