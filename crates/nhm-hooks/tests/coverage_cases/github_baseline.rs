use std::{collections::HashSet, fs, path::Path};

use super::{
    badges::get_readme_badge_state, collect_workflow_files, find_dependabot_path,
    get_github_about_gap, get_github_repo_metadata, inspect_structure, is_git_work_tree,
    parse_dependabot_coverage, raw_coverage_endpoint_gap, release_matrix::get_release_matrix_note,
};

fn put(root: &Path, file: &str, data: impl AsRef<[u8]>) {
    let path = root.join(file);
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, data).unwrap();
}

#[test]
fn baseline_matches_dependency_configuration_to_the_actual_package_directories() {
    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();
    for file in [
        "Cargo.toml",
        "web/package.json",
        "backend/pyproject.toml",
        "backend/uv.lock",
        "tools/pyproject.toml",
        "desktop/Tool.csproj",
        "src/main.rs",
        "web/index.ts",
        "logs/archive/package.json",
    ] {
        put(root, file, "");
    }

    assert!(find_dependabot_path(root).is_none());
    let filename = ".github/dependabot.yaml";
    put(
        root,
        filename,
        "version: 2\nupdates:\n  - package-ecosystem: cargo\n    directory: /\n  - package-ecosystem: npm\n    directories:\n      - /web/\n      - /admin\n  - package-ecosystem: uv\n    directory: backend\n",
    );
    let path = find_dependabot_path(root).unwrap();
    assert_eq!(path, root.join(filename));
    let (ecosystems, sources, complete, reasons) = inspect_structure(root);
    assert!(complete, "{reasons:?}");
    assert_eq!(sources, 2);
    assert_eq!(
        ecosystems
            .keys()
            .map(String::as_str)
            .collect::<HashSet<_>>(),
        HashSet::from([
            "cargo|/",
            "npm|/web",
            "uv|/backend",
            "pip|/tools",
            "nuget|/desktop"
        ]),
    );
    let mut coverage = HashSet::new();
    let mut malformed = false;
    parse_dependabot_coverage(
        &fs::read_to_string(path).unwrap(),
        &mut coverage,
        &mut malformed,
    );
    assert!(!malformed);
    assert!(coverage.contains("npm|/admin"));
    assert_eq!(
        ecosystems
            .keys()
            .filter(|key| !coverage.contains(*key))
            .map(String::as_str)
            .collect::<HashSet<_>>(),
        HashSet::from(["pip|/tools", "nuget|/desktop"]),
    );

    coverage.clear();
    parse_dependabot_coverage(
        "version: 1\nupdates:\n  - package-ecosystem: cargo\n    directory: /\n",
        &mut coverage,
        &mut malformed,
    );
    assert!(malformed);
    assert!(coverage.is_empty());
}

#[test]
fn release_report_detects_matrix_gaps_dedupes_and_stays_silent_for_corrected_workflow() {
    let repo = tempfile::tempdir().unwrap();
    let state = tempfile::tempdir().unwrap();
    let root = repo.path();
    let report = || get_release_matrix_note(root.to_str().unwrap(), Some(state.path()));
    assert!(report().is_empty());
    put(
        root,
        ".github/workflows/test.yaml",
        "name: Tests\nruns-on: macos-latest\n",
    );
    put(
        root,
        ".github/workflows/release.yml",
        "name: Release\nmatrix: [windows-latest, ubuntu-latest, macos-latest, i686]\n",
    );
    let gaps = report();
    for expected in [
        "release.yml",
        "32-bit i686",
        "macOS macos-latest",
        "no Windows arm64",
        "no Linux arm64",
        "no signed asset upload",
    ] {
        assert!(gaps.contains(expected), "{gaps}");
    }
    assert!(!gaps.contains("test.yaml"));
    assert!(report().is_empty());
    put(
        root,
        ".github/workflows/release.yml",
        "name: Release\nmatrix: [win-x64, win-arm64, linux-x64, linux-arm64]\nrun: sha256sum artifacts/* > SHA256SUMS\n",
    );
    assert!(report().is_empty());
}

#[test]
fn readme_inventory_deduplicates_badges_and_tracks_donation_section_separately() {
    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();
    assert!(!get_readme_badge_state(root).found);
    let status = "https://img.shields.io/badge/Tests-pass-green";
    let donate = "https://img.shields.io/badge/Support-donations-orange";
    put(
        root,
        "README.md",
        format!(
            "# Sample\n<div align=\"center\">\n![Tests]({status})\n![Tests again]({status})\n</div>\n![Support]({donate})\n"
        ),
    );
    let state = get_readme_badge_state(root);
    assert!(state.found && state.readable && state.donate_badge);
    assert!(!state.donate_section && !state.centred);
    assert_eq!(state.count, 2);
    put(
        root,
        "README.md",
        format!(
            "# Sample\n<div align=\"center\">\n![Tests]({status})\n![Support]({donate})\n</div>\n## Donate\n"
        ),
    );
    let state = get_readme_badge_state(root);
    assert!(state.centred && state.donate_section && state.donate_badge);
    put(root, "README.md", [0xff]);
    assert!(!get_readme_badge_state(root).readable);
}

#[test]
fn validation_detection_uses_step_body_not_comment_or_next_job() {
    use super::release_matrix::has_validation_command;
    assert!(has_validation_command(
        "steps:\n  - uses: local/type-check@v1\n"
    ));
    assert!(has_validation_command(
        "steps:\n  - run: |-\n\n      # commentary\n      cargo test --locked\n  - run: echo done\n",
    ));
    assert!(!has_validation_command(
        "steps:\n  - run: |\n      # cargo test\n      echo ready\n  - name: Lint\n    run: echo done\n",
    ));
    assert!(!has_validation_command(
        "steps:\n  - run: # cargo test\nnext-job: build\n"
    ));
}

#[test]
fn readme_badge_note_covers_missing_unreadable_counts_and_formatting_rules() {
    use super::badges::{ReadmeBadgeState, get_readme_badge_note};

    let missing = get_readme_badge_note(&ReadmeBadgeState::default());
    assert!(missing.contains("README missing"));

    let unreadable = get_readme_badge_note(&ReadmeBadgeState {
        found: true,
        readable: false,
        ..Default::default()
    });
    assert!(unreadable.contains("README unreadable"));

    let too_few = get_readme_badge_note(&ReadmeBadgeState {
        found: true,
        readable: true,
        count: 3,
        centred: false,
        donate_badge: false,
        donate_section: false,
        format: vec!["Badge #2 missing".to_owned()],
        ..Default::default()
    });
    for needle in [
        "Title badges: 3 < 12",
        "one <div align=\"center\">",
        "lacks Support-donations",
        "Badge #2 missing",
        "Missing ## Donate",
    ] {
        assert!(too_few.contains(needle), "{needle}: {too_few}");
    }

    let too_many = get_readme_badge_note(&ReadmeBadgeState {
        found: true,
        readable: true,
        count: 17,
        centred: true,
        donate_badge: true,
        donate_section: true,
        format: Vec::new(),
        ..Default::default()
    });
    assert!(too_many.contains("Title badges: 17 > 16"));
    assert!(!too_many.contains("Missing ## Donate"));
}

#[test]
fn readme_badge_format_checks_live_endpoints_colours_ordering_and_self_links() {
    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();

    // Only one linked badge -> Badge #2 missing, plus duplicate/shape/donate-not-last/self-link cases.
    put(
        root,
        "README.md",
        concat!(
            "# Demo\n<div align=\"center\">\n\n",
            "[![CI](https://img.shields.io/github/actions/workflow/status/o/r/ci.yml?style=flat-square&color=22c55e)](https://github.com/o/r/actions)\n",
            "\n</div>\n## Donate\n",
        ),
    );
    let one = get_readme_badge_state(root);
    assert!(
        one.format.iter().any(|s| s.contains("Badge #2 missing")),
        "{:?}",
        one.format
    );
    assert!(
        one.format.iter().any(|s| s.contains("mandatory missing")),
        "{:?}",
        one.format
    );

    // Live /endpoint coverage badge, HTML img badge, donate not last, shared colour, self link, bad shape.
    put(
        root,
        "README.md",
        concat!(
            "# Demo\n<div align=\"center\">\n\n",
            "[![CI](https://img.shields.io/github/actions/workflow/status/o/r/ci.yml?style=flat-square&color=22c55e)](https://img.shields.io/github/actions/workflow/status/o/r/ci.yml)\n",
            "[![Cov](https://img.shields.io/endpoint?url=https://example.invalid/cov.json&style=flat-square&color=22c55e)](https://github.com/o/r/actions/workflows/coverage.yml)\n",
            "[![Support donations](https://img.shields.io/badge/Support-donations-d04a9a)](#donate)\n",
            "[![Custom](https://img.shields.io/badge/Custom-value-abc123?style=plastic)](https://example.invalid)\n",
            "[![Another](https://img.shields.io/badge/Another-value-abc123)](#top)\n",
            "[![NoHex](https://img.shields.io/badge/NoHex-green)](https://img.shields.io/badge/NoHex-green)\n",
            "<img src=\"https://badgen.net/badge/icon/demo?icon=github\" />\n",
            "\n</div>\n",
        ),
    );
    let issues = get_readme_badge_state(root).format.join("; ");
    for needle in [
        "Badge #1 must be live linked CI status",
        "donations badge not last",
        "not plain flat-square",
        "shared colour(s) abc123",
        "linking to the image",
    ] {
        assert!(issues.contains(needle), "{needle}: {issues}");
    }

    // Local assets/badges SVG without coverage target or "cov" alt fails Badge #2 check; codecov passes.
    put(
        root,
        "README.md",
        concat!(
            "# Demo\n<div align=\"center\">\n\n",
            "[![CI](https://github.com/o/r/actions/workflows/ci.yml/badge.svg)](https://github.com/o/r/actions/workflows/ci.yml)\n",
            "[![Status](assets/badges/status.svg)](#status)\n",
            "\n</div>\n",
        ),
    );
    let local_fail = get_readme_badge_state(root).format.join("; ");
    assert!(
        local_fail.contains("Badge #2 must be live CI coverage %"),
        "{local_fail}"
    );

    put(
        root,
        "README.md",
        concat!(
            "# Demo\n<div align=\"center\">\n\n",
            "[![CI](https://github.com/o/r/actions/workflows/ci.yml/badge.svg)](https://github.com/o/r/actions/workflows/ci.yml)\n",
            "[![Codecov](https://codecov.io/gh/o/r/graph/badge.svg)](https://codecov.io/gh/o/r)\n",
            "[![Gitleaks](https://github.com/o/r/actions/workflows/gitleaks.yml/badge.svg)](https://github.com/o/r/actions/workflows/gitleaks.yml)\n",
            "\n</div>\n",
        ),
    );
    let cc = get_readme_badge_state(root);
    assert!(cc.format.is_empty(), "{:?}", cc.format);
    assert_eq!(cc.count, 3);
}

#[test]
fn release_matrix_handles_tag_push_trigger_bare_x86_and_stateless_calls() {
    let repo = tempfile::tempdir().unwrap();
    let root = repo.path();
    put(
        root,
        ".github/workflows/publish.yml",
        "name: Publish\non:\n  push:\n    tags:\n      - 'v*'\njobs:\n  build:\n    strategy:\n      matrix:\n        arch: [x86_64, x86]\n",
    );
    let note = get_release_matrix_note(root.to_str().unwrap(), None);
    assert!(note.contains("publish.yml"), "{note}");
    assert!(note.contains("32-bit x86"), "{note}");
    assert!(note.contains("no signed asset upload"), "{note}");

    // Pure x86_64 without bare x86 should not report 32-bit.
    put(
        root,
        ".github/workflows/publish.yml",
        "name: Publish\non:\n  push:\n    tags:\n      - 'v*'\nrun: gh release upload v1 out/*\narch: [x86_64]\n",
    );
    assert!(get_release_matrix_note(root.to_str().unwrap(), None).is_empty());
}

#[test]
fn dependabot_parser_handles_missing_directory_and_non_v2_and_bad_repo_slug() {
    let mut covered = HashSet::new();
    let mut malformed = false;
    parse_dependabot_coverage(
        "version: 2\nupdates:\n  - package-ecosystem: github-actions\n",
        &mut covered,
        &mut malformed,
    );
    assert!(!malformed);
    assert!(covered.contains("github-actions|/"));

    assert!(get_github_repo_metadata("not a valid slug").is_none());
    let repo = tempfile::tempdir().unwrap();
    put(repo.path(), ".github/dependabot.yml", "version: 2\n");
    assert_eq!(
        find_dependabot_path(repo.path()),
        Some(repo.path().join(".github/dependabot.yml"))
    );
    assert!(!is_git_work_tree(repo.path().to_str().unwrap()));
    assert!(collect_workflow_files(&repo.path().join("missing")).is_empty());
}

#[test]
fn github_about_gap_parses_fake_gh_response_cross_platform() {
    use std::env;
    use std::process::Command;

    const CHILD: &str = "NHM_COV_GH_ABOUT";
    if env::var_os(CHILD).is_some() {
        let metadata = get_github_repo_metadata("Acme/Demo").unwrap();
        let gap = get_github_about_gap("Acme/Demo", &metadata).unwrap();
        assert!(gap.contains("empty description"));
        assert!(gap.contains("Website must match the repo URL"));
        assert!(
            raw_coverage_endpoint_gap(Some(&metadata))
                .unwrap()
                .contains("private repository")
        );
        return;
    }

    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("bin");
    fs::create_dir_all(&bin).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let gp = bin.join("gh");
        fs::write(
            &gp,
            "#!/bin/sh\necho '{\"description\":\"\",\"homepageUrl\":\"https://wrong.example\",\"isPrivate\":true}'\n",
        )
        .unwrap();
        let mut p = fs::metadata(&gp).unwrap().permissions();
        p.set_mode(0o755);
        fs::set_permissions(&gp, p).unwrap();
    }
    #[cfg(windows)]
    {
        let src = bin.join("gh_about.rs");
        let exe = bin.join("gh.exe");
        fs::write(
            &src,
            "fn main() { println!(\"{}\", r#\"{\"description\":\"\",\"homepageUrl\":\"https://wrong.example\",\"isPrivate\":true}\"#); }\n",
        )
        .unwrap();
        let st = Command::new("rustc")
            .args(["-C", "debuginfo=0", "-o"])
            .arg(&exe)
            .arg(&src)
            .status()
            .unwrap();
        assert!(st.success());
    }
    let old = env::var_os("PATH").unwrap_or_default();
    let joined = env::join_paths(std::iter::once(bin).chain(env::split_paths(&old))).unwrap();
    let out = Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "github_baseline_check::coverage_github_baseline::github_about_gap_parses_fake_gh_response_cross_platform",
            "--nocapture",
        ])
        .env(CHILD, "1")
        .env_remove("GITHUB_BASELINE_SKIP_GH")
        .env("PATH", joined)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "gh_about failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn private_raw_coverage_endpoint_is_advisory_and_visibility_sensitive() {
    use serde_json::json;
    assert!(raw_coverage_endpoint_gap(Some(&json!({"isPrivate": false}))).is_none());
    assert!(
        raw_coverage_endpoint_gap(Some(&json!({"isPrivate": true})))
            .unwrap()
            .contains("invalid/inaccessible")
    );
    assert!(
        raw_coverage_endpoint_gap(None)
            .unwrap()
            .contains("visibility is unknown")
    );
}

#[test]
fn dependabot_parser_accepts_inline_comments_inline_arrays_and_block_bounds() {
    let yml = "\
version: 2 # comment
updates: # list
  - package-ecosystem: npm
    directories: [\"/\", \"/apps/web\"]
  - package-ecosystem: cargo
    directories:
      - \"/crates/a\"
  - package-ecosystem: github-actions
    directory: \"/\"
";
    let mut covered = HashSet::new();
    let mut malformed = false;
    parse_dependabot_coverage(yml, &mut covered, &mut malformed);
    assert!(!malformed);
    assert!(covered.contains("npm|/"));
    assert!(covered.contains("npm|/apps/web"));
    assert!(covered.contains("cargo|/crates/a"));
    assert!(covered.contains("github-actions|/"));
}
