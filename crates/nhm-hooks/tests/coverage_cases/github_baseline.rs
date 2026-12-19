use std::{collections::HashSet, fs, path::Path};

use super::{
    badges::get_readme_badge_state, find_dependabot_path, inspect_structure,
    parse_dependabot_coverage, release_matrix::get_release_matrix_note,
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
