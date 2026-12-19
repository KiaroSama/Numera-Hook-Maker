use std::fs;

use nhm_hooks::ignore_rules_check::ecosystem::{
    compute_ecosystem_ignore_finding, convert_to_ecosystem_key, dotnet_to_lower_invariant,
    format_ecosystem_ignore_line, get_project_ecosystems,
};
use tempfile::tempdir;

#[test]
fn ecosystem_ignore_covers_all_detection_write_lockfile_negation_and_dedup_paths() {
    assert_eq!(
        dotnet_to_lower_invariant("AbC\u{0130}\u{017F}"),
        "abc\u{0130}\u{017F}"
    );
    assert_eq!(convert_to_ecosystem_key("  /**/**/Target/ "), "target/");

    let dir = tempdir().unwrap();
    let sub = dir.path().join("App");
    fs::create_dir_all(&sub).unwrap();
    fs::write(dir.path().join("Cargo.toml"), "[package]\nname='x'\n").unwrap();
    fs::write(dir.path().join("Cargo.lock"), "").unwrap();
    fs::write(dir.path().join("package.json"), "{}").unwrap();
    fs::write(dir.path().join("package-lock.json"), "{}").unwrap();
    fs::write(sub.join("Demo.csproj"), "<Project/>").unwrap();
    fs::write(
        dir.path().join(".gitignore"),
        "!.cargo/config.toml\n# comment\n\n",
    )
    .unwrap();

    let ecos = get_project_ecosystems(dir.path());
    assert!(ecos.iter().any(|e| e == "Rust"));
    assert!(ecos.iter().any(|e| e == "Node"));
    assert!(ecos.iter().any(|e| e == ".NET"));

    // Read-only mode reports missing patterns, lockfiles, and !.cargo negation warning.
    let existing = vec!["!.cargo/config.toml".to_owned(), "# note".to_owned()];
    let f = compute_ecosystem_ignore_finding(
        dir.path(),
        &existing,
        &[],
        &["Cargo.lock".to_owned()],
        false,
    );
    assert!(!f.missing.is_empty());
    assert!(f.cargo_negation);
    assert!(f.lockfiles.iter().any(|l| l == "Cargo.lock ignored"));
    assert!(
        f.lockfiles
            .iter()
            .any(|l| l == "package-lock.json untracked")
    );
    assert_eq!(f.written, 0);

    let state = tempdir().unwrap();
    let cwd = dir.path().to_string_lossy().into_owned();
    let line = format_ecosystem_ignore_line(&f, &cwd, Some(state.path()));
    assert!(line.contains("Ecosystem ignores missing"));
    assert!(line.contains("Lockfiles must stay tracked:"));
    assert!(line.contains("WARNING: .cargo/ takes zero exceptions"));
    // Second call with identical line is deduplicated to empty string.
    assert_eq!(
        format_ecosystem_ignore_line(&f, &cwd, Some(state.path())),
        ""
    );

    // Write mode appends ecosystem ignores and flips verb to Appended.
    let fw = compute_ecosystem_ignore_finding(dir.path(), &existing, &[], &[], true);
    assert!(fw.written > 0);
    let updated = fs::read_to_string(dir.path().join(".gitignore")).unwrap();
    assert!(updated.contains("ECOSYSTEM_PATTERNS=write"));
    let line_w = format_ecosystem_ignore_line(&fw, &cwd, None);
    assert!(line_w.contains("Appended ecosystem ignores"));

    // Empty finding produces empty line.
    let clean_dir = tempdir().unwrap();
    let empty_f = compute_ecosystem_ignore_finding(clean_dir.path(), &[], &[], &[], false);
    assert!(empty_f.missing.is_empty());
    assert_eq!(format_ecosystem_ignore_line(&empty_f, &cwd, None), "");
    // Missing directory returns empty ecosystems without panicking.
    assert!(get_project_ecosystems(&clean_dir.path().join("nope")).is_empty());
}
