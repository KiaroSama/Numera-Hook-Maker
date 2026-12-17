//! Per-ecosystem `.gitignore` blocks and tracked lockfiles (`hooks/Ignore-Rules-Check/_ecosystemignore.ps1`).

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use nhm_core::hash::short_hash;
use regex::Regex;

/// Ordered per-ecosystem ignore patterns (manifest-gated, never speculative).
pub const ECOSYSTEM_IGNORE_LISTS: &[(&str, &[&str])] = &[
    (
        "Rust",
        &[
            "/target/",
            "**/target/",
            "/bin/",
            "/debug/",
            "**/*.rs.bk",
            "*.pdb",
            "**/mutants.out*/",
            "rustc-ice-*.txt",
            "/.cargo/",
            "**/.cargo/",
            "/vendor/",
            "*.profraw",
            "*.profdata",
            "lcov.info",
            "tarpaulin-report.*",
            "cobertura.xml",
            "flamegraph.svg",
            "perf.data",
            "perf.data.old",
            "/criterion/",
        ],
    ),
    (
        "Python",
        &[
            "__pycache__/",
            "*.py[cod]",
            "*.so",
            ".venv/",
            "venv/",
            "build/",
            "dist/",
            "*.egg-info/",
            ".eggs/",
            ".pytest_cache/",
            ".mypy_cache/",
            ".ruff_cache/",
            ".tox/",
            ".nox/",
            ".coverage",
            ".coverage.*",
            "htmlcov/",
            "coverage.xml",
            ".hypothesis/",
            ".ipynb_checkpoints/",
            "__pypackages__/",
        ],
    ),
    (
        "Node",
        &[
            "node_modules/",
            "dist/",
            "build/",
            "out/",
            ".next/",
            ".nuxt/",
            ".output/",
            ".svelte-kit/",
            ".turbo/",
            ".vercel/",
            ".wrangler/",
            "coverage/",
            ".nyc_output/",
            "*.tsbuildinfo",
            ".eslintcache",
            ".cache/",
            ".parcel-cache/",
            "npm-debug.log*",
            "yarn-debug.log*",
            "yarn-error.log*",
            ".pnpm-store/",
            ".yarn/*",
            "!.yarn/patches",
            "!.yarn/plugins",
            "!.yarn/releases",
        ],
    ),
    (
        ".NET",
        &[
            "[Bb]in/",
            "[Oo]bj/",
            ".vs/",
            "*.user",
            "*.suo",
            "*.rsuser",
            "[Tt]est[Rr]esult*/",
            "*.trx",
            "artifacts/",
            "*.nupkg",
            "*.snupkg",
            ".nuget/packages/",
        ],
    ),
    (
        "C/C++",
        &[
            "build/",
            "[Bb]uild-*/",
            "cmake-build-*/",
            "CMakeFiles/",
            "CMakeCache.txt",
            "cmake_install.cmake",
            "compile_commands.json",
            "*.o",
            "*.obj",
            "*.a",
            "*.lib",
            "*.so",
            "*.dylib",
            "*.dll",
            "*.exe",
            "*.pdb",
            "*.ilk",
            "*.pch",
            "*.gch",
            "vcpkg_installed/",
            ".cache/",
        ],
    ),
    (
        "Go",
        &[
            "*.exe",
            "*.test",
            "*.out",
            "coverage.*",
            "*.coverprofile",
            "/bin/",
            "/dist/",
        ],
    ),
    (
        "Java/Kotlin",
        &[
            "*.class",
            "*.jar",
            "*.war",
            "*.ear",
            "target/",
            "build/",
            ".gradle/",
            "out/",
            ".kotlin/",
            "hs_err_pid*",
            "replay_pid*",
            "*.iml",
            "!gradle/wrapper/gradle-wrapper.jar",
        ],
    ),
    (
        "Swift",
        &[
            ".build/",
            ".swiftpm/",
            "DerivedData/",
            "xcuserdata/",
            "*.xcuserstate",
            "*.hmap",
            "*.ipa",
            "*.dSYM",
            "*.dSYM.zip",
            "Carthage/Build/",
            "fastlane/report.xml",
            "fastlane/test_output/",
        ],
    ),
    (
        "Dart",
        &[
            ".dart_tool/",
            "build/",
            ".flutter-plugins",
            ".flutter-plugins-dependencies",
            ".packages",
            "doc/api/",
        ],
    ),
];

/// Ecosystem manifest detection patterns.
pub const ECOSYSTEM_MANIFESTS: &[(&str, &[&str])] = &[
    ("Rust", &["Cargo.toml"]),
    (
        "Python",
        &[
            "pyproject.toml",
            "setup.py",
            "setup.cfg",
            "requirements.txt",
            "Pipfile",
        ],
    ),
    ("Node", &["package.json"]),
    (
        ".NET",
        &["*.sln", "*.csproj", "*.fsproj", "Directory.Build.props"],
    ),
    ("C/C++", &["CMakeLists.txt", "meson.build"]),
    ("Go", &["go.mod"]),
    (
        "Java/Kotlin",
        &[
            "pom.xml",
            "build.gradle",
            "build.gradle.kts",
            "settings.gradle.kts",
        ],
    ),
    ("Swift", &["Package.swift"]),
    ("Dart", &["pubspec.yaml"]),
];

/// Application lockfiles that must remain tracked.
pub const TRACKED_LOCKFILES: &[&str] = &[
    "Cargo.lock",
    "package-lock.json",
    "pnpm-lock.yaml",
    "yarn.lock",
    "poetry.lock",
    "uv.lock",
    "go.sum",
    "pubspec.lock",
    "Package.resolved",
    "packages.lock.json",
];

/// Matches `.NET` `String.ToLowerInvariant()` per-char lowering.
pub fn dotnet_to_lower_invariant(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\u{0130}' | '\u{017F}' => out.push(ch),
            _ => out.extend(ch.to_lowercase()),
        }
    }
    out
}

/// Port of `ConvertTo-EcosystemKey` (`hooks/Ignore-Rules-Check/_ecosystemignore.ps1:33`).
pub fn convert_to_ecosystem_key(line: &str) -> String {
    let mut s = line.trim();
    while let Some(rest) = s.strip_prefix("**/").or_else(|| s.strip_prefix('/')) {
        s = rest;
    }
    dotnet_to_lower_invariant(s)
}

fn dir_has_manifest(dir: &Path, pattern: &str) -> bool {
    let Ok(entries) = fs::read_dir(dir) else {
        return false;
    };
    if let Some(suffix) = pattern.strip_prefix('*') {
        let suffix_lower = suffix.to_ascii_lowercase();
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_file() {
                continue;
            }
            if entry
                .file_name()
                .to_string_lossy()
                .to_ascii_lowercase()
                .ends_with(&suffix_lower)
            {
                return true;
            }
        }
        false
    } else {
        dir.join(pattern).is_file()
    }
}

/// Detects project ecosystems whose manifest sits at `cwd` (or one directory down for `.NET` `*proj`).
pub fn get_project_ecosystems(cwd: &Path) -> Vec<String> {
    let mut found = Vec::new();
    for (name, patterns) in ECOSYSTEM_MANIFESTS {
        let mut matched = false;
        for pattern in *patterns {
            if dir_has_manifest(cwd, pattern) {
                matched = true;
                break;
            }
            if *name == ".NET"
                && pattern.ends_with("proj")
                && let Ok(entries) = fs::read_dir(cwd)
            {
                for sub in entries
                    .flatten()
                    .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false))
                    .take(40)
                {
                    if dir_has_manifest(&sub.path(), pattern) {
                        matched = true;
                        break;
                    }
                }
                if matched {
                    break;
                }
            }
        }
        if matched {
            found.push((*name).to_owned());
        }
    }
    found
}

/// Result of inspecting ecosystem `.gitignore` coverage and lockfiles.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcosystemIgnoreFinding {
    pub missing: Vec<(String, Vec<String>)>,
    pub lockfiles: Vec<String>,
    pub written: usize,
    pub cargo_negation: bool,
}

/// Computes missing ecosystem ignore rules, optional `.gitignore` write, and lockfile notes.
pub fn compute_ecosystem_ignore_finding(
    cwd: &Path,
    existing_lines: &[String],
    tracked_files: &[String],
    ignored_lockfiles: &[String],
    write_mode: bool,
) -> EcosystemIgnoreFinding {
    let mut have: HashSet<String> = HashSet::new();
    for line in existing_lines {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            have.insert(convert_to_ecosystem_key(line));
        }
    }
    let ecosystems = get_project_ecosystems(cwd);
    let mut missing: Vec<(String, Vec<String>)> = Vec::new();
    let mut append: Vec<String> = Vec::new();

    for name in &ecosystems {
        let Some((_, patterns)) = ECOSYSTEM_IGNORE_LISTS.iter().find(|(k, _)| *k == name) else {
            continue;
        };
        let lack: Vec<String> = patterns
            .iter()
            .filter(|p| !have.contains(&convert_to_ecosystem_key(p)))
            .map(|p| (*p).to_owned())
            .collect();
        if lack.is_empty() {
            continue;
        }
        append.push(format!("# {name}"));
        for item in &lack {
            append.push(item.clone());
            have.insert(convert_to_ecosystem_key(item));
        }
        missing.push((name.clone(), lack));
    }

    let cargo_negation = if ecosystems.iter().any(|e| e == "Rust") {
        Regex::new(r"^!\s*/?\.cargo(?:/(?:config\.toml)?)?$")
            .ok()
            .is_some_and(|re| existing_lines.iter().any(|l| re.is_match(l.trim())))
    } else {
        false
    };

    let mut written = 0usize;
    if write_mode && !missing.is_empty() {
        let path = cwd.join(".gitignore");
        let text = fs::read_to_string(&path).unwrap_or_default();
        let trimmed_end = text.trim_end();
        let mut out = String::new();
        if !trimmed_end.is_empty() {
            out.push_str(trimmed_end);
            out.push_str("\n\n");
        }
        out.push_str("# Hook Maker: ecosystem ignores (ECOSYSTEM_PATTERNS=write)\n");
        out.push_str(&append.join("\n"));
        out.push('\n');
        if fs::write(&path, out.as_bytes()).is_ok() {
            written = append.iter().filter(|l| !l.starts_with("# ")).count();
        }
    }

    let mut notes = Vec::new();
    for lock in TRACKED_LOCKFILES {
        if !cwd.join(lock).is_file() {
            continue;
        }
        if ignored_lockfiles.iter().any(|i| i == lock) {
            notes.push(format!("{lock} ignored"));
        } else if !tracked_files.iter().any(|t| t == lock) {
            notes.push(format!("{lock} untracked"));
        }
    }

    EcosystemIgnoreFinding {
        missing,
        lockfiles: notes,
        written,
        cargo_negation,
    }
}

/// Formats one deduplicated advisory line for ecosystem findings (`Get-EcosystemIgnoreLine`).
pub fn format_ecosystem_ignore_line(
    finding: &EcosystemIgnoreFinding,
    cwd: &str,
    state_dir: Option<&Path>,
) -> String {
    let mut parts = Vec::new();
    for (name, lack) in &finding.missing {
        let shown: Vec<&str> = lack.iter().take(4).map(String::as_str).collect();
        let mut summary = shown.join(" ");
        if lack.len() > 4 {
            summary.push_str(&format!(" +{}", lack.len() - 4));
        }
        parts.push(format!("{name}: {summary}"));
    }

    let mut line = String::new();
    if !parts.is_empty() {
        let verb = if finding.written > 0 {
            "Appended ecosystem ignores"
        } else {
            "Ecosystem ignores missing (ECOSYSTEM_PATTERNS=write appends)"
        };
        line = format!("{verb} - {}", parts.join("; "));
    }
    if !finding.lockfiles.is_empty() {
        if !line.is_empty() {
            line.push('\n');
        }
        line.push_str(&format!(
            "Lockfiles must stay tracked: {}",
            finding.lockfiles.join(", ")
        ));
    }
    if finding.cargo_negation {
        if !line.is_empty() {
            line.push('\n');
        }
        line.push_str("WARNING: .cargo/ takes zero exceptions; drop the !.cargo negation, never track or push .cargo/config.toml");
    }
    if line.is_empty() {
        return String::new();
    }

    if let Some(dir) = state_dir {
        let state = dir.join(format!(
            "IgnoreRulesCheck-eco-{}.txt",
            short_hash(&dotnet_to_lower_invariant(cwd))
        ));
        let fp = short_hash(&line);
        if let Ok(prev) = fs::read_to_string(&state)
            && prev.trim() == fp
        {
            return String::new();
        }
        let _ = fs::create_dir_all(dir);
        let _ = fs::write(&state, fp.as_bytes());
    }
    line
}
