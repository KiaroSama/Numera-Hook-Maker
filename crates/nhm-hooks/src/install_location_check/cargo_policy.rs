//! Cargo cache, single-binary `/bin/`, and Python UTF-8 PreToolUse policy checks.

use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use nhm_core::paths::normalize_path;
use nhm_core::tokens::{program_name, tokenize_command};
use regex::Regex;

use super::families::{PolicyWarning, test_install_flag};

static RE_WSL_CFG: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?:^|[\s="'])/home/mobin/\.cargo/config\.toml(?:$|[\s"'])"#).ok()
});
static RE_BUILD_SECTION: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s*\[\s*build\s*\]\s*(?:#.*)?$").ok());
static RE_BUILD_DIR: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"^\s*build-dir\s*=\s*(?:"([^"]+)"|'([^']+)')\s*(?:#.*)?$"#).ok());
static RE_WSL_CHOME: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"^\s*CARGO_HOME\s*=\s*(?:\{\s*value\s*=\s*)?["']/mnt/g(?:/|["'])"#).ok()
});
static RE_TDIR: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"^CARGO_TARGET_DIR=["']?[^"'\s]"#).ok());
static RE_PS_TDIR: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"^\$env:CARGO_TARGET_DIR\s*="#).ok());
static RE_PS_EMPTY: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"=\s*(?:\$null|["']{2})$"#).ok());
static RE_MNT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"^(CARGO_HOME|CARGO_BUILD_BUILD_DIR)=["']?/mnt/g(?:/|["']?$)"#).ok()
});
static RE_ENV_ASSIGN: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*=").ok());
static RE_WSL_CFG_BDIR: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?:^|\s)--config(?:=|\s+)["']?build\.build-dir\s*=\s*["']?/mnt/g(?:/|["']|$)"#)
        .ok()
});
static RE_RUSTUP_INSTALL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(?:toolchain )?install\s+[^-\s]").ok());
static RE_PY_UTF8: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)^PYTHONIOENCODING=['"]?utf-?8['"]?$"#).ok());
static RE_EXE_COPY: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)target[\\/](?:debug|release)[\\/].*\.exe").ok());
static RE_BASH_C: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^-[a-z]*c[a-z]*$").ok());
static RE_CARGO_INC_ONE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:^|[\s;"'])(?:\$env:)?CARGO_INCREMENTAL\s*=\s*["']?1["']?(?:$|[\s;"'])"#)
        .ok()
});

fn collect_cargo_config_warnings(wsl: bool, tokens: &[String], out: &mut Vec<PolicyWarning>) {
    let mut path = if wsl {
        std::env::var("INSTALL_LOCATION_CARGO_WSL_CONFIG").unwrap_or_default()
    } else {
        std::env::var("INSTALL_LOCATION_CARGO_WIN_CONFIG").unwrap_or_default()
    };
    let expected = if wsl {
        "/home/mobin/.cache/rust-build-cache/linux"
    } else {
        "H:/Programming Languages/Rust/Rust Build Cache/windows"
    };
    if wsl {
        let default = "/home/mobin/.cargo/config.toml";
        let joined = tokens.join(" ");
        let mentioned = RE_WSL_CFG.as_ref().is_some_and(|r| r.is_match(&joined));
        if path.is_empty() && (Path::new(default).is_file() || mentioned) {
            path = default.to_owned();
        }
    } else if path.is_empty() && Path::new(r"H:\Programming Languages\Rust\cargo").is_dir() {
        path = r"H:\Programming Languages\Rust\cargo\config.toml".to_owned();
    }
    if path.is_empty() {
        return;
    }

    let lines: Vec<String> = match fs::metadata(&path) {
        Ok(m) if !m.is_dir() && m.len() <= 65536 => fs::read_to_string(&path)
            .map(|s| s.lines().map(str::to_owned).collect())
            .unwrap_or_default(),
        _ => Vec::new(),
    };
    let mut in_build = false;
    let mut has_build_dir = false;

    for line in &lines {
        if line.trim_start().starts_with('[') {
            in_build = RE_BUILD_SECTION.as_ref().is_some_and(|r| r.is_match(line));
            continue;
        }
        if in_build
            && let Some(caps) = RE_BUILD_DIR.as_ref().and_then(|r| r.captures(line))
            && let Some(bdir_val) = caps
                .get(1)
                .or_else(|| caps.get(2))
                .map(|m| m.as_str().trim())
            && !bdir_val.is_empty()
        {
            has_build_dir = true;
            if wsl && (bdir_val.starts_with("/mnt/g/") || bdir_val == "/mnt/g") {
                out.push(PolicyWarning {
                    key: "cargo-wsl-mnt-g".to_owned(),
                    message: format!("WSL Cargo build-dir is on /mnt/g/. Use {expected}."),
                });
            }
        }
        if wsl && RE_WSL_CHOME.as_ref().is_some_and(|r| r.is_match(line)) {
            out.push(PolicyWarning {
                key: "cargo-wsl-mnt-g".to_owned(),
                message: "WSL CARGO_HOME is on /mnt/g/. Use /home/mobin/.cargo.".to_owned(),
            });
        }
    }
    if !has_build_dir {
        out.push(PolicyWarning {
            key: "cargo-missing-build-dir".to_owned(),
            message: format!("Cargo config {path} needs [build] build-dir = \"{expected}\"."),
        });
    }
}

fn collect_cargo_cache_warnings(tokens_in: &[String], out: &mut Vec<PolicyWarning>) {
    let mut tokens: Vec<String> = tokens_in.to_vec();
    let mut idx = 0usize;
    let mut wsl = false;
    let mut unwrapped = false;
    let mut target_dir = false;
    let mut on_mnt_home = false;
    let mut on_mnt_bdir = false;

    let joined_raw = tokens_in.join(" ");
    if RE_CARGO_INC_ONE
        .as_ref()
        .is_some_and(|r| r.is_match(&joined_raw))
    {
        out.push(PolicyWarning {
            key: "cargo-incremental-enabled".to_owned(),
            message: "SSD/SCCACHE: do not set CARGO_INCREMENTAL=1; keep CARGO_INCREMENTAL=0 for global sccache (H:\\Programming Languages\\Rust\\cargo\\config.toml).".to_owned(),
        });
    }

    while idx < tokens.len() {
        let arg = &tokens[idx];
        let prog = program_name(arg);
        if prog == "wsl" && !wsl {
            wsl = true;
            idx += 1;
            continue;
        }
        if wsl
            && matches!(
                arg.as_str(),
                "-d" | "--distribution" | "-u" | "--user" | "--cd"
            )
        {
            idx += 2;
            continue;
        }
        if wsl && arg.starts_with('-') {
            idx += 1;
            continue;
        }
        if wsl
            && !unwrapped
            && matches!(prog.as_str(), "bash" | "sh")
            && idx + 2 < tokens.len()
            && RE_BASH_C
                .as_ref()
                .is_some_and(|r| r.is_match(&tokens[idx + 1]))
        {
            unwrapped = true;
            tokens = tokenize_command(&tokens[idx + 2]);
            idx = 0;
            continue;
        }
        if matches!(
            prog.as_str(),
            "env" | "sudo" | "time" | "call" | "export" | "set" | "setx"
        ) {
            idx += 1;
            continue;
        }
        if RE_TDIR.as_ref().is_some_and(|r| r.is_match(arg))
            || (idx == 0
                && RE_PS_TDIR.as_ref().is_some_and(|r| r.is_match(arg))
                && !RE_PS_EMPTY.as_ref().is_some_and(|r| r.is_match(arg)))
            || (idx == 0
                && arg == "$env:CARGO_TARGET_DIR"
                && tokens.len() > 2
                && tokens[1] == "="
                && !matches!(tokens[2].as_str(), "" | "$null"))
            || (idx == 1
                && tokens[0] == "setx"
                && arg == "CARGO_TARGET_DIR"
                && tokens.len() > 2
                && !tokens[2].is_empty())
        {
            target_dir = true;
        }
        if wsl && let Some(caps) = RE_MNT.as_ref().and_then(|r| r.captures(arg)) {
            if &caps[1] == "CARGO_HOME" {
                on_mnt_home = true;
            } else {
                on_mnt_bdir = true;
            }
        }
        if !RE_ENV_ASSIGN.as_ref().is_some_and(|r| r.is_match(arg)) {
            break;
        }
        idx += 1;
    }

    let rust = idx < tokens.len()
        && matches!(
            program_name(&tokens[idx]).as_str(),
            "cargo" | "rustc" | "rustup"
        );
    if target_dir
        || (rust
            && std::env::var("CARGO_TARGET_DIR")
                .ok()
                .is_some_and(|v| !v.trim().is_empty()))
    {
        out.push(PolicyWarning {
            key: "cargo-target-dir-global".to_owned(),
            message: "Remove global CARGO_TARGET_DIR; use [build] build-dir and keep project-local target/.".to_owned(),
        });
    }
    if wsl {
        if rust
            && RE_WSL_CFG_BDIR
                .as_ref()
                .is_some_and(|r| r.is_match(&tokens.join(" ")))
        {
            on_mnt_bdir = true;
        }
        if on_mnt_home {
            out.push(PolicyWarning {
                key: "cargo-wsl-mnt-g".to_owned(),
                message: "WSL CARGO_HOME is on /mnt/g/. Use /home/mobin/.cargo.".to_owned(),
            });
        }
        if on_mnt_bdir {
            out.push(PolicyWarning {
                key: "cargo-wsl-mnt-g".to_owned(),
                message: "WSL Cargo build-dir is on /mnt/g/. Use /home/mobin/.cache/rust-build-cache/linux.".to_owned(),
            });
        }
    }
    if rust {
        collect_cargo_config_warnings(wsl, &tokens, out);
        if program_name(&tokens[idx]) == "rustup" {
            let rustup_args: Vec<&str> = tokens[idx + 1..].iter().map(String::as_str).collect();
            let joined = rustup_args.join(" ");
            if joined == "set auto-install enable" {
                out.push(PolicyWarning {
                    key: "rustup-auto-install".to_owned(),
                    message: "Keep one pinned toolchain: rustup set auto-install disable."
                        .to_owned(),
                });
            } else if !rustup_args.contains(&"--help")
                && !rustup_args.contains(&"-h")
                && RE_RUSTUP_INSTALL
                    .as_ref()
                    .is_some_and(|r| r.is_match(&joined))
            {
                out.push(PolicyWarning {
                    key: "rustup-add-toolchain".to_owned(),
                    message: "Keep one toolchain. Upgrade: rustup toolchain install <ver>, rustup default <ver>, update rust-toolchain.toml, then rustup toolchain uninstall <old>.".to_owned(),
                });
            }
        }
    }
}

fn test_multiple_bin_executables(
    arguments: &[String],
    copy: bool,
    project_root: &str,
    staged_exe: &mut HashSet<String>,
) -> bool {
    if project_root.trim().is_empty() {
        return false;
    }
    let paths: Vec<&str> = arguments
        .iter()
        .filter(|a| !a.starts_with('-'))
        .map(String::as_str)
        .collect();
    let targets: Vec<&str> = if copy && paths.len() >= 2 {
        vec![paths[paths.len() - 1]]
    } else if !copy {
        let mut t = Vec::new();
        let mut i = 0;
        while i < arguments.len() {
            if matches!(
                arguments[i].as_str(),
                "-o" | "--output" | "--output-path" | "-OutFile"
            ) && i + 1 < arguments.len()
            {
                t.push(arguments[i + 1].as_str());
                i += 2;
                continue;
            }
            for pref in ["-o=", "--output=", "--output-path=", "-OutFile="] {
                if let Some(rest) = arguments[i].strip_prefix(pref) {
                    t.push(rest);
                }
            }
            i += 1;
        }
        t
    } else {
        return false;
    };

    let bin = normalize_path(&Path::new(project_root).join("bin").to_string_lossy());
    let bin_path = Path::new(&bin);
    let previous = staged_exe.len();
    for path in targets {
        let candidate = if Path::new(path).is_absolute() {
            normalize_path(path)
        } else {
            normalize_path(&Path::new(project_root).join(path).to_string_lossy())
        };
        if candidate.eq_ignore_ascii_case(&bin) && copy {
            for &source in &paths[..paths.len() - 1] {
                for part in source.split(',') {
                    if !part.to_ascii_lowercase().ends_with(".exe") {
                        continue;
                    }
                    if let Some(name) = Path::new(part).file_name() {
                        staged_exe.insert(name.to_string_lossy().to_ascii_lowercase());
                    }
                }
            }
        } else if candidate.to_ascii_lowercase().ends_with(".exe")
            && Path::new(&candidate)
                .parent()
                .is_some_and(|p| p.to_string_lossy().eq_ignore_ascii_case(&bin))
            && let Some(name) = Path::new(&candidate).file_name()
        {
            staged_exe.insert(name.to_string_lossy().to_ascii_lowercase());
        }
    }
    if staged_exe.len() == previous {
        return false;
    }
    if staged_exe.len() > 1 {
        return true;
    }
    if let Ok(entries) = fs::read_dir(bin_path) {
        for e in entries.flatten() {
            let name = e.file_name().to_string_lossy().to_ascii_lowercase();
            if e.file_type().is_ok_and(|t| t.is_file())
                && name.ends_with(".exe")
                && !staged_exe.contains(&name)
            {
                return true;
            }
        }
    }
    false
}

/// Drive-independent PreToolUse shell policy warnings (`Get-SegmentPolicyWarnings`).
pub fn get_segment_policy_warnings(
    tokens: &[String],
    project_root: &str,
    staged_exe: &mut HashSet<String>,
    multi_binary_reason: bool,
) -> Vec<PolicyWarning> {
    if tokens.is_empty() {
        return Vec::new();
    }
    let mut out = Vec::new();
    collect_cargo_cache_warnings(tokens, &mut out);
    let inline_utf8 = tokens
        .iter()
        .any(|t| RE_PY_UTF8.as_ref().is_some_and(|r| r.is_match(t)));
    let mut clean: Vec<&String> = tokens
        .iter()
        .filter(|t| *t != "&" && !RE_ENV_ASSIGN.as_ref().is_some_and(|r| r.is_match(t)))
        .collect();
    if clean.is_empty() {
        return out;
    }
    let mut prog = program_name(clean[0]);
    if prog == "sudo" || prog == "call" {
        clean.remove(0);
        if clean.is_empty() {
            return out;
        }
        prog = program_name(clean[0]);
    }
    let args1: Vec<String> = clean[1..].iter().map(|s| (*s).clone()).collect();
    let sub = args1
        .first()
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let rest = if args1.len() > 1 { &args1[1..] } else { &[] };

    if prog == "rust-anything" && sub == "setup" {
        if test_install_flag(rest, &["--remove", "-h", "--help"]) {
            return out;
        }
        let mut agents = Vec::new();
        for (i, tok) in rest.iter().enumerate() {
            if (tok.eq_ignore_ascii_case("--agent") || tok.eq_ignore_ascii_case("-a"))
                && i + 1 < rest.len()
            {
                agents.extend(
                    rest[i + 1]
                        .split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                );
            } else if let Some(val) = tok
                .strip_prefix("--agent=")
                .or_else(|| tok.strip_prefix("-a="))
            {
                agents.extend(
                    val.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned),
                );
            }
        }
        if agents.is_empty() || agents.iter().any(|a| a.eq_ignore_ascii_case("claude")) {
            out.push(PolicyWarning {
                key: "rust-anything-setup-claude".to_owned(),
                message: "DUPLICATE REGISTRATION: Plugin rust-anything@rust-anything already registers .mcp.json and skill; do NOT run rust-anything setup for Claude (rust-anything doctor is allowed).".to_owned(),
            });
            return out;
        }
    }

    if prog == "rea-video"
        && !inline_utf8
        && !std::env::var("PYTHONIOENCODING").ok().is_some_and(|v| {
            v.to_ascii_lowercase().starts_with("utf-8")
                || v.to_ascii_lowercase().starts_with("utf8")
        })
    {
        out.push(PolicyWarning {
            key: "rea-video-utf8".to_owned(),
            message: "REA-VIDEO: shell lacks PYTHONIOENCODING=utf-8; set it or restart.".to_owned(),
        });
        return out;
    }

    let cargo_compile = prog == "cargo"
        && !rest.iter().any(|r| r == "-h" || r == "--help")
        && (matches!(
            sub.as_str(),
            "build"
                | "b"
                | "test"
                | "t"
                | "check"
                | "c"
                | "clippy"
                | "bench"
                | "doc"
                | "run"
                | "r"
                | "rustc"
                | "rustdoc"
                | "fix"
                | "nextest"
                | "tarpaulin"
                | "llvm-cov"
                | "zigbuild"
                | "miri"
        ) || (matches!(sub.as_str(), "package" | "publish")
            && !rest.iter().any(|r| r == "--no-verify")));

    let copy = matches!(
        prog.as_str(),
        "cp" | "copy" | "copy-item" | "move" | "move-item" | "mv" | "cpi" | "mi"
    );
    let joined_clean = clean
        .iter()
        .map(|s| s.as_str())
        .collect::<Vec<_>>()
        .join(" ");
    let exe_copy = copy
        && RE_EXE_COPY
            .as_ref()
            .is_some_and(|r| r.is_match(&joined_clean));

    if prog == "uv"
        && sub == "cache"
        && rest
            .first()
            .is_some_and(|s| s.eq_ignore_ascii_case("clean"))
        && is_bare_uv_cache_clean(&rest[1..])
    {
        out.push(PolicyWarning {
            key: "uv-cache-clean".to_owned(),
            message: "SSD/UV CACHE: avoid bare `uv cache clean` (wipes active reusable wheels); use `uv cache prune` instead (or pass a specific package name).".to_owned(),
        });
    }

    if prog == "npm"
        && sub == "cache"
        && rest
            .first()
            .is_some_and(|s| s.eq_ignore_ascii_case("clean"))
        && !rest
            .iter()
            .any(|t| t == "-h" || t.eq_ignore_ascii_case("--help"))
    {
        out.push(PolicyWarning {
            key: "npm-cache-clean".to_owned(),
            message: "SSD/NPM CACHE: avoid `npm cache clean` (wipes offline H:\\Programming Languages\\nodejs\\npm\\cache); use `npm cache verify` instead.".to_owned(),
        });
    }

    if !multi_binary_reason && test_multiple_bin_executables(&args1, copy, project_root, staged_exe)
    {
        out.push(PolicyWarning {
            key: "bin-multiple-exes".to_owned(),
            message: "Multiple .exe files in bin/. Keep one project-named executable or state the technical reason to the user.".to_owned(),
        });
    }
    if cargo_compile || exe_copy {
        out.push(PolicyWarning {
            key: "local-release-build".to_owned(),
            message: "BUILD: GitHub Actions CI for Cargo; one project-named <project>/bin/<project>.exe (POSIX <project>/bin/<project>).".to_owned(),
        });
    }
    super::outside_guard::collect_outside_and_apk_warnings(
        &clean,
        &prog,
        &sub,
        rest,
        project_root,
        &mut out,
    );
    out
}

fn is_bare_uv_cache_clean(args: &[String]) -> bool {
    let mut i = 0usize;
    while i < args.len() {
        let tok = &args[i];
        let low = tok.to_ascii_lowercase();
        if low == "-h" || low == "--help" {
            return false;
        }
        if matches!(
            low.as_str(),
            "--cache-dir"
                | "--config-file"
                | "--directory"
                | "-c"
                | "--project"
                | "--python"
                | "--color"
        ) {
            i += 2;
            continue;
        }
        if tok.starts_with('-') {
            i += 1;
            continue;
        }
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use nhm_core::tokens::tokenize_command;

    use super::get_segment_policy_warnings;

    fn warn_keys(cmd: &str) -> Vec<String> {
        let mut staged = HashSet::new();
        get_segment_policy_warnings(&tokenize_command(cmd), r"G:\Repos\demo", &mut staged, false)
            .into_iter()
            .map(|w| w.key)
            .collect()
    }

    #[test]
    fn flags_bare_uv_cache_clean_and_allows_prune_or_single_package() {
        assert!(warn_keys("uv cache clean").contains(&"uv-cache-clean".to_owned()));
        assert!(warn_keys("uv cache clean --force").contains(&"uv-cache-clean".to_owned()));
        assert!(
            warn_keys(r#"uv cache clean --cache-dir "H:\Programming Languages\python\uv\cache""#)
                .contains(&"uv-cache-clean".to_owned())
        );
        assert!(!warn_keys("uv cache prune").contains(&"uv-cache-clean".to_owned()));
        assert!(!warn_keys("uv cache clean requests").contains(&"uv-cache-clean".to_owned()));
        assert!(!warn_keys("uv cache clean --help").contains(&"uv-cache-clean".to_owned()));
    }

    #[test]
    fn flags_npm_cache_clean_and_allows_verify_or_help() {
        assert!(warn_keys("npm cache clean").contains(&"npm-cache-clean".to_owned()));
        assert!(warn_keys("npm cache clean --force").contains(&"npm-cache-clean".to_owned()));
        assert!(!warn_keys("npm cache verify").contains(&"npm-cache-clean".to_owned()));
        assert!(!warn_keys("npm cache clean --help").contains(&"npm-cache-clean".to_owned()));
    }

    #[test]
    fn flags_cargo_incremental_one_and_allows_zero() {
        for cmd in [
            "CARGO_INCREMENTAL=1 cargo test -p demo",
            r#"$env:CARGO_INCREMENTAL = 1"#,
            r#"$env:CARGO_INCREMENTAL="1""#,
            "set CARGO_INCREMENTAL=1",
        ] {
            assert!(
                warn_keys(cmd).contains(&"cargo-incremental-enabled".to_owned()),
                "expected cargo-incremental-enabled for: {cmd}"
            );
        }
        assert!(
            !warn_keys("CARGO_INCREMENTAL=0 cargo test -p demo")
                .contains(&"cargo-incremental-enabled".to_owned())
        );
        assert!(
            !warn_keys(r#"$env:CARGO_INCREMENTAL = 0"#)
                .contains(&"cargo-incremental-enabled".to_owned())
        );
    }
}
