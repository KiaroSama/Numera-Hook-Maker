//! Cargo cache, single-binary `/bin/`, and Python UTF-8 PreToolUse policy checks.

use std::collections::HashSet;
use std::fs;
use std::path::Path;

use nhm_core::paths::normalize_path;
use nhm_core::tokens::{program_name, tokenize_command};
use regex::Regex;

use super::families::{PolicyWarning, test_install_flag};

fn collect_cargo_config_warnings(wsl: bool, tokens: &[String], out: &mut Vec<PolicyWarning>) {
    let mut path = if wsl {
        std::env::var("INSTALL_LOCATION_CARGO_WSL_CONFIG").unwrap_or_default()
    } else {
        std::env::var("INSTALL_LOCATION_CARGO_WIN_CONFIG").unwrap_or_default()
    };
    let expected = if wsl {
        "/home/mobin/.cache/rust-build-cache/linux"
    } else {
        "G:/Program Files/Rust/Rust Build Cache/windows"
    };
    if wsl {
        let default = "/home/mobin/.cargo/config.toml";
        let joined = tokens.join(" ");
        let mentioned = Regex::new(r#"(?:^|[\s="'])/home/mobin/\.cargo/config\.toml(?:$|[\s"'])"#)
            .ok()
            .is_some_and(|r| r.is_match(&joined));
        if path.is_empty() && (Path::new(default).is_file() || mentioned) {
            path = default.to_owned();
        }
    } else if path.is_empty() && Path::new(r"G:\Program Files\Rust\cargo").is_dir() {
        path = r"G:\Program Files\Rust\cargo\config.toml".to_owned();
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
    let re_section = Regex::new(r"^\s*\[\s*build\s*\]\s*(?:#.*)?$").ok();
    let re_bdir = Regex::new(r#"^\s*build-dir\s*=\s*(?:"([^"]+)"|'([^']+)')\s*(?:#.*)?$"#).ok();
    let re_chome =
        Regex::new(r#"^\s*CARGO_HOME\s*=\s*(?:\{\s*value\s*=\s*)?["']/mnt/g(?:/|["'])"#).ok();

    for line in &lines {
        if line.trim_start().starts_with('[') {
            in_build = re_section.as_ref().is_some_and(|r| r.is_match(line));
            continue;
        }
        if in_build
            && let Some(caps) = re_bdir.as_ref().and_then(|r| r.captures(line))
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
        if wsl && re_chome.as_ref().is_some_and(|r| r.is_match(line)) {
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

    let re_tdir = Regex::new(r#"^CARGO_TARGET_DIR=["']?[^"'\s]"#).ok();
    let re_ps_tdir = Regex::new(r#"^\$env:CARGO_TARGET_DIR\s*="#).ok();
    let re_ps_empty = Regex::new(r#"=\s*(?:\$null|["']{2})$"#).ok();
    let re_mnt = Regex::new(r#"^(CARGO_HOME|CARGO_BUILD_BUILD_DIR)=["']?/mnt/g(?:/|["']?$)"#).ok();
    let re_env_assign = Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*=").ok();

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
        let bash_c_re = {
            static RE: std::sync::LazyLock<Option<Regex>> =
                std::sync::LazyLock::new(|| Regex::new(r"^-[a-z]*c[a-z]*$").ok());
            RE.as_ref()
        };
        if wsl
            && !unwrapped
            && matches!(prog.as_str(), "bash" | "sh")
            && idx + 2 < tokens.len()
            && bash_c_re.is_some_and(|r| r.is_match(&tokens[idx + 1]))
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
        if re_tdir.as_ref().is_some_and(|r| r.is_match(arg))
            || (idx == 0
                && re_ps_tdir.as_ref().is_some_and(|r| r.is_match(arg))
                && !re_ps_empty.as_ref().is_some_and(|r| r.is_match(arg)))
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
        if wsl && let Some(caps) = re_mnt.as_ref().and_then(|r| r.captures(arg)) {
            if &caps[1] == "CARGO_HOME" {
                on_mnt_home = true;
            } else {
                on_mnt_bdir = true;
            }
        }
        if !re_env_assign.as_ref().is_some_and(|r| r.is_match(arg)) {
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
            && Regex::new(
                r#"(?:^|\s)--config(?:=|\s+)["']?build\.build-dir\s*=\s*["']?/mnt/g(?:/|["']|$)"#,
            )
            .ok()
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
                && Regex::new(r"^(?:toolchain )?install\s+[^-\s]")
                    .ok()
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
    let inline_utf8 = tokens.iter().any(|t| {
        Regex::new(r#"(?i)^PYTHONIOENCODING=['"]?utf-?8['"]?$"#)
            .ok()
            .is_some_and(|r| r.is_match(t))
    });
    let env_re = Regex::new(r"^[A-Za-z_][A-Za-z0-9_]*=").ok();
    let mut clean: Vec<&String> = tokens
        .iter()
        .filter(|t| *t != "&" && !env_re.as_ref().is_some_and(|r| r.is_match(t)))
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
        && Regex::new(r"(?i)target[\\/](?:debug|release)[\\/].*\.exe")
            .ok()
            .is_some_and(|r| r.is_match(&joined_clean));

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
