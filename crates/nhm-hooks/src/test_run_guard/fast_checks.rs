//! Fast targeted local pre-push check allowlist helpers for `Test-Run-Guard`.

use nhm_core::tokens::program_name;

pub(super) fn is_targeted_cargo_test(options: &[String]) -> bool {
    let mut has_workspace = false;
    let mut has_target_scope = false;
    let mut i = 0usize;
    while i < options.len() {
        let arg = options[i].as_str();
        if arg == "--" {
            has_target_scope |= has_named_filter(
                &options[i + 1..],
                &[
                    "--test-threads",
                    "--skip",
                    "--format",
                    "--color",
                    "--shuffle-seed",
                ],
                |token| !token.trim().is_empty(),
            );
            break;
        }
        if matches!(arg, "--workspace" | "--all") {
            has_workspace = true;
        } else if matches!(arg, "-p" | "--package" | "--test" | "--bin" | "--example") {
            if i + 1 < options.len() && !options[i + 1].starts_with('-') {
                has_target_scope = true;
                i += 1;
            }
        } else if matches!(
            arg,
            "-j" | "--jobs"
                | "--color"
                | "--features"
                | "-F"
                | "--target"
                | "--target-dir"
                | "--manifest-path"
                | "--profile"
                | "--config"
                | "--message-format"
                | "-Z"
                | "-C"
        ) {
            i += 1;
        } else if arg.starts_with("--package=")
            || arg.starts_with("--test=")
            || arg.starts_with("--bin=")
            || arg.starts_with("--example=")
            || (arg.starts_with("-p") && arg.len() > 2)
            || arg == "--lib"
            || (!arg.starts_with('-') && !arg.trim().is_empty())
        {
            has_target_scope = true;
        } else if arg.starts_with('-')
            && !arg.contains('=')
            && !matches!(
                arg,
                "--locked"
                    | "--offline"
                    | "--frozen"
                    | "--release"
                    | "--no-default-features"
                    | "--all-features"
                    | "--no-fail-fast"
                    | "--quiet"
                    | "-q"
                    | "--verbose"
                    | "-v"
                    | "-vv"
                    | "--no-run"
            )
        {
            return false;
        }
        i += 1;
    }
    has_target_scope && !has_workspace
}

fn has_named_filter(
    args: &[String],
    options_with_values: &[&str],
    is_filter: impl Fn(&str) -> bool,
) -> bool {
    let mut skip = false;
    for arg in args {
        if skip {
            skip = false;
            continue;
        }
        if options_with_values.contains(&arg.as_str()) {
            skip = true;
            continue;
        }
        if !arg.starts_with('-') && is_filter(arg) {
            return true;
        }
        if arg.starts_with('-')
            && !arg.contains('=')
            && !matches!(
                arg.as_str(),
                "--" | "-v"
                    | "-q"
                    | "-s"
                    | "-x"
                    | "--nocapture"
                    | "--exact"
                    | "--run"
                    | "--runInBand"
                    | "--list"
                    | "--ignored"
                    | "--include-ignored"
            )
        {
            return false;
        }
    }
    false
}

fn unwrap_fast_wrapper(program: &str, arguments: &[String]) -> Option<(String, Vec<String>)> {
    match program {
        "npx" | "pnpm" | "yarn" | "bunx" | "uv" | "uvx" => {
            let mut idx = 0usize;
            while idx < arguments.len() {
                let low = arguments[idx].to_ascii_lowercase();
                if matches!(
                    low.as_str(),
                    "-y" | "--yes"
                        | "--no-install"
                        | "--quiet"
                        | "-q"
                        | "exec"
                        | "dlx"
                        | "run"
                        | "--"
                ) {
                    idx += 1;
                    continue;
                }
                if low.starts_with('-') {
                    idx += 1;
                    continue;
                }
                break;
            }
            let inner = arguments.get(idx)?;
            Some((program_name(inner), arguments[idx + 1..].to_vec()))
        }
        "python" | "python3" | "py" => {
            let m_idx = arguments.iter().position(|a| a == "-m")?;
            let mod_name = arguments.get(m_idx + 1)?.to_ascii_lowercase();
            if matches!(mod_name.as_str(), "ruff" | "mypy" | "pyright" | "sqlfluff") {
                Some((mod_name, arguments[m_idx + 2..].to_vec()))
            } else {
                None
            }
        }
        _ => None,
    }
}

pub(super) fn is_fast_targeted_non_rust_check(program: &str, arguments: &[String]) -> bool {
    let args_lower: Vec<String> = arguments.iter().map(|a| a.to_ascii_lowercase()).collect();
    let has_cov_or_full = args_lower.iter().any(|a| {
        a.contains("--cov")
            || a == "--coverage"
            || a == "--all"
            || a == "all"
            || a.contains("coverage")
    });
    if has_cov_or_full {
        return false;
    }
    if let Some((inner_prog, inner_args)) = unwrap_fast_wrapper(program, arguments) {
        return is_fast_targeted_non_rust_check(&inner_prog, &inner_args);
    }
    match program {
        "ruff" | "mypy" | "pyright" | "oxlint" | "oxfmt" | "actionlint" | "zizmor"
        | "shellcheck" | "shfmt" | "hadolint" | "taplo" | "sqlfluff" | "markdownlint-cli2"
        | "typos" | "cargo-deny" => true,
        "vp" => args_lower
            .iter()
            .find(|a| !a.starts_with('-'))
            .is_some_and(|sub| matches!(sub.as_str(), "lint" | "fmt" | "check")),
        "tsc" => args_lower.iter().any(|a| a == "--noemit"),
        "go" => {
            let sub = args_lower.first().map(String::as_str).unwrap_or("");
            if sub == "vet" {
                return true;
            }
            sub == "test"
                && args_lower
                    .iter()
                    .skip(1)
                    .any(|a| !a.starts_with('-') && a != "./...")
        }
        "pytest" => has_named_filter(
            arguments,
            &[
                "-k",
                "-m",
                "-c",
                "--rootdir",
                "--confcutdir",
                "--basetemp",
                "--junitxml",
                "--maxfail",
                "-n",
                "--tb",
                "--capture",
                "--log-file",
            ],
            |a| {
                a.split("::")
                    .next()
                    .is_some_and(|file| file.ends_with(".py"))
            },
        ),
        "vitest" | "jest" => has_named_filter(
            arguments,
            &[
                "--config",
                "-c",
                "--root",
                "--rootDir",
                "--dir",
                "--maxWorkers",
                "--testNamePattern",
                "-t",
                "--reporter",
            ],
            |a| {
                (a.contains(".test.") || a.contains(".spec."))
                    && [".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".mts", ".cts"]
                        .iter()
                        .any(|ext| a.ends_with(ext))
            },
        ),
        _ => false,
    }
}

pub(super) fn guarded_inner_is_targeted_fast_check(tokens: &[String]) -> bool {
    let mut file_path = "";
    let mut args_json = "";
    let mut i = 0usize;
    while i + 1 < tokens.len() {
        match tokens[i].to_ascii_lowercase().as_str() {
            "--file-path" | "-filepath" => {
                file_path = tokens[i + 1].trim_matches(|c| c == '"' || c == '\'');
                i += 2;
            }
            "--arguments-json" | "-argumentsjson" => {
                args_json = tokens[i + 1].trim_matches(|c| c == '"' || c == '\'');
                i += 2;
            }
            _ => i += 1,
        }
    }
    if file_path.is_empty() || args_json.is_empty() {
        return false;
    }
    let Ok(args) = serde_json::from_str::<Vec<String>>(args_json) else {
        return false;
    };
    let prog = program_name(file_path);
    if prog == "cargo" {
        let mut sub_idx = 0usize;
        while sub_idx < args.len() {
            let arg = args[sub_idx].as_str();
            if arg.starts_with('+') {
                return false;
            }
            if matches!(arg, "--config" | "--color" | "-Z" | "-C") {
                sub_idx += 2;
                continue;
            }
            if !arg.starts_with('-') {
                break;
            }
            sub_idx += 1;
        }
        if sub_idx >= args.len() {
            return false;
        }
        let sub = args[sub_idx].as_str();
        let options = &args[sub_idx + 1..];
        return sub == "clippy" || (matches!(sub, "test" | "t") && is_targeted_cargo_test(options));
    }
    is_fast_targeted_non_rust_check(&prog, &args)
}

#[cfg(test)]
mod tests {
    use super::is_fast_targeted_non_rust_check;

    fn vec_s(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn selectors_are_not_option_values_or_broad_directories() {
        assert!(!super::is_targeted_cargo_test(&vec_s(&["--jobs", "4"])));
        assert!(!super::is_targeted_cargo_test(&vec_s(&[
            "--manifest-path",
            "src/Cargo.toml"
        ])));
        assert!(super::is_targeted_cargo_test(&vec_s(&["-p", "nhm-core"])));
        assert!(!is_fast_targeted_non_rust_check(
            "pytest",
            &vec_s(&["-c", "tests/config.py"])
        ));
        assert!(!is_fast_targeted_non_rust_check(
            "pytest",
            &vec_s(&["tests/unit/"])
        ));
        assert!(is_fast_targeted_non_rust_check(
            "pytest",
            &vec_s(&["tests/test_small.py"])
        ));
        assert!(!is_fast_targeted_non_rust_check(
            "jest",
            &vec_s(&["--config", "scripts/test.spec.js"])
        ));
    }

    #[test]
    fn rejects_cov_all_and_banned_js_linters() {
        assert!(!is_fast_targeted_non_rust_check(
            "ruff",
            &vec_s(&["check", "--cov"])
        ));
        assert!(!is_fast_targeted_non_rust_check(
            "oxlint",
            &vec_s(&["--all"])
        ));
        assert!(!is_fast_targeted_non_rust_check(
            "npx",
            &vec_s(&["eslint", "src"])
        ));
        assert!(!is_fast_targeted_non_rust_check(
            "pnpm",
            &vec_s(&["exec", "prettier", "--check", "."])
        ));
        assert!(is_fast_targeted_non_rust_check(
            "npx",
            &vec_s(&["oxlint", "src"])
        ));
        assert!(!is_fast_targeted_non_rust_check("vp", &vec_s(&["test"])));
    }
}
