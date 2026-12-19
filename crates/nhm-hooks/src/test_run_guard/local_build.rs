//! Local CI/build/test ban, bare `cargo clean`, `+stable` toolchain ban, and headed
//! `agent-desktop` guard (`_localbuildguard.ps1`).

use std::path::Path;
use std::sync::LazyLock;

use nhm_core::paths::is_path_inside;
use nhm_core::tokens::{program_name, split_command_segments, tokenize_command};
use nhm_protocol::client::HookInput;
use regex::Regex;

use super::command_analysis::{
    POWERSHELL_PROGRAMS, get_recognized_test_command, test_segment_is_guarded,
};
use super::data_blocks::{SHELL_PROGRAMS, is_env_assignment_prefix, remove_inline_data_blocks};
use super::local_consent::get_local_ci_consent;

static RE_CIRCLECI_LOCAL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)^local (?:execute|run)\b").ok());
static RE_CI_PS1: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:run-ci|invoke-ci)\.ps1$").ok());
static RE_PYTHON_PROG: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:python(?:[23](?:\.\d+)?)?|py)$").ok());
static RE_PYTHON_TEST_MOD: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^| )-m (?:unittest|pytest|tox|nox)\b").ok());
static RE_PYTHON_BUILD_MOD: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^| )-m build\b").ok());
static RE_RUNNER_TEST_VERB: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:test(?::.+)?|check|verify|integrationTest|vet|jest|vitest|pytest)$").ok()
});
static RE_RUNNER_BUILD_VERB: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:build(?::.+)?|publish|pack|package|assemble|compile)$").ok()
});
static RE_CONTAINER_BUILD: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:(?:image|buildx|compose) )?build\b").ok());
static RE_SCOPED_CARGO_CLEAN: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"^(?:--workspace|--doc|--release|--dry-run|--help|-n|-h|--(?:package|profile)=.+|-p.+)$",
    )
    .ok()
});
static RE_NON_DASH_TOKEN: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^[^-\s]").ok());
static RE_SCOPING_FLAG: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^(?:-C|--(?:cwd|directory|prefix|manifest-path|project-dir))(?:=|$)").ok()
});
static RE_SHELL_COMMAND_FLAG: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)^(?:-command|/c|-l?c|-cl)$").ok());
static RE_HEADED_FLAG: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^--headed(?:=|$)").ok());
static RE_RUST_TOOLCHAIN_BIN: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"^(?:cargo(?:-[\w-]+)?|cross|rustc|rustfmt|rustdoc|clippy(?:-driver)?|rust-analyzer)$",
    )
    .ok()
});
static RE_RUSTUP_INSTALL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(?:update|(?:toolchain )?install)\s").ok());
static RE_RUSTUP_STABLE_ARG: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^stable(?:-[\w-]+)?$").ok());
static RE_GIT_CONTEXT_VAR: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)^GIT_(?:DIR|WORK_TREE)=").ok());

/// Finding returned when a command violates local CI/build/test, Rust channel, cargo clean, or headed policy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalBuildFinding {
    pub kind: &'static str,
    pub command_summary: String,
    pub operation: &'static str,
    pub scoped: bool,
    pub allow_bypass: bool,
    pub reason: String,
}

fn is_ci_ps1(name: &str) -> bool {
    RE_CI_PS1.as_ref().is_some_and(|re| re.is_match(name))
}

fn is_targeted_cargo_test(options: &[String]) -> bool {
    let mut has_workspace = false;
    let mut has_target_scope = false;
    let mut i = 0usize;
    while i < options.len() {
        let arg = options[i].as_str();
        if arg == "--" {
            // Explicit test filter after `--` (excluding bare flags like `--nocapture`).
            for after in &options[i + 1..] {
                if !after.starts_with('-') && !after.trim().is_empty() {
                    return !has_workspace;
                }
            }
            break;
        }
        if matches!(arg, "--workspace" | "--all") {
            has_workspace = true;
        } else if matches!(arg, "-p" | "--package" | "--test" | "--bin" | "--example") {
            if i + 1 < options.len() && !options[i + 1].starts_with('-') {
                has_target_scope = true;
                i += 1;
            }
        } else if arg.starts_with("--package=")
            || arg.starts_with("--test=")
            || arg.starts_with("--bin=")
            || arg.starts_with("--example=")
            || (arg.starts_with("-p") && arg.len() > 2)
            || arg == "--lib"
            || (!arg.starts_with('-') && !arg.trim().is_empty())
        {
            has_target_scope = true;
        }
        i += 1;
    }
    has_target_scope && !has_workspace
}

fn is_fast_targeted_non_rust_check(program: &str, arguments: &[String]) -> bool {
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
    match program {
        "ruff" | "mypy" | "pyright" | "oxlint" | "shellcheck" => true,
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
        "pytest" => args_lower.iter().any(|a| {
            !a.starts_with('-')
                && (a.contains(".py") || a.contains("::") || a.contains('/') || a.contains('\\'))
        }),
        "vitest" | "jest" => args_lower.iter().any(|a| {
            !a.starts_with('-')
                && (a.contains(".test.")
                    || a.contains(".spec.")
                    || a.contains('/')
                    || a.contains('\\'))
        }),
        _ => false,
    }
}

fn guarded_inner_is_targeted_fast_check(tokens: &[String]) -> bool {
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

/// Classifies a single command invocation as `"ci"`, `"test"`, `"build"`, or `""`.
pub fn get_local_ci_operation(
    program: &str,
    arguments: &[String],
    tokens: &[String],
    extra_fragments: &[String],
) -> &'static str {
    let args_joined = arguments.join(" ");
    if program == "act"
        || (program == "circleci"
            && RE_CIRCLECI_LOCAL
                .as_ref()
                .is_some_and(|re| re.is_match(&args_joined)))
        || is_ci_ps1(program)
    {
        return "ci";
    }
    if POWERSHELL_PROGRAMS.contains(&program)
        && let Some(file_idx) = arguments
            .iter()
            .position(|a| a.eq_ignore_ascii_case("-file"))
        && file_idx + 1 < arguments.len()
        && is_ci_ps1(&program_name(&arguments[file_idx + 1]))
    {
        return "ci";
    }

    let non_empty_extra: Vec<String> = extra_fragments
        .iter()
        .filter(|s| !s.is_empty())
        .cloned()
        .collect();
    if test_segment_is_guarded(tokens) {
        if guarded_inner_is_targeted_fast_check(tokens) {
            return "";
        }
        return "test";
    }
    if is_fast_targeted_non_rust_check(program, arguments) {
        return "";
    }
    if get_recognized_test_command(tokens, &non_empty_extra).is_some() {
        return "test";
    }

    if matches!(
        program,
        "ctest" | "vstest" | "tox" | "nox" | "nose2" | "vitest"
    ) || (RE_PYTHON_PROG
        .as_ref()
        .is_some_and(|re| re.is_match(program))
        && RE_PYTHON_TEST_MOD
            .as_ref()
            .is_some_and(|re| re.is_match(&args_joined)))
    {
        return "test";
    }

    let verbs: Vec<&str> = arguments
        .iter()
        .map(String::as_str)
        .filter(|a| !a.starts_with('-'))
        .collect();
    let mut verb = verbs.first().copied().unwrap_or("");
    if matches!(program, "npm" | "pnpm" | "yarn" | "bun")
        && matches!(
            verb.to_ascii_lowercase().as_str(),
            "run" | "run-script" | "exec" | "dlx" | "x"
        )
        && verbs.len() > 1
    {
        verb = verbs[1];
    }

    let task_runner = matches!(
        program,
        "npm"
            | "pnpm"
            | "yarn"
            | "bun"
            | "npx"
            | "deno"
            | "dotnet"
            | "go"
            | "mvn"
            | "mvnw"
            | "gradle"
            | "gradlew"
            | "flutter"
            | "swift"
            | "make"
            | "just"
            | "task"
    );
    if task_runner
        && RE_RUNNER_TEST_VERB
            .as_ref()
            .is_some_and(|re| re.is_match(verb))
    {
        return "test";
    }
    if (task_runner
        && RE_RUNNER_BUILD_VERB
            .as_ref()
            .is_some_and(|re| re.is_match(verb)))
        || (matches!(program, "go" | "mvn" | "mvnw" | "make")
            && verb.eq_ignore_ascii_case("install"))
        || matches!(
            program,
            "msbuild" | "ninja" | "tsc" | "webpack" | "rustc" | "rustdoc" | "clippy-driver"
        )
        || (program == "vite" && verb.eq_ignore_ascii_case("build"))
        || (matches!(program, "docker" | "podman")
            && RE_CONTAINER_BUILD
                .as_ref()
                .is_some_and(|re| re.is_match(&args_joined)))
        || (program == "cmake" && arguments.iter().any(|a| a.eq_ignore_ascii_case("--build")))
        || (RE_PYTHON_PROG
            .as_ref()
            .is_some_and(|re| re.is_match(program))
            && RE_PYTHON_BUILD_MOD
                .as_ref()
                .is_some_and(|re| re.is_match(&args_joined)))
    {
        return "build";
    }

    ""
}

/// Returns `true` when `cargo clean` arguments are safely scoped (`--workspace`, `-p <pkg>`, `--dry-run`, etc.).
pub fn test_scoped_cargo_clean(arguments: &[String]) -> bool {
    let mut i = 0usize;
    while i < arguments.len() {
        let arg = &arguments[i];
        if arg == "--" {
            break;
        }
        if RE_SCOPED_CARGO_CLEAN
            .as_ref()
            .is_some_and(|re| re.is_match(arg))
        {
            return true;
        }
        if matches!(arg.as_str(), "-p" | "--package" | "--profile") {
            if i + 1 < arguments.len()
                && RE_NON_DASH_TOKEN
                    .as_ref()
                    .is_some_and(|re| re.is_match(&arguments[i + 1]))
            {
                return true;
            }
        } else if matches!(
            arg.as_str(),
            "--manifest-path"
                | "--target"
                | "--target-dir"
                | "--lockfile-path"
                | "--config"
                | "--color"
                | "-Z"
                | "-C"
        ) {
            i += 1;
        }
        i += 1;
    }
    false
}

/// Returns `true` when a segment alters working directory or Git routing environment variables.
pub fn test_local_ci_context_change(tokens: &[String]) -> bool {
    if tokens.is_empty() {
        return false;
    }
    let prog = program_name(&tokens[0]);
    matches!(
        prog.as_str(),
        "cd" | "chdir" | "pushd" | "popd" | "set-location" | "push-location" | "pop-location"
    ) || tokens
        .iter()
        .any(|t| RE_GIT_CONTEXT_VAR.as_ref().is_some_and(|re| re.is_match(t)))
}

/// Splits trailing `;` off tokens (`cmd;` -> `cmd`, `;`) so shell command splitting stays accurate.
pub fn expand_semicolon_tokens(tokens: &[String]) -> Vec<String> {
    let mut out = Vec::with_capacity(tokens.len());
    for token in tokens {
        if token.len() > 1 && token.ends_with(';') {
            out.push(token.trim_end_matches(';').to_owned());
            out.push(";".to_owned());
        } else {
            out.push(token.clone());
        }
    }
    out
}

fn get_local_heavy_build_segment(
    segment: &[String],
    headed_approved: bool,
    extra_fragments: &[String],
    depth: usize,
) -> Vec<LocalBuildFinding> {
    let mut idx: isize = -1;
    let mut wsl = false;
    let mut scoped = true;
    let mut i = 0usize;
    while i < segment.len() {
        if is_env_assignment_prefix(&segment[i]) {
            let mut word = segment[i].clone();
            while (word.matches('"').count() % 2 == 1 || word.matches('\'').count() % 2 == 1)
                && i + 1 < segment.len()
            {
                i += 1;
                word.push(' ');
                word.push_str(&segment[i]);
            }
            i += 1;
            continue;
        }
        let name = program_name(&segment[i]);
        if name == "wsl" {
            wsl = true;
            i += 1;
            continue;
        }
        if wsl
            && matches!(
                segment[i].to_lowercase().as_str(),
                "-d" | "--distribution" | "-u" | "--user" | "--cd"
            )
        {
            if segment[i].eq_ignore_ascii_case("--cd") {
                scoped = false;
            }
            i += 2;
            continue;
        }
        if wsl && matches!(segment[i].to_lowercase().as_str(), "-e" | "--exec" | "--") {
            i += 1;
            continue;
        }
        if matches!(
            name.as_str(),
            "&" | "call"
                | "sudo"
                | "env"
                | "doas"
                | "nice"
                | "time"
                | "nohup"
                | "stdbuf"
                | "command"
                | "exec"
        ) {
            i += 1;
            continue;
        }
        idx = i as isize;
        break;
    }
    if idx < 0 {
        return Vec::new();
    }
    let idx = idx as usize;
    let prog = program_name(&segment[idx]);
    let argv = &segment[idx + 1..];
    let command_tokens = &segment[idx..];
    if argv
        .iter()
        .any(|a| RE_SCOPING_FLAG.as_ref().is_some_and(|re| re.is_match(a)))
    {
        scoped = false;
    }

    if depth < 3
        && SHELL_PROGRAMS.contains(&prog.as_str())
        && let Some(opt_pos) = argv.iter().position(|a| {
            RE_SHELL_COMMAND_FLAG
                .as_ref()
                .is_some_and(|re| re.is_match(a))
        })
    {
        let start = opt_pos + 1;
        if start < argv.len() {
            let joined = argv[start..].join(" ");
            let inner = tokenize_command(&remove_inline_data_blocks(&joined));
            let expanded = expand_semicolon_tokens(&inner);
            let mut results = Vec::new();
            for part in split_command_segments(&expanded) {
                if test_local_ci_context_change(&part) {
                    scoped = false;
                }
                for mut hit in get_local_heavy_build_segment(
                    &part,
                    headed_approved,
                    extra_fragments,
                    depth + 1,
                ) {
                    hit.scoped = hit.scoped && scoped;
                    results.push(hit);
                }
            }
            return results;
        }
        return Vec::new();
    }

    let options_end = argv.iter().position(|a| a == "--").unwrap_or(argv.len());
    let flags = &argv[..options_end];
    let env_headed = std::env::var("ALLOW_AGENT_DESKTOP_HEADED").is_ok_and(|v| v == "1");

    let mut kind = "local-heavy-build";
    let mut operation = "build";

    if prog == "agent-desktop"
        && !headed_approved
        && !env_headed
        && flags
            .iter()
            .any(|f| RE_HEADED_FLAG.as_ref().is_some_and(|re| re.is_match(f)))
    {
        kind = "desktop-headed";
    } else if (RE_RUST_TOOLCHAIN_BIN
        .as_ref()
        .is_some_and(|re| re.is_match(&prog))
        && flags.iter().any(|f| f == "+stable"))
        || (prog == "rustup"
            && argv.len() >= 2
            && RE_RUSTUP_INSTALL
                .as_ref()
                .is_some_and(|re| re.is_match(&argv.join(" ")))
            && flags.iter().any(|f| {
                RE_RUSTUP_STABLE_ARG
                    .as_ref()
                    .is_some_and(|re| re.is_match(f))
            }))
    {
        kind = "rust-stable-channel";
    } else if matches!(prog.as_str(), "cargo" | "cross") {
        let mut sub_index = 0usize;
        while sub_index < argv.len() {
            let arg = &argv[sub_index];
            if arg == "--" {
                return Vec::new();
            }
            if matches!(arg.as_str(), "--config" | "--color" | "-Z" | "-C") {
                sub_index += 2;
                continue;
            }
            if !arg.starts_with('-') && !arg.starts_with('+') {
                break;
            }
            if matches!(
                arg.as_str(),
                "-h" | "--help" | "-V" | "--version" | "--list"
            ) {
                return Vec::new();
            }
            sub_index += 1;
        }
        if sub_index >= argv.len() {
            return Vec::new();
        }
        let sub = &argv[sub_index];
        let options = &argv[sub_index + 1..];
        if prog == "cargo" && sub == "clean" {
            if test_scoped_cargo_clean(options) {
                return Vec::new();
            }
            kind = "bare-cargo-clean";
        } else if prog == "cargo" && sub == "clippy" {
            // V109: allow fast targeted/workspace `cargo clippy` pre-push checks without consent.
            return Vec::new();
        } else if prog == "cargo"
            && matches!(sub.as_str(), "test" | "t")
            && is_targeted_cargo_test(options)
        {
            // V109: allow explicitly scoped single-package/target/test `cargo test` pre-push checks.
            return Vec::new();
        } else if matches!(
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
            && !options.iter().any(|o| o == "--no-verify"))
        {
            for opt in options {
                if opt == "--" {
                    break;
                }
                if matches!(opt.as_str(), "-h" | "--help") {
                    return Vec::new();
                }
            }
            kind = "local-rust-compile";
            if matches!(
                sub.as_str(),
                "test" | "t" | "nextest" | "tarpaulin" | "llvm-cov" | "bench" | "miri"
            ) {
                operation = "test";
            }
        } else {
            return Vec::new();
        }
    } else if prog == "cargo-zigbuild" {
        kind = "local-rust-compile";
    } else {
        if flags
            .iter()
            .any(|f| matches!(f.as_str(), "-h" | "--help" | "--version"))
        {
            return Vec::new();
        }
        let op = get_local_ci_operation(&prog, argv, command_tokens, extra_fragments);
        if op.is_empty() {
            return Vec::new();
        }
        operation = op;
    }

    let allow_bypass = !matches!(
        kind,
        "bare-cargo-clean" | "rust-stable-channel" | "desktop-headed"
    );
    vec![LocalBuildFinding {
        kind,
        command_summary: prog,
        operation,
        scoped,
        allow_bypass,
        reason: String::new(),
    }]
}

fn segment_leaves_project_scope(segment: &[String], project_root: &str) -> bool {
    if !test_local_ci_context_change(segment) {
        return false;
    }
    if segment
        .iter()
        .any(|t| RE_GIT_CONTEXT_VAR.as_ref().is_some_and(|re| re.is_match(t)))
    {
        return true;
    }
    let prog = program_name(&segment[0]);
    if !matches!(
        prog.as_str(),
        "cd" | "chdir" | "pushd" | "set-location" | "push-location"
    ) || project_root.trim().is_empty()
    {
        return true;
    }
    let mut targets: Vec<&str> = Vec::new();
    for tok in &segment[1..] {
        let lower = tok.to_ascii_lowercase();
        if matches!(lower.as_str(), "-path" | "-literalpath" | "/d" | "--") {
            continue;
        }
        if let Some(val) = lower
            .strip_prefix("-path:")
            .or_else(|| lower.strip_prefix("-literalpath:"))
        {
            let offset = tok.len() - val.len();
            targets.push(tok[offset..].trim());
            continue;
        }
        if tok.starts_with('-') {
            return true;
        }
        targets.push(tok.trim());
    }
    if targets.len() != 1 || targets[0].is_empty() {
        return true;
    }
    let raw = targets[0].trim_matches(|c| c == '"' || c == '\'').trim();
    if raw.is_empty() {
        return true;
    }
    let b = raw.as_bytes();
    let is_abs = Path::new(raw).is_absolute()
        || (b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'\\' || b[2] == b'/'));
    let resolved = if is_abs {
        raw.to_owned()
    } else {
        Path::new(project_root)
            .join(raw)
            .to_string_lossy()
            .into_owned()
    };
    !is_path_inside(&resolved, project_root)
}

/// Inspects all command segments for local CI/build/test, bare cargo clean, `+stable`, or `--headed`.
pub fn get_local_heavy_build_finding(
    tokens: &[String],
    project_root: &str,
    hook_input: Option<&HookInput>,
    headed_approved: bool,
    extra_fragments: &[String],
) -> Option<LocalBuildFinding> {
    let mut first_build: Option<LocalBuildFinding> = None;
    let mut consent: Option<String> = None;
    let mut scoped = true;
    let expanded = expand_semicolon_tokens(tokens);

    for segment in split_command_segments(&expanded) {
        if segment_leaves_project_scope(&segment, project_root) {
            scoped = false;
        }
        for mut hit in get_local_heavy_build_segment(&segment, headed_approved, extra_fragments, 0)
        {
            if !hit.allow_bypass {
                hit.reason = match hit.kind {
                    "desktop-headed" => "Use agent-desktop Cross-platform Headless (semantic_api). Never switch to --headed after POLICY_DENIED or ACTION_NOT_SUPPORTED. Headed mode needs explicit user approval.".to_owned(),
                    "rust-stable-channel" => "Use plain cargo/rustc/rustfmt with one installed default Rust toolchain. Run rustup set auto-install disable. To upgrade: rustup toolchain install <ver>, rustup default <ver>, update rust-toolchain.toml, then rustup toolchain uninstall <old>.".to_owned(),
                    _ => "Bare cargo clean wipes the shared build-dir for every project. Use cargo clean --workspace or cargo clean -p <package>; preview with --dry-run first.".to_owned(),
                };
                return Some(hit);
            }
            if consent.is_none() {
                consent = Some(get_local_ci_consent(hook_input, project_root));
            }
            let c = consent.as_deref().unwrap_or("");
            if scoped && hit.scoped && (c == "ci" || c == hit.operation) {
                continue;
            }
            if first_build.is_none() {
                first_build = Some(hit);
            }
        }
    }

    let mut finding = first_build?;
    let mut reason = format!(
        "Local CI, tests and builds require explicit user consent for this task and repository. Use hosted CI; billing/quota grants no consent. Ask the user to submit ::allow-local-ci \"<absolute project root>\" {}; run there. Keep one project-named binary: <project>/bin/<project>.exe (POSIX <project>/bin/<project>).",
        finding.operation
    );
    if finding.kind == "local-rust-compile" {
        reason.push_str(" Allowed local checks without consent: cargo clippy --workspace --all-targets -- -D warnings, targeted cargo test -p <pkg> --lib|--test <name>, cargo fmt --check, git diff --check (clean temp/scoped cache via cargo clean -p <pkg> after --dry-run, never bare cargo clean).");
    }
    finding.reason = reason;
    Some(finding)
}
