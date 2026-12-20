//! Command recognition, run-identity fingerprinting, result matching, and guarded invocation
//! construction (`_commandanalysis.ps1`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use chrono::{DateTime, Duration, NaiveDateTime, Utc};
use nhm_core::hash::{sha256_hex, short_hash};
use nhm_core::json_io::field;
use nhm_core::tokens::{program_name, split_command_segments};
use regex::Regex;
use serde_json::Value;

use super::data_blocks::{is_env_assignment_prefix, test_is_own_hook_script};

const DIRECT_TEST_PROGRAMS: &[&str] = &[
    "pytest", "jest", "vitest", "mocha", "phpunit", "rspec", "tox", "nose2", "ctest", "karma",
    "jasmine", "ava", "pester",
];

const NODE_RUNNERS: &[&str] = &["npm", "pnpm", "yarn", "bun"];
pub(crate) const PYTHON_PROGRAMS: &[&str] = &["python", "python3", "py"];
const PYTHON_TEST_MODULES: &[&str] = &["pytest", "unittest", "nose2"];
pub(crate) const POWERSHELL_PROGRAMS: &[&str] = &["pwsh", "powershell"];
const GUARDED_RUNNER_MARKER: &str = "HookMaker-Guarded-Runner-Contract";

static RE_PS_TEST_SCRIPT: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)^test-[a-z0-9._-]+\.ps1$").ok());
static RE_LITERAL_ID: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._-]+$").ok());
static RE_ASSIGN_STRIP_QUOTE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"^([^=]+=)["']?(.*?)["']?$"#).ok());
static RE_SHELL_SAFE_VAL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"[^A-Za-z0-9_./:-]").ok());

/// Recognized test command metadata prior to wrapping in the guarded runner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecognizedTestCommand {
    pub label: String,
    pub file_path: String,
    pub arguments: Vec<String>,
    pub assignments: Vec<String>,
}

/// Verdict kind over all segments of a shell command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommandVerdictKind {
    None,
    Guarded,
    Raw,
}

/// Overall test-command verdict for a command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandVerdict {
    pub kind: CommandVerdictKind,
    pub command: Option<RecognizedTestCommand>,
}

/// Resolved guarded runner target (legacy PowerShell runner or single Rust binary).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GuardedRunner {
    Script(String),
    Binary(String),
    Missing,
}

/// Returns `true` when `program` refers to the `Numera Hook Maker` (or legacy `Hook Maker`) executable.
pub(crate) fn is_nhm_binary_program(program: &str) -> bool {
    matches!(
        program,
        "numera hook maker" | "numera-hook-maker" | "hook maker" | "hook-maker" | "nhm-cli"
    )
}

pub(crate) fn dotnet_to_lower_invariant(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if ch == '\u{0130}' {
            out.push(ch);
        } else {
            out.extend(ch.to_lowercase());
        }
    }
    out
}

fn subcommand_test_list(program: &str) -> Option<&'static [&'static str]> {
    match program {
        "npm" => Some(&["test", "t"]),
        "pnpm" | "yarn" | "bun" | "dotnet" | "go" | "mvn" | "gradle" | "gradlew" | "flutter"
        | "deno" | "swift" => Some(&["test"]),
        "cargo" => Some(&["test", "t", "nextest"]),
        "rake" => Some(&["test", "spec"]),
        "make" => Some(&["test", "check"]),
        "rspec" => Some(&[]),
        _ => None,
    }
}

/// Computes the canonical 32-char lowercase SHA-256 prefix over NUL-joined `[lower_exe, ...args]`.
pub fn get_command_fingerprint(executable_path: &str, argument_list: &[String]) -> String {
    let mut joined = dotnet_to_lower_invariant(executable_path);
    for arg in argument_list {
        joined.push('\0');
        joined.push_str(arg);
    }
    sha256_hex(joined.as_bytes()).chars().take(32).collect()
}

/// Converts a `runId` into a filename-safe alphanumeric suffix (`Get-SafeRunId`).
pub fn get_safe_run_id(run_id: &str) -> String {
    let safe: String = dotnet_to_lower_invariant(run_id)
        .chars()
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
        .collect();
    if safe.is_empty() {
        short_hash(run_id)
    } else {
        safe
    }
}

/// Returns `true` when `value` is a literal identity token (`^[A-Za-z0-9._-]+$`).
pub fn test_literal_identity_token(value: &str) -> bool {
    !value.trim().is_empty() && RE_LITERAL_ID.as_ref().is_some_and(|re| re.is_match(value))
}

/// Parses an ISO-8601 / round-trip timestamp value into `DateTime<Utc>`.
pub fn convert_to_utc_date(value: Option<&Value>) -> Option<DateTime<Utc>> {
    let text = match value? {
        Value::String(s) => s.trim().to_owned(),
        _ => return None,
    };
    if text.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(&text) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in [
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
    ] {
        if let Ok(naive) = NaiveDateTime::parse_from_str(&text, fmt) {
            return Some(naive.and_utc());
        }
    }
    None
}

fn str_field(doc: Option<&Value>, key: &str) -> String {
    match field(doc, key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(true)) => "True".to_owned(),
        Some(Value::Bool(false)) => "False".to_owned(),
        _ => String::new(),
    }
}

/// Verifies whether a guarded result document matches a recorded observation and current repo state.
pub fn test_result_matches_observed(
    result: Option<&Value>,
    observed: Option<&Value>,
    current_state_fingerprint: &str,
) -> bool {
    let (Some(res), Some(obs)) = (result, observed) else {
        return false;
    };
    let r_cmd = str_field(Some(res), "commandFingerprint");
    let r_proj = str_field(Some(res), "projectFingerprint");
    let r_run = str_field(Some(res), "runId");
    let Some(r_start) = convert_to_utc_date(field(Some(res), "startedUtc")) else {
        return false;
    };
    let Some(r_end) = convert_to_utc_date(field(Some(res), "endedUtc")) else {
        return false;
    };
    if r_cmd.trim().is_empty() || r_proj.trim().is_empty() {
        return false;
    }
    let o_cmd = str_field(Some(obs), "commandFingerprint");
    let mut o_proj = str_field(Some(obs), "projectFingerprint");
    if o_proj.trim().is_empty() {
        o_proj = str_field(Some(obs), "fingerprint");
    }
    let o_run = str_field(Some(obs), "runId");
    let o_controlled = field(Some(obs), "runIdControlled").and_then(Value::as_bool) == Some(true);
    let o_observed = convert_to_utc_date(field(Some(obs), "observedUtc"));

    if !r_cmd.eq_ignore_ascii_case(&o_cmd) || !r_proj.eq_ignore_ascii_case(&o_proj) {
        return false;
    }
    if !current_state_fingerprint.trim().is_empty()
        && !r_proj.eq_ignore_ascii_case(current_state_fingerprint)
    {
        return false;
    }
    if let Some(obs_dt) = o_observed
        && r_start < obs_dt - Duration::seconds(2)
    {
        return false;
    }
    if r_end < r_start - Duration::seconds(2) {
        return false;
    }
    if o_controlled && !r_run.eq_ignore_ascii_case(&o_run) {
        return false;
    }
    true
}

/// Returns `true` when `tokens` invokes `run-tests-guarded.ps1` or `"Numera Hook Maker" run-tests-guarded`.
pub fn test_segment_is_guarded(tokens: &[String]) -> bool {
    if tokens.is_empty() {
        return false;
    }
    let p0 = program_name(&tokens[0]);
    if p0 == "run-tests-guarded.ps1" {
        return true;
    }
    if POWERSHELL_PROGRAMS.contains(&p0.as_str()) {
        for i in 1..tokens.len().saturating_sub(1) {
            if dotnet_to_lower_invariant(&tokens[i]) == "-file"
                && program_name(&tokens[i + 1]) == "run-tests-guarded.ps1"
            {
                return true;
            }
        }
    }
    is_nhm_binary_program(&p0)
        && tokens
            .get(1)
            .is_some_and(|sub| sub.eq_ignore_ascii_case("run-tests-guarded"))
}

/// Classifies a single command segment as a recognized test invocation, or `None`.
pub fn get_recognized_test_command(
    tokens: &[String],
    extra_fragments: &[String],
) -> Option<RecognizedTestCommand> {
    if tokens.is_empty() {
        return None;
    }
    let program = program_name(&tokens[0]);
    let rest: Vec<String> = if tokens.len() > 1 {
        tokens[1..].to_vec()
    } else {
        Vec::new()
    };
    let subcommand = rest
        .iter()
        .find(|t| !t.starts_with('-'))
        .map(|t| dotnet_to_lower_invariant(t))
        .unwrap_or_default();

    let mut label = String::new();
    if DIRECT_TEST_PROGRAMS.contains(&program.as_str()) {
        label = program.clone();
    } else if let Some(subs) = subcommand_test_list(&program)
        && !subcommand.is_empty()
        && subs.contains(&subcommand.as_str())
    {
        label = format!("{program} {subcommand}");
    } else if NODE_RUNNERS.contains(&program.as_str()) && subcommand == "run" {
        for token in &rest {
            if token.starts_with('-') || dotnet_to_lower_invariant(token) == "run" {
                continue;
            }
            let script_name = dotnet_to_lower_invariant(token);
            if script_name == "test" || script_name.starts_with("test:") {
                label = format!("{program} run {script_name}");
            }
            break;
        }
    } else if matches!(program.as_str(), "npx" | "pnpx" | "bunx") {
        for token in &rest {
            if token.starts_with('-') {
                continue;
            }
            let launched = program_name(token);
            if DIRECT_TEST_PROGRAMS.contains(&launched.as_str()) {
                label = format!("{program} {launched}");
            }
            break;
        }
    } else if PYTHON_PROGRAMS.contains(&program.as_str()) {
        for i in 0..rest.len().saturating_sub(1) {
            if rest[i] == "-m" {
                let mod_lower = dotnet_to_lower_invariant(&rest[i + 1]);
                if PYTHON_TEST_MODULES.contains(&mod_lower.as_str()) {
                    label = format!("{program} -m {mod_lower}");
                    break;
                }
            }
        }
    } else if POWERSHELL_PROGRAMS.contains(&program.as_str()) {
        for i in 0..rest.len().saturating_sub(1) {
            if dotnet_to_lower_invariant(&rest[i]) != "-file" {
                continue;
            }
            if test_is_own_hook_script(&rest[i + 1]) {
                break;
            }
            let target = program_name(&rest[i + 1]);
            if target == "run-tests.ps1"
                || RE_PS_TEST_SCRIPT
                    .as_ref()
                    .is_some_and(|re| re.is_match(&target))
            {
                label = format!("{program} -File {target}");
            }
            break;
        }
    }

    if label.is_empty() && !test_is_own_hook_script(&tokens[0]) {
        let leaf = program_name(&tokens[0]);
        if leaf == "run-tests.ps1"
            || RE_PS_TEST_SCRIPT
                .as_ref()
                .is_some_and(|re| re.is_match(&leaf))
        {
            let mut args = vec![
                "-NoLogo".to_owned(),
                "-NoProfile".to_owned(),
                "-File".to_owned(),
                tokens[0].clone(),
            ];
            args.extend(rest);
            return Some(RecognizedTestCommand {
                label: leaf,
                file_path: "pwsh".to_owned(),
                arguments: args,
                assignments: Vec::new(),
            });
        }
    }

    if label.is_empty() {
        let segment_text = tokens.join(" ");
        let seg_lower = dotnet_to_lower_invariant(&segment_text);
        for frag in extra_fragments {
            if !frag.is_empty() && seg_lower.contains(&dotnet_to_lower_invariant(frag)) {
                label = frag.clone();
                break;
            }
        }
    }
    if label.is_empty() {
        return None;
    }

    Some(RecognizedTestCommand {
        label,
        file_path: tokens[0].clone(),
        arguments: rest,
        assignments: Vec::new(),
    })
}

/// Evaluates all segments of a command and returns the first raw test segment, or `Guarded`/`None`.
pub fn get_command_verdict(
    tokens: &[String],
    extra_fragments: &[String],
    never_guard: &[String],
) -> CommandVerdict {
    let mut guarded_seen = false;
    for segment in split_command_segments(tokens) {
        if segment.is_empty() {
            continue;
        }
        let segment_text_lower = dotnet_to_lower_invariant(&segment.join(" "));
        let mut idx = 0usize;
        let mut assignments = Vec::new();
        while idx < segment.len() && is_env_assignment_prefix(&segment[idx]) {
            let mut word = segment[idx].clone();
            idx += 1;
            while (word.matches('"').count() % 2 == 1 || word.matches('\'').count() % 2 == 1)
                && idx < segment.len()
            {
                word.push(' ');
                word.push_str(&segment[idx]);
                idx += 1;
            }
            let cleaned = match RE_ASSIGN_STRIP_QUOTE.as_ref() {
                Some(re) => re.replace(&word, "$1$2").into_owned(),
                None => word,
            };
            assignments.push(cleaned);
        }
        let seg_tokens = &segment[idx..];
        if seg_tokens.is_empty() {
            continue;
        }
        if never_guard
            .iter()
            .any(|f| !f.is_empty() && segment_text_lower.contains(&dotnet_to_lower_invariant(f)))
        {
            continue;
        }
        if test_segment_is_guarded(seg_tokens) {
            guarded_seen = true;
            continue;
        }
        if let Some(mut recognized) = get_recognized_test_command(seg_tokens, extra_fragments) {
            recognized.assignments = assignments;
            return CommandVerdict {
                kind: CommandVerdictKind::Raw,
                command: Some(recognized),
            };
        }
    }
    if guarded_seen {
        CommandVerdict {
            kind: CommandVerdictKind::Guarded,
            command: None,
        }
    } else {
        CommandVerdict {
            kind: CommandVerdictKind::None,
            command: None,
        }
    }
}

/// Parameters for constructing a guarded test runner replacement invocation.
#[derive(Debug, Clone)]
pub struct GuardedInvocationArgs<'a> {
    pub runner: &'a GuardedRunner,
    pub file_path: &'a str,
    pub arguments: &'a [String],
    pub wall_seconds: i64,
    pub idle_seconds: i64,
    pub heartbeat_seconds: i64,
    pub max_memory_mb: i64,
    pub max_workers: i64,
    pub result_path: &'a str,
    pub run_id: &'a str,
    pub project_fingerprint: &'a str,
    pub assignment_prefix: &'a [String],
}

/// Formats the exact guarded replacement invocation command line.
pub fn new_guarded_invocation(args: &GuardedInvocationArgs<'_>) -> String {
    let json = serde_json::to_string(args.arguments).unwrap_or_else(|_| "[]".to_owned());
    let quoted_json = format!("'{}'", json.replace('\'', "''"));

    let mut prefix = String::new();
    for word in args.assignment_prefix {
        if let Some((name, raw_val)) = word.split_once('=') {
            let needs_quote = RE_SHELL_SAFE_VAL
                .as_ref()
                .is_some_and(|re| re.is_match(raw_val));
            let val = if needs_quote {
                format!("'{}'", raw_val.replace('\'', "'\\''"))
            } else {
                raw_val.to_owned()
            };
            prefix.push_str(name);
            prefix.push('=');
            prefix.push_str(&val);
            prefix.push(' ');
        }
    }

    let mut parts: Vec<String> = Vec::new();
    match args.runner {
        GuardedRunner::Binary(bin_path) => {
            parts.push(format!("{prefix}\"{bin_path}\" run-tests-guarded"));
            parts.push(format!("--file-path \"{}\"", args.file_path));
            parts.push(format!("--arguments-json {quoted_json}"));
            parts.push(format!("--timeout-seconds {}", args.wall_seconds));
            parts.push(format!("--idle-timeout-seconds {}", args.idle_seconds));
            parts.push(format!("--heartbeat-seconds {}", args.heartbeat_seconds));
            if args.max_memory_mb > 0 {
                parts.push(format!("--max-memory-mb {}", args.max_memory_mb));
            }
            if args.max_workers > 0 {
                parts.push(format!("--max-workers {}", args.max_workers));
            }
            if !args.run_id.trim().is_empty() {
                parts.push(format!("--run-id {}", args.run_id));
            }
            if !args.project_fingerprint.trim().is_empty() {
                parts.push(format!(
                    "--project-fingerprint {}",
                    args.project_fingerprint
                ));
            }
            parts.push(format!("--result-path \"{}\"", args.result_path));
        }
        GuardedRunner::Script(_) | GuardedRunner::Missing => {
            let rp = match args.runner {
                GuardedRunner::Script(p) => p.as_str(),
                _ => "",
            };
            parts.push(format!("{prefix}pwsh -NoLogo -NoProfile -File \"{rp}\""));
            parts.push(format!("-FilePath \"{}\"", args.file_path));
            parts.push(format!("-ArgumentsJson {quoted_json}"));
            parts.push(format!("-TimeoutSeconds {}", args.wall_seconds));
            parts.push(format!("-IdleTimeoutSeconds {}", args.idle_seconds));
            parts.push(format!("-HeartbeatSeconds {}", args.heartbeat_seconds));
            if args.max_memory_mb > 0 {
                parts.push(format!("-MaxMemoryMB {}", args.max_memory_mb));
            }
            if args.max_workers > 0 {
                parts.push(format!("-MaxWorkers {}", args.max_workers));
            }
            if !args.run_id.trim().is_empty() {
                parts.push(format!("-RunId {}", args.run_id));
            }
            if !args.project_fingerprint.trim().is_empty() {
                parts.push(format!("-ProjectFingerprint {}", args.project_fingerprint));
            }
            parts.push(format!("-ResultPath \"{}\"", args.result_path));
        }
    }
    parts.join(" ")
}

/// Checks that a candidate `Run-Tests-Guarded.ps1` is <= 1MB and carries the contract marker.
pub fn test_guarded_runner_marker(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() || meta.len() > 1_048_576 {
        return false;
    }
    fs::read_to_string(path).is_ok_and(|raw| raw.contains(GUARDED_RUNNER_MARKER))
}

/// Locates the managed or fallback guarded runner (`scripts/Run-Tests-Guarded.ps1` or `Numera Hook Maker` binary).
pub fn find_guarded_runner(project_root: &str) -> GuardedRunner {
    let exe_name = if cfg!(windows) {
        "Numera Hook Maker.exe"
    } else {
        "Numera Hook Maker"
    };
    if let Ok(exe) = std::env::current_exe()
        && exe.is_file()
        && exe
            .file_stem()
            .and_then(|s| s.to_str())
            .is_some_and(|stem| is_nhm_binary_program(&dotnet_to_lower_invariant(stem)))
    {
        return GuardedRunner::Binary(exe.to_string_lossy().into_owned());
    }
    if let Ok(root) = std::env::var("HOOKMAKER_ROOT")
        && !root.trim().is_empty()
    {
        let p = Path::new(&root).join("bin").join(exe_name);
        if p.is_file() {
            return GuardedRunner::Binary(p.to_string_lossy().into_owned());
        }
    }
    let mut script_candidates: Vec<PathBuf> = Vec::new();
    let mut walk_starts: Vec<PathBuf> = Vec::new();
    if let Ok(root) = std::env::var("HOOKMAKER_ROOT")
        && !root.trim().is_empty()
    {
        walk_starts.push(PathBuf::from(root).join("hooks").join("Test-Run-Guard"));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        walk_starts.push(dir.to_path_buf());
    }
    for start in walk_starts {
        let mut walk = Some(start.as_path());
        for _ in 0..3 {
            let Some(cur) = walk else {
                break;
            };
            script_candidates.push(cur.join("scripts").join("Run-Tests-Guarded.ps1"));
            walk = cur.parent();
        }
    }
    if !project_root.trim().is_empty() {
        script_candidates.push(
            Path::new(project_root)
                .join("scripts")
                .join("Run-Tests-Guarded.ps1"),
        );
    }
    for candidate in script_candidates {
        if test_guarded_runner_marker(&candidate) {
            return GuardedRunner::Script(candidate.to_string_lossy().into_owned());
        }
    }

    if !project_root.trim().is_empty() {
        let p = Path::new(project_root).join("bin").join(exe_name);
        if p.is_file() {
            return GuardedRunner::Binary(p.to_string_lossy().into_owned());
        }
    }

    GuardedRunner::Missing
}
