//! Guarded invocation identity extraction & preflight binding (`_invocationidentity.ps1`).
//!
//! Validates literal arguments from raw command text or argv arrays without evaluation,
//! enforces canonical working directory parity, and produces exact `-ProjectFingerprint`
//! correction commands preserving all caller flags.

use std::collections::HashMap;
use std::path::{Component, Path, PathBuf};

use nhm_core::tokens::program_name;
use serde_json::Value;

use super::command_analysis::{
    POWERSHELL_PROGRAMS, get_command_fingerprint, is_nhm_binary_program,
    test_literal_identity_token,
};
use super::data_blocks::is_env_assignment_prefix;
use super::ps_literal::{
    LiteralValue, SpanToken, merge_comma_tokens, parse_literal_expr, parse_ps_commands,
    strip_outer_quotes_single,
};

const MAX_COMMAND_LEN: usize = 262_144;
const KNOWN_PARAMS: &[&str] = &[
    "runid",
    "projectfingerprint",
    "workingdirectory",
    "filepath",
    "arguments",
    "argumentsjson",
];

/// Raw tool command representation (string from Claude or argv list from Codex).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawCommandInput {
    Text(String),
    Argv(Vec<String>),
}

/// Extracted literal identity of an already-guarded test invocation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct GuardedInvocationIdentity {
    pub run_id: String,
    pub project_fingerprint: String,
    pub command_fingerprint: String,
    pub binding_known: bool,
    pub working_directory: String,
    pub fingerprint_start: isize,
    pub fingerprint_length: usize,
    pub invocation_end: isize,
    pub fingerprint_index: isize,
    pub binary_style: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingFindingKind {
    Unknown,
    Deny,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardedBindingFinding {
    pub kind: BindingFindingKind,
    pub message: String,
}

fn canonical_param_name(raw_flag: &str) -> (String, Option<String>) {
    let trimmed = raw_flag.trim_start_matches('-');
    let (flag_part, attached) = if let Some((l, r)) = trimmed.split_once(':') {
        (l, Some(r.to_owned()))
    } else if let Some((l, r)) = trimmed.split_once('=') {
        (l, Some(r.to_owned()))
    } else {
        (trimmed, None)
    };
    let lower = flag_part.to_ascii_lowercase().replace('-', "");
    (lower, attached)
}

fn is_abbreviated_known_param(name: &str) -> bool {
    !name.is_empty() && KNOWN_PARAMS.iter().any(|k| k.starts_with(name))
}

fn parse_text_identity(
    raw: &str,
    identity: &mut GuardedInvocationIdentity,
) -> Option<HashMap<String, LiteralValue>> {
    if raw.len() > MAX_COMMAND_LEN {
        return None;
    }
    let commands = parse_ps_commands(raw)?;
    struct Candidate {
        tokens: Vec<SpanToken>,
        start: usize,
        binary_style: bool,
    }
    let mut candidates = Vec::new();
    for cmd_tokens in commands {
        let merged = merge_comma_tokens(&cmd_tokens);
        if merged.is_empty() {
            continue;
        }
        let mut lead = 0usize;
        while lead + 1 < merged.len() && is_env_assignment_prefix(&merged[lead].raw) {
            lead += 1;
        }
        let prog_raw = strip_outer_quotes_single(&merged[lead].raw);
        let prog = program_name(&prog_raw);
        if prog.is_empty() {
            continue;
        }
        if prog == "run-tests-guarded.ps1" {
            candidates.push(Candidate {
                tokens: merged,
                start: lead + 1,
                binary_style: false,
            });
        } else if is_nhm_binary_program(&prog)
            && lead + 1 < merged.len()
            && strip_outer_quotes_single(&merged[lead + 1].raw)
                .eq_ignore_ascii_case("run-tests-guarded")
        {
            candidates.push(Candidate {
                tokens: merged,
                start: lead + 2,
                binary_style: true,
            });
        } else if POWERSHELL_PROGRAMS.contains(&prog.as_str()) {
            for i in (lead + 1)..merged.len().saturating_sub(1) {
                if !merged[i].raw.eq_ignore_ascii_case("-File") {
                    continue;
                }
                let target = parse_literal_expr(&merged[i + 1].raw, 0);
                if target.known
                    && target.values.len() == 1
                    && program_name(&target.values[0]) == "run-tests-guarded.ps1"
                {
                    candidates.push(Candidate {
                        tokens: merged,
                        start: i + 2,
                        binary_style: false,
                    });
                }
                break;
            }
        }
    }
    if candidates.len() != 1 {
        return None;
    }
    let chosen = candidates.into_iter().next()?;
    let tokens = chosen.tokens;
    identity.binary_style = chosen.binary_style;
    if let Some(last) = tokens.last() {
        identity.invocation_end = last.end as isize;
    }
    let mut parameters: HashMap<String, LiteralValue> = HashMap::new();
    let mut i = chosen.start;
    while i < tokens.len() {
        let param = &tokens[i];
        if !param.raw.starts_with('-') {
            return None;
        }
        let (name, attached) = canonical_param_name(&param.raw);
        let mut value_lit: Option<LiteralValue> = None;
        let mut value_end = param.end;
        let mut has_value_node = false;
        if let Some(att) = attached {
            has_value_node = true;
            value_lit = Some(parse_literal_expr(&att, 0));
        } else if i + 1 < tokens.len() && !tokens[i + 1].raw.starts_with('-') {
            i += 1;
            has_value_node = true;
            value_end = tokens[i].end;
            value_lit = Some(parse_literal_expr(&tokens[i].raw, 0));
        }

        if !KNOWN_PARAMS.contains(&name.as_str()) {
            if is_abbreviated_known_param(&name) {
                return None;
            }
            i += 1;
            continue;
        }
        if parameters.contains_key(&name) {
            return None;
        }
        if name == "projectfingerprint" {
            identity.fingerprint_start = param.start as isize;
            identity.fingerprint_length = value_end.saturating_sub(param.start);
        }
        let stored = match value_lit {
            Some(lit) => lit,
            None => {
                if name == "projectfingerprint" && !has_value_node {
                    LiteralValue::single(String::new())
                } else {
                    LiteralValue::unknown()
                }
            }
        };
        parameters.insert(name, stored);
        i += 1;
    }
    Some(parameters)
}

fn parse_argv_identity(
    argv: &[String],
    identity: &mut GuardedInvocationIdentity,
) -> Option<HashMap<String, LiteralValue>> {
    let mut start = 0usize;
    if let Some(first) = argv.first() {
        let p0 = program_name(first);
        if p0 == "run-tests-guarded.ps1" {
            start = 1;
        } else if is_nhm_binary_program(&p0)
            && argv
                .get(1)
                .is_some_and(|s| s.eq_ignore_ascii_case("run-tests-guarded"))
        {
            start = 2;
            identity.binary_style = true;
        } else if POWERSHELL_PROGRAMS.contains(&p0.as_str()) {
            let mut found = 0usize;
            for j in 1..argv.len().saturating_sub(1) {
                if argv[j] == "-File" && program_name(&argv[j + 1]) == "run-tests-guarded.ps1" {
                    found = j + 2;
                    break;
                }
            }
            if found == 0 {
                return None;
            }
            start = found;
        }
    }
    let mut parameters: HashMap<String, LiteralValue> = HashMap::new();
    let mut i = start;
    while i < argv.len() {
        if !argv[i].starts_with('-') {
            i += 1;
            continue;
        }
        let (name, attached) = canonical_param_name(&argv[i]);
        if !KNOWN_PARAMS.contains(&name.as_str()) {
            if is_abbreviated_known_param(&name) {
                return None;
            }
            i += 1;
            continue;
        }
        if parameters.contains_key(&name) {
            return None;
        }
        if let Some(att) = attached {
            let known = name != "arguments";
            if name == "projectfingerprint" {
                identity.fingerprint_index = i as isize;
                identity.fingerprint_length = 0;
            }
            parameters.insert(
                name,
                LiteralValue {
                    known,
                    values: vec![att],
                },
            );
            i += 1;
            continue;
        }
        let has_value = i + 1 < argv.len() && !argv[i + 1].starts_with('-');
        let known = name != "arguments" && (has_value || name == "projectfingerprint");
        let val = if has_value {
            argv[i + 1].clone()
        } else {
            String::new()
        };
        if name == "projectfingerprint" {
            identity.fingerprint_index = i as isize;
            identity.fingerprint_length = usize::from(has_value);
        }
        parameters.insert(
            name,
            LiteralValue {
                known,
                values: vec![val],
            },
        );
        if has_value {
            i += 1;
        }
        i += 1;
    }
    Some(parameters)
}

fn json_element_to_ps_string(val: &Value) -> Option<String> {
    match val {
        Value::Null => Some(String::new()),
        Value::Bool(true) => Some("True".to_owned()),
        Value::Bool(false) => Some("False".to_owned()),
        Value::Number(n) => Some(n.to_string()),
        Value::String(s) => Some(s.clone()),
        Value::Array(_) | Value::Object(_) => None,
    }
}

/// Extracts literal invocation identity from a guarded command string or argv array.
pub fn get_guarded_invocation_identity(
    tokens: &[String],
    raw_command: Option<&RawCommandInput>,
) -> GuardedInvocationIdentity {
    let mut identity = GuardedInvocationIdentity {
        fingerprint_start: -1,
        invocation_end: -1,
        fingerprint_index: -1,
        ..Default::default()
    };

    let parameters = match raw_command {
        Some(RawCommandInput::Text(raw)) => parse_text_identity(raw, &mut identity),
        Some(RawCommandInput::Argv(argv)) => parse_argv_identity(argv, &mut identity),
        None => parse_argv_identity(tokens, &mut identity),
    };
    let Some(parameters) = parameters else {
        return identity;
    };

    if let Some(lit) = parameters.get("runid")
        && lit.known
        && lit.values.len() == 1
        && test_literal_identity_token(&lit.values[0])
    {
        identity.run_id = lit.values[0].clone();
    }
    if let Some(lit) = parameters.get("projectfingerprint")
        && lit.known
        && lit.values.len() == 1
        && test_literal_identity_token(&lit.values[0])
    {
        identity.project_fingerprint = lit.values[0].clone();
    }

    let Some(file_lit) = parameters.get("filepath") else {
        return identity;
    };
    if !file_lit.known || file_lit.values.len() != 1 || file_lit.values[0].trim().is_empty() {
        return identity;
    }

    let mut inner_args: Vec<String> = Vec::new();
    let mut json_wins = false;
    if let Some(json_lit) = parameters.get("argumentsjson") {
        if !json_lit.known || json_lit.values.len() != 1 {
            return identity;
        }
        let args_json = &json_lit.values[0];
        if !args_json.trim().is_empty() {
            let trimmed = args_json.trim_start_matches([' ', '\t', '\r', '\n', '\u{FEFF}']);
            if !trimmed.starts_with('[') {
                return identity;
            }
            let Ok(parsed) = serde_json::from_str::<Value>(trimmed) else {
                return identity;
            };
            let Some(arr) = parsed.as_array() else {
                return identity;
            };
            let mut converted = Vec::with_capacity(arr.len());
            for elem in arr {
                let Some(s) = json_element_to_ps_string(elem) else {
                    return identity;
                };
                converted.push(s);
            }
            inner_args = converted;
            json_wins = true;
        }
    }
    if !json_wins && let Some(arg_lit) = parameters.get("arguments") {
        if !arg_lit.known {
            return identity;
        }
        inner_args = arg_lit.values.clone();
    }

    identity.command_fingerprint = get_command_fingerprint(&file_lit.values[0], &inner_args);

    for name in ["projectfingerprint", "workingdirectory"] {
        if let Some(lit) = parameters.get(name) {
            if !lit.known || lit.values.len() != 1 {
                return identity;
            }
            if name == "workingdirectory" {
                identity.working_directory = lit.values[0].clone();
            }
        }
    }

    identity.binding_known = true;
    identity
}

fn lexical_full_path_no_env(raw: &str, base: Option<&Path>) -> Result<String, String> {
    if raw.trim().is_empty() {
        return Err("empty path".to_owned());
    }
    #[cfg(windows)]
    let normalized_sep = raw.replace('/', "\\");
    #[cfg(not(windows))]
    let normalized_sep = raw.to_owned();

    let candidate = Path::new(&normalized_sep);
    let combined = if candidate.is_absolute() {
        candidate.to_path_buf()
    } else if let Some(b) = base {
        b.join(candidate)
    } else if let Ok(cwd) = std::env::current_dir() {
        cwd.join(candidate)
    } else {
        candidate.to_path_buf()
    };

    let mut stack: Vec<Component<'_>> = Vec::new();
    for comp in combined.components() {
        match comp {
            Component::Prefix(_) => {
                stack.clear();
                stack.push(comp);
            }
            Component::RootDir => stack.push(comp),
            Component::CurDir => {}
            Component::ParentDir => {
                if stack
                    .last()
                    .is_some_and(|c| matches!(c, Component::Normal(_)))
                {
                    stack.pop();
                }
            }
            Component::Normal(_) => stack.push(comp),
        }
    }
    let mut out = PathBuf::new();
    for comp in stack {
        out.push(comp.as_os_str());
    }
    Ok(out
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_owned())
}

/// Validates a guarded invocation's cwd & `ProjectFingerprint`, returning an exact correction on mismatch.
pub fn get_guarded_binding_finding(
    identity: &GuardedInvocationIdentity,
    raw_command: Option<&RawCommandInput>,
    project_root: &str,
    current_fingerprint: &str,
) -> Option<GuardedBindingFinding> {
    if !identity.binding_known || identity.command_fingerprint.trim().is_empty() {
        return Some(GuardedBindingFinding {
            kind: BindingFindingKind::Unknown,
            message: "Test-Run-Guard: UNKNOWN binding, no observation; literal -FilePath/argv/-WorkingDirectory/-ProjectFingerprint.".to_owned(),
        });
    }

    let norm_root = lexical_full_path_no_env(project_root, None)
        .unwrap_or_else(|_| project_root.trim_end_matches(['\\', '/']).to_owned());

    if !identity.working_directory.trim().is_empty() {
        let Ok(working) =
            lexical_full_path_no_env(&identity.working_directory, Some(Path::new(&norm_root)))
        else {
            return Some(GuardedBindingFinding {
                kind: BindingFindingKind::Unknown,
                message: "Test-Run-Guard: -WorkingDirectory UNKNOWN; literal path.".to_owned(),
            });
        };
        if !working.eq_ignore_ascii_case(&norm_root) {
            return Some(GuardedBindingFinding {
                kind: BindingFindingKind::Deny,
                message: format!(
                    "Test-Run-Guard: cwd mismatch; no observation. Target cwd/literal -ProjectFingerprint; current={current_fingerprint}. Caller options unchanged."
                ),
            });
        }
    }

    if identity.project_fingerprint == current_fingerprint {
        return None;
    }

    let flag_name = if identity.binary_style {
        "--project-fingerprint"
    } else {
        "-ProjectFingerprint"
    };
    let replacement = format!("{flag_name} {current_fingerprint}");
    let correction = match raw_command {
        Some(RawCommandInput::Text(raw)) => {
            if identity.fingerprint_start >= 0 {
                let start = identity.fingerprint_start as usize;
                let end = start
                    .saturating_add(identity.fingerprint_length)
                    .min(raw.len());
                let mut s = String::with_capacity(raw.len() + replacement.len());
                s.push_str(&raw[..start]);
                s.push_str(&replacement);
                s.push_str(&raw[end..]);
                s
            } else {
                let pos = if identity.invocation_end >= 0 {
                    (identity.invocation_end as usize).min(raw.len())
                } else {
                    raw.len()
                };
                let mut s = String::with_capacity(raw.len() + replacement.len() + 1);
                s.push_str(&raw[..pos]);
                s.push(' ');
                s.push_str(&replacement);
                s.push_str(&raw[pos..]);
                s
            }
        }
        Some(RawCommandInput::Argv(argv)) => {
            let mut corrected = argv.clone();
            if identity.fingerprint_index >= 0 {
                let idx = identity.fingerprint_index as usize;
                if identity.fingerprint_length > 0 && idx + 1 < corrected.len() {
                    corrected[idx + 1] = current_fingerprint.to_owned();
                } else if idx < corrected.len() {
                    corrected.insert(idx + 1, current_fingerprint.to_owned());
                }
            } else {
                corrected.push(flag_name.to_owned());
                corrected.push(current_fingerprint.to_owned());
            }
            serde_json::to_string(&corrected).unwrap_or_else(|_| "[]".to_owned())
        }
        None => replacement,
    };

    Some(GuardedBindingFinding {
        kind: BindingFindingKind::Deny,
        message: format!(
            "Test-Run-Guard: stale -ProjectFingerprint; current={current_fingerprint}. Fix:\n\n{correction}\n\nNo grant."
        ),
    })
}
