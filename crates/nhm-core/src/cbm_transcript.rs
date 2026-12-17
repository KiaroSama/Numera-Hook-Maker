mod config;
mod toml;

use std::fs::File;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::json_io::{field_as_string, strip_utf8_bom};

pub use config::{
    CbmServiceConfig, get_cbm_cache_dir, get_cbm_cache_dir_from_client_config,
    get_cbm_server_command_from_client_config, get_cbm_service_config,
};
pub use toml::convert_from_cbm_toml_server;

use toml::CBM_ALLOWED_ENV_KEYS;

const MAX_CLI_ADVICE_LEN: usize = 8192;

static CBM_BIN_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)^codebase-memory-mcp(?:\.exe)?$").ok());
static SECRET_FLAG_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)^--?(?:token|password|secret|api[-_]key)(?:=|$)").ok());
static EN_STRUCTURE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(architecture|refactor|cross-file|cross file|call path|call graph|dependenc|where is|used by|impact|structure|entry point|module|integrat|codebase|call site|caller|callers|inherit)",
    )
    .ok()
});
static FA_STRUCTURE_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        "\u{0645}\u{0639}\u{0645}\u{0627}\u{0631}\u{06cc}|\u{0633}\u{0627}\u{062e}\u{062a}\u{0627}\u{0631}|\u{0648}\u{0627}\u{0628}\u{0633}\u{062a}\u{06af}\u{06cc}|\u{0641}\u{0631}\u{0627}\u{062e}\u{0648}\u{0627}\u{0646}\u{06cc}|\u{0635}\u{062f}\u{0627}\\s+\u{0632}\u{062f}\u{0646}|\u{06a9}\u{062c}\u{0627}\\s+\u{0627}\u{0633}\u{062a}\u{0641}\u{0627}\u{062f}\u{0647}|\u{062a}\u{0623}\u{062b}\u{06cc}\u{0631}|\u{062a}\u{0627}\u{062b}\u{06cc}\u{0631}|\u{0645}\u{0627}\u{0698}\u{0648}\u{0644}|\u{0627}\u{0631}\u{062a}\u{0628}\u{0627}\u{0637}|\u{0646}\u{0642}\u{0637}\u{0647}\\s+\u{0648}\u{0631}\u{0648}\u{062f}|\u{0628}\u{0627}\u{0632}\u{0646}\u{0648}\u{06cc}\u{0633}\u{06cc}|\u{0631}\u{06cc}\u{0641}\u{06a9}\u{062a}\u{0648}\u{0631}|\u{06a9}\u{062f}\u{0628}\u{06cc}\u{0633}|\u{06a9}\u{0644}\\s+\u{067e}\u{0631}\u{0648}\u{0698}\u{0647}|\u{06a9}\u{0644}\\s+\u{0645}\u{062e}\u{0632}\u{0646}",
    )
    .ok()
});
static SYSTEM_REMINDER_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?is)<system-reminder>.*?</system-reminder>").ok());
static COMMAND_ECHO_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?is)<command-[a-z-]+>.*?</command-[a-z-]+>").ok());

/// Parsed entry from a Claude Code JSONL transcript.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TranscriptEntry {
    pub role: String,
    pub text: String,
    pub skill_calls: Vec<String>,
}

/// Result of reading a Claude Code transcript with byte-cap protection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct TranscriptReadResult {
    pub entries: Vec<TranscriptEntry>,
    pub partial: bool,
    pub ok: bool,
}

fn read_str_list(obj: &Value, keys: &[&str]) -> Vec<String> {
    for key in keys {
        if let Some(Value::Array(arr)) = obj.get(*key) {
            return arr
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect();
        }
    }
    Vec::new()
}

/// Port of `Get-CbmCliAdvice` (`hooks/_hooklib.ps1:1137`).
pub fn get_cbm_cli_advice(
    service: Option<Value>,
    arguments: Option<Vec<String>>,
) -> Result<Value, String> {
    let Some(ref svc) = service else {
        return Ok(Value::String(String::new()));
    };
    if svc.is_null() {
        return Ok(Value::String(String::new()));
    }
    if !svc.is_object() {
        return Err("The property 'Command' cannot be found on this object. Verify that the property exists.".to_owned());
    }
    let command = {
        let pascal = field_as_string(Some(svc), "Command");
        if pascal.is_empty() {
            field_as_string(Some(svc), "command")
        } else {
            pascal
        }
    };
    if command.trim().is_empty() {
        return Ok(Value::String(String::new()));
    }

    let program = Path::new(&command)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if !CBM_BIN_RE.as_ref().is_some_and(|re| re.is_match(program)) {
        return Ok(Value::String(String::new()));
    }

    let svc_args = read_str_list(svc, &["Arguments", "arguments", "args"]);
    let mut tokens =
        Vec::with_capacity(1 + svc_args.len() + arguments.as_ref().map_or(0, Vec::len));
    tokens.push(command);
    tokens.extend(svc_args);
    if let Some(extra) = arguments {
        tokens.extend(extra);
    }

    for tok in &tokens {
        if tok.contains(['\r', '\n', '\0'])
            || SECRET_FLAG_RE.as_ref().is_some_and(|re| re.is_match(tok))
        {
            return Ok(Value::String(String::new()));
        }
    }

    let env_map = svc
        .get("Environment")
        .or_else(|| svc.get("environment"))
        .or_else(|| svc.get("env"))
        .and_then(Value::as_object);

    let mut parts = Vec::new();
    if let Some(map) = env_map {
        for key in CBM_ALLOWED_ENV_KEYS {
            if let Some(val) = map.get(*key).and_then(Value::as_str) {
                if val.contains(['\r', '\n', '\0']) {
                    return Ok(Value::String(String::new()));
                }
                parts.push(format!("$env:{key} = '{}'", val.replace('\'', "''")));
            }
        }
    }

    let quoted_tokens: Vec<String> = tokens
        .iter()
        .map(|t| format!("'{}'", t.replace('\'', "''")))
        .collect();
    parts.push(format!("& {}", quoted_tokens.join(" ")));

    let advice = parts.join("; ");
    if advice.len() > MAX_CLI_ADVICE_LEN {
        return Ok(Value::String(String::new()));
    }
    Ok(Value::String(advice))
}

/// Port of `Test-CbmInstalled` (`hooks/_hooklib.ps1:1163`).
pub fn test_cbm_installed(cache_dir: String) -> Result<Value, String> {
    if cache_dir.trim().is_empty() {
        return Ok(Value::Bool(false));
    }
    Ok(Value::Bool(
        Path::new(&cache_dir).join("_config.db").is_file(),
    ))
}

/// Derives the canonical CBM SQLite project name from `project_root` (exact FNV-1a-32 fallback over 200 chars).
pub fn cbm_project_name(project_root: &str) -> String {
    let mut raw = String::new();
    for &b in project_root.as_bytes() {
        if b >= 128 {
            raw.push_str(&format!("{b:02x}"));
        } else if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-') {
            raw.push(b as char);
        } else {
            raw.push('-');
        }
    }

    let mut collapsed = String::with_capacity(raw.len());
    let mut prev: Option<char> = None;
    for ch in raw.chars() {
        if (ch == '-' || ch == '.') && prev == Some(ch) {
            continue;
        }
        collapsed.push(ch);
        prev = Some(ch);
    }

    let trimmed = collapsed
        .trim_start_matches(['-', '.'])
        .trim_end_matches('-');
    if trimmed.is_empty() {
        return "root".to_string();
    }
    if trimmed.len() <= 200 {
        return trimmed.to_string();
    }

    let mut hash: u32 = 2166136261;
    for &b in trimmed.as_bytes() {
        hash = (hash ^ u32::from(b)).wrapping_mul(16777619);
    }
    format!("{}-{hash:08x}", &trimmed[..191])
}

/// Port of `Get-CbmProjectName` (`hooks/_hooklib.ps1:1175`).
pub fn get_cbm_project_name(project_root: String) -> Result<Value, String> {
    Ok(Value::String(cbm_project_name(&project_root)))
}

/// Port of `Get-CbmProjectDbPath` (`hooks/_hooklib.ps1:1186`).
pub fn get_cbm_project_db_path(project_root: String, cache_dir: String) -> Result<Value, String> {
    let db_path = Path::new(&cache_dir).join(format!("{}.db", cbm_project_name(&project_root)));
    Ok(Value::String(db_path.to_string_lossy().into_owned()))
}

/// Port of `Test-CodebaseStructurePrompt` (`hooks/_hooklib.ps1:1207`).
pub fn test_codebase_structure_prompt(prompt: String) -> Result<Value, String> {
    if prompt.trim().is_empty() {
        return Ok(Value::Bool(false));
    }
    let matched = EN_STRUCTURE_RE
        .as_ref()
        .is_some_and(|re| re.is_match(&prompt))
        || FA_STRUCTURE_RE
            .as_ref()
            .is_some_and(|re| re.is_match(&prompt));
    Ok(Value::Bool(matched))
}

/// Reads a Claude Code JSONL transcript up to `max_bytes`, stripping injected `<system-reminder>` and `<command-...>` blocks from user turns.
pub fn parse_claude_transcript(path: &Path, max_bytes: i64) -> TranscriptReadResult {
    let empty_err = TranscriptReadResult {
        entries: Vec::new(),
        partial: false,
        ok: false,
    };
    if path.as_os_str().is_empty() || !path.is_file() {
        return empty_err;
    }

    let Ok(meta) = std::fs::metadata(path) else {
        return empty_err;
    };
    if max_bytes < 0 || meta.len() > max_bytes as u64 {
        return TranscriptReadResult {
            entries: Vec::new(),
            partial: true,
            ok: true,
        };
    }

    let Ok(file) = File::open(path) else {
        return empty_err;
    };
    let mut reader = BufReader::new(file);
    let mut entries = Vec::new();
    let mut consumed: usize = 0;
    let mut partial = false;
    let max_usize = max_bytes as usize;
    let mut buf = Vec::new();

    loop {
        buf.clear();
        let Ok(n) = reader.read_until(b'\n', &mut buf) else {
            return empty_err;
        };
        if n == 0 {
            break;
        }
        let line_str = String::from_utf8_lossy(&buf);
        let line_trimmed_cr = line_str.trim_end_matches(['\r', '\n']);
        consumed = consumed.saturating_add(line_trimmed_cr.chars().count() + 1);
        if consumed > max_usize {
            partial = true;
            break;
        }
        let line = strip_utf8_bom(line_trimmed_cr);
        if line.trim().is_empty() {
            continue;
        }

        let Ok(doc) = serde_json::from_str::<Value>(line) else {
            continue;
        };
        let Some(msg) = doc.get("message").filter(|m| !m.is_null()) else {
            continue;
        };
        let role = msg.get("role").and_then(Value::as_str).unwrap_or("");
        if role != "user" && role != "assistant" {
            continue;
        }

        let mut text = String::new();
        let mut skill_calls = Vec::new();
        match msg.get("content") {
            Some(Value::String(s)) => text = s.clone(),
            Some(Value::Array(parts)) => {
                for part in parts {
                    let Some(part_type) = part.get("type").and_then(Value::as_str) else {
                        continue;
                    };
                    if part_type == "text"
                        && let Some(part_text) = part.get("text").and_then(Value::as_str)
                    {
                        text.push('\n');
                        text.push_str(part_text);
                    } else if part_type == "tool_use"
                        && part.get("name").and_then(Value::as_str) == Some("Skill")
                        && let Some(skill_name) = part
                            .get("input")
                            .and_then(|inp| inp.get("skill"))
                            .and_then(Value::as_str)
                        && !skill_name.trim().is_empty()
                    {
                        skill_calls.push(skill_name.to_string());
                    }
                }
            }
            _ => {}
        }

        if role == "user" && !text.is_empty() {
            if let Some(re) = SYSTEM_REMINDER_RE.as_ref() {
                text = re.replace_all(&text, " ").into_owned();
            }
            if let Some(re) = COMMAND_ECHO_RE.as_ref() {
                text = re.replace_all(&text, " ").into_owned();
            }
        }

        entries.push(TranscriptEntry {
            role: role.to_string(),
            text: text.trim().to_string(),
            skill_calls,
        });
    }

    TranscriptReadResult {
        entries,
        partial,
        ok: true,
    }
}

/// Port of `Read-ClaudeTranscript` (`hooks/_hooklib.ps1:1245`).
pub fn read_claude_transcript(path: String, max_bytes: i64) -> Result<Value, String> {
    if path.trim().is_empty() {
        return serde_json::to_value(TranscriptReadResult {
            entries: Vec::new(),
            partial: false,
            ok: false,
        })
        .map_err(|err| format!("failed to serialize transcript result: {err}"));
    }
    let result = parse_claude_transcript(Path::new(&path), max_bytes);
    serde_json::to_value(result)
        .map_err(|err| format!("failed to serialize transcript result: {err}"))
}
