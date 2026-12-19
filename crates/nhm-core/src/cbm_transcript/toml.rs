use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Map, Value};

pub(crate) const CBM_ALLOWED_ENV_KEYS: &[&str] =
    &["CBM_CACHE_DIR", "CBM_RUNTIME_DIR", "TEMP", "TMP"];

static TOML_STRING_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"^\s*("(?:[^"\\\r\n]|\\.)*"|'[^'\r\n]*')\s*(?:#.*)?$"#).ok());
static TOML_HEADER_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"^\[\s*mcp_servers\s*\.\s*(?:codebase-memory-mcp|"codebase-memory-mcp"|'codebase-memory-mcp')\s*(?P<env>\.\s*env)?\s*\]\s*(?:#.*)?$"#,
    )
    .ok()
});
static TOML_ASSIGN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"^([A-Za-z0-9_-]+|"[A-Za-z0-9_-]+"|'[A-Za-z0-9_-]+')\s*=\s*(.*)$"#).ok()
});
static TOML_INLINE_ENV_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\{(?P<body>.*)\}\s*(?:#.*)?$").ok());
static TOML_INLINE_PAIR_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"^\s*(?P<key>[A-Za-z0-9_-]+|"[A-Za-z0-9_-]+"|'[A-Za-z0-9_-]+')\s*=\s*(?P<value>"(?:[^"\\\r\n]|\\.)*"|'[^'\r\n]*')\s*(?P<separator>,|$)"#,
    )
    .ok()
});
static TOML_STRING_OR_COMMENT_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?P<string>"(?:[^"\\\r\n]|\\.)*"|'[^'\r\n]*')|(?P<comment>#[^\r\n]*)"#).ok()
});
static TOML_ARRAY_TOKEN_RE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?P<string>"(?:[^"\\\r\n]|\\.)*"|'[^'\r\n]*')|(?P<comma>,)|(?P<space>\s+)|(?P<other>.)"#,
    )
    .ok()
});
static TOML_BOOL_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(true|false)(?:\s*#.*)?$").ok());

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TomlSection {
    None,
    Server,
    Env,
}

fn read_cbm_toml_string(value: &str) -> Result<String, String> {
    let re = TOML_STRING_RE
        .as_ref()
        .ok_or_else(|| "TOML string regex unavailable".to_string())?;
    let caps = re
        .captures(value)
        .ok_or_else(|| "Unsupported CMM TOML string.".to_string())?;
    let literal = &caps[1];
    if let Some(inner) = literal
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return Ok(inner.to_string());
    }
    serde_json::from_str::<String>(literal).map_err(|_| "Unsupported CMM TOML string.".to_string())
}

fn strip_toml_comments_preserving_strings(value: &str) -> String {
    let Some(re) = TOML_STRING_OR_COMMENT_RE.as_ref() else {
        return value.to_string();
    };
    re.replace_all(value, |caps: &regex::Captures<'_>| {
        if caps.name("comment").is_some() {
            String::new()
        } else {
            caps[0].to_string()
        }
    })
    .into_owned()
}

/// Port of `ConvertFrom-CbmTomlServer` (`hooks/_hooklib.ps1:904`).
pub fn convert_from_cbm_toml_server(text: String) -> Result<Value, String> {
    let header_re = TOML_HEADER_RE
        .as_ref()
        .ok_or_else(|| "TOML header regex unavailable".to_string())?;
    let assign_re = TOML_ASSIGN_RE
        .as_ref()
        .ok_or_else(|| "TOML assignment regex unavailable".to_string())?;
    let inline_env_re = TOML_INLINE_ENV_RE
        .as_ref()
        .ok_or_else(|| "TOML inline env regex unavailable".to_string())?;
    let inline_pair_re = TOML_INLINE_PAIR_RE
        .as_ref()
        .ok_or_else(|| "TOML inline pair regex unavailable".to_string())?;
    let array_tok_re = TOML_ARRAY_TOKEN_RE
        .as_ref()
        .ok_or_else(|| "TOML array token regex unavailable".to_string())?;
    let bool_re = TOML_BOOL_RE
        .as_ref()
        .ok_or_else(|| "TOML bool regex unavailable".to_string())?;

    let mut command = String::new();
    let mut args: Vec<String> = Vec::new();
    let mut env = Map::new();
    let mut enabled: Option<bool> = None;

    let mut section = TomlSection::None;
    let mut found = false;
    let mut seen = HashSet::new();

    let lines: Vec<&str> = text.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    let mut i = 0;
    while i < lines.len() {
        let line = lines[i].trim();
        if line.is_empty() || line.starts_with('#') {
            i += 1;
            continue;
        }
        if line.starts_with('[') {
            section = TomlSection::None;
            if let Some(caps) = header_re.captures(line) {
                section = if caps.name("env").is_some() {
                    TomlSection::Env
                } else {
                    TomlSection::Server
                };
                found = true;
            }
            i += 1;
            continue;
        }
        if section == TomlSection::None {
            i += 1;
            continue;
        }

        let caps = assign_re
            .captures(line)
            .ok_or_else(|| "Malformed CMM TOML assignment.".to_string())?;
        let key = caps[1].trim_matches(['"', '\'']);
        let mut value = caps[2].to_string();
        let identity = format!(
            "{}.{key}",
            match section {
                TomlSection::Env => "env",
                TomlSection::Server => "server",
                TomlSection::None => "",
            }
        );
        if !seen.insert(identity) {
            return Err("Duplicate CMM TOML key.".to_string());
        }

        if section == TomlSection::Env {
            if CBM_ALLOWED_ENV_KEYS.contains(&key) {
                env.insert(
                    key.to_string(),
                    Value::String(read_cbm_toml_string(&value)?),
                );
            }
        } else if key == "command" {
            command = read_cbm_toml_string(&value)?;
        } else if key == "env" {
            let env_caps = inline_env_re
                .captures(&value)
                .ok_or_else(|| "Unsupported CMM inline environment.".to_string())?;
            let mut rest = env_caps["body"].trim();
            while !rest.is_empty() {
                let Some(pair) = inline_pair_re.captures(rest) else {
                    return Err("Malformed CMM inline environment.".to_string());
                };
                let env_key = pair["key"].trim_matches(['"', '\'']);
                if !seen.insert(format!("env.{env_key}")) {
                    return Err("Duplicate CMM environment key.".to_string());
                }
                if CBM_ALLOWED_ENV_KEYS.contains(&env_key) {
                    env.insert(
                        env_key.to_string(),
                        Value::String(read_cbm_toml_string(&pair["value"])?),
                    );
                }
                let consumed = pair.get(0).map(|m| m.end()).unwrap_or(rest.len());
                rest = &rest[consumed..];
                if rest.is_empty() && &pair["separator"] == "," {
                    return Err("Trailing CMM environment comma.".to_string());
                }
            }
        } else if key == "args" {
            if !value.starts_with('[') {
                return Err("CMM args must be a string array.".to_string());
            }
            while !strip_toml_comments_preserving_strings(&value)
                .trim_end()
                .ends_with(']')
            {
                i += 1;
                if i >= lines.len() {
                    return Err("Unclosed CMM argument array.".to_string());
                }
                value.push('\n');
                value.push_str(lines[i]);
            }
            let stripped = strip_toml_comments_preserving_strings(&value);
            let trimmed = stripped.trim();
            if trimmed.len() < 2 || !trimmed.starts_with('[') || !trimmed.ends_with(']') {
                return Err("Malformed CMM argument array.".to_string());
            }
            let inner = &trimmed[1..trimmed.len() - 1];
            let mut expect_value = true;
            let mut parsed_args = Vec::new();
            for tok in array_tok_re.captures_iter(inner) {
                if tok.name("space").is_some() {
                    continue;
                }
                if let Some(m) = tok.name("string")
                    && expect_value
                {
                    parsed_args.push(read_cbm_toml_string(m.as_str())?);
                    expect_value = false;
                } else if tok.name("comma").is_some() && !expect_value {
                    expect_value = true;
                } else {
                    return Err("Malformed CMM argument array.".to_string());
                }
            }
            args = parsed_args;
        } else if key == "enabled" {
            let b_caps = bool_re
                .captures(&value)
                .ok_or_else(|| "CMM enabled must be true or false.".to_string())?;
            enabled = Some(&b_caps[1] == "true");
        }

        i += 1;
    }

    if !found {
        return Ok(Value::Null);
    }

    let mut out = Map::new();
    out.insert("command".to_string(), Value::String(command));
    out.insert(
        "args".to_string(),
        Value::Array(args.into_iter().map(Value::String).collect()),
    );
    out.insert("env".to_string(), Value::Object(env));
    if let Some(flag) = enabled {
        out.insert("enabled".to_string(), Value::Bool(flag));
    }
    Ok(Value::Object(out))
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/cbm_toml.rs"]
mod coverage_cbm_toml;
