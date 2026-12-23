use std::sync::LazyLock;

use regex::Regex;

static TOKEN_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#""([^"]*)"|'([^']*)'|(\S+)|(\r?\n)"#).ok());

const SEPARATOR_TOKENS: &[&str] = &[
    "&&", "||", ";", "|", "&", "\n", ">", ">>", "<", "2>", "2>>", "2>&1", "1>", "1>>", "&>", "&>>",
    ">&", "3>", "*>", "*>&1",
];

/// Quote-aware command tokenizer matching `Split-CommandTokens` (`hooks/_commandtokens.ps1:14`).
pub fn tokenize_command(text: &str) -> Vec<String> {
    let Some(re) = TOKEN_RE.as_ref() else {
        return Vec::new();
    };
    let mut tokens = Vec::new();
    for caps in re.captures_iter(text) {
        if let Some(m) = caps.get(1) {
            tokens.push(m.as_str().to_string());
        } else if let Some(m) = caps.get(2) {
            tokens.push(m.as_str().to_string());
        } else if let Some(m) = caps.get(3) {
            tokens.push(m.as_str().to_string());
        } else {
            tokens.push("\n".to_string());
        }
    }
    tokens
}

/// Port of `Split-CommandTokens` (`hooks/_commandtokens.ps1:14`).
pub fn split_command_tokens(text: String) -> Result<serde_json::Value, String> {
    Ok(serde_json::json!(tokenize_command(&text)))
}

/// Splits command tokens on shell separators and redirections (`hooks/_commandtokens.ps1:48`).
pub fn split_command_segments(tokens: &[String]) -> Vec<Vec<String>> {
    let mut segments = Vec::new();
    let mut current = Vec::new();
    for token in tokens {
        if SEPARATOR_TOKENS.contains(&token.as_str()) {
            if !current.is_empty() {
                segments.push(current);
                current = Vec::new();
            }
            continue;
        }
        current.push(token.clone());
    }
    if !current.is_empty() {
        segments.push(current);
    }
    segments
}

/// Matches `.NET` `String.ToLowerInvariant()` (per-char lowering keeping `'İ'` U+0130 intact and mapping `'Σ'` to `'σ'`).
pub fn dotnet_to_lower_invariant(s: &str) -> String {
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

/// Returns the comparable lowercase program name with directory prefix and Windows launcher extension stripped.
pub fn program_name(token: &str) -> String {
    let replaced = token.replace('/', "\\");
    let leaf = match replaced.rsplit_once('\\') {
        Some((_, right)) => right,
        None => replaced.as_str(),
    };
    let lower = dotnet_to_lower_invariant(leaf);
    for ext in [".exe", ".cmd", ".bat", ".com"] {
        if let Some(stripped) = lower.strip_suffix(ext) {
            return stripped.to_string();
        }
    }
    lower
}

/// Port of `Get-ProgramName` (`hooks/_commandtokens.ps1:66`).
pub fn get_program_name(token: String) -> Result<serde_json::Value, String> {
    Ok(serde_json::Value::String(program_name(&token)))
}
