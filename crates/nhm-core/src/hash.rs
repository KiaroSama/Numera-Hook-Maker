use std::sync::LazyLock;

use regex::Regex;
use sha2::{Digest, Sha256};

static ACRONYM_BOUNDARY_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"([A-Z]+)([A-Z][a-z])").ok());
static CAMEL_BOUNDARY_RE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"([a-z0-9])([A-Z])").ok());

/// Computes the lowercase hexadecimal SHA-256 digest of `input`.
pub fn sha256_hex(input: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(input);
    hex::encode(hasher.finalize())
}

/// Returns the 10-character lowercase SHA-256 hex prefix of UTF-8 `text`.
pub fn short_hash(text: &str) -> String {
    let full = sha256_hex(text.as_bytes());
    full.chars().take(10).collect()
}

/// Port of `Get-ShortHash` (`hooks/_hooklib.ps1:448`).
pub fn get_short_hash(text: String) -> Result<serde_json::Value, String> {
    Ok(serde_json::Value::String(short_hash(&text)))
}

/// Converts PascalCase hook names to hyphenated form while keeping already-hyphenated names intact.
pub fn hook_friendly_name(name: &str) -> String {
    let first = match ACRONYM_BOUNDARY_RE.as_ref() {
        Some(re) => re.replace_all(name, "$1-$2").into_owned(),
        None => name.to_string(),
    };
    match CAMEL_BOUNDARY_RE.as_ref() {
        Some(re) => re.replace_all(&first, "$1-$2").into_owned(),
        None => first,
    }
}

/// Port of `Get-HookFriendlyName` (`hooks/_hooklib.ps1:1328`).
pub fn get_hook_friendly_name(name: String) -> Result<serde_json::Value, String> {
    Ok(serde_json::Value::String(hook_friendly_name(&name)))
}
