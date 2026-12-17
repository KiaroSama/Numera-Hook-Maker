//! Secret / PublicConfig / Unknown classification (`hooks/Secrets-Check/_classify.ps1`).

use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;

use regex::{Regex, RegexBuilder};
use serde_json::{Map, Value, json};

/// Documented numeric/boolean Hook Maker config keys treated as public config by default.
pub const BUILTIN_PUBLIC_CONFIG_KEYS: &[&str] = &[
    "AUTO_APPEND",
    "COOLDOWN_MINUTES",
    "ENABLE_SUBAGENT_STOP",
    "EXTERNAL_BLOCKER_RECHECK_MINUTES",
    "EXTERNAL_BLOCKER_TTL_MINUTES",
    "FAILURE_COOLDOWN_MINUTES",
    "LINE_THRESHOLD",
    "MAX_CHANGED_FILES",
    "MAX_CHARS",
    "MAX_DIRECTORIES",
    "MAX_DOC_FILES",
    "MAX_FILES",
    "MAX_FINDINGS",
    "MAX_SCAN_DEPTH",
    "MAX_SCAN_ENTRIES",
    "MAX_SCAN_SECONDS",
    "MIN_SECRET_LENGTH",
    "PENDING_COOLDOWN_MINUTES",
    "PR_LIMIT",
    "REQUIRE_ACKNOWLEDGEMENT",
    "TEST_COMPLETION_ADVISORY_ONLY",
    "TEST_COMPLETION_ALWAYS_REQUIRE_NOTE",
    "TEST_COMPLETION_COORDINATION_WAIT_SECONDS",
    "TEST_COMPLETION_EVIDENCE_MINUTES",
    "TEST_GUARD_ADVISORY_ONLY",
    "TEST_GUARD_HEARTBEAT_SECONDS",
    "TEST_GUARD_IDLE_TIMEOUT_SECONDS",
    "TEST_GUARD_MAX_BLIND_SLEEP_SECONDS",
    "TEST_GUARD_MAX_MEMORY_MB",
    "TEST_GUARD_WALL_TIMEOUT_SECONDS",
    "TEST_PLAN_ALWAYS_REPORT",
    "TEST_PLAN_COOLDOWN_MINUTES",
    "TEST_PLAN_MAX_DIRS",
    "TEST_PLAN_MAX_FILES",
    "TEST_PLAN_MAX_FILE_KB",
    "TEST_PLAN_MAX_FINDINGS",
    "TEST_PLAN_MAX_SCAN_SECONDS",
    "UNUSED_SCAN_COOLDOWN_MINUTES",
    "UTF8_ADVISORY_ONLY",
    "UTF8_MAX_DIRECTORIES",
    "UTF8_MAX_FILES",
    "UTF8_MAX_FILE_KB",
    "UTF8_MAX_FINDINGS",
    "UTF8_MAX_SCAN_SECONDS",
];

pub const PUBLIC_KEY_PREFIXES: &[&str] = &["NEXT_PUBLIC_", "PUBLIC_", "VITE_", "REACT_APP_"];
pub const PUBLIC_KEY_SUFFIXES: &[&str] = &[
    "_URL",
    "_ORIGIN",
    "_HOST",
    "_HOSTNAME",
    "_PORT",
    "_REGION",
    "_BUCKET",
    "_BUCKET_NAME",
    "_ENV",
    "_ENVIRONMENT",
    "_PUBLIC_ID",
    "_PROJECT_ID",
    "_APP_ID",
    "_SITE_ID",
    "_WORKER_NAME",
    "_SERVICE_NAME",
];
pub const PUBLIC_KEY_CONTAINS: &[&str] = &["FEATURE"];

const CREDENTIAL_STANDALONE_TOKENS: &[&str] = &[
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "CREDENTIALS",
];
const CREDENTIAL_AUTH_PAIRED_TOKENS: &[&str] = &[
    "TOKEN",
    "SECRET",
    "PASSWORD",
    "PASSWD",
    "CREDENTIAL",
    "CREDENTIALS",
    "KEY",
];

/// Classification verdict for a `.env*` key/value pair.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Classification {
    Secret,
    PublicConfig,
    Unknown,
}

impl Classification {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Secret => "Secret",
            Self::PublicConfig => "PublicConfig",
            Self::Unknown => "Unknown",
        }
    }
}

/// Discovered `.env*` entry for registry cleanup and reporting.
#[derive(Debug, Clone)]
pub struct DiscoveredEntry {
    pub value: String,
    pub source: String,
    pub source_path: String,
    pub classification: Classification,
}

/// Matches `.NET` `String.ToUpperInvariant()` per-char mapping.
pub fn dotnet_to_upper_invariant(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        if matches!(ch, '\u{00DF}' | '\u{0131}' | '\u{0130}' | '\u{212A}') {
            out.push(ch);
            continue;
        }
        let mut iter = ch.to_uppercase();
        if let Some(first) = iter.next() {
            if iter.next().is_none() {
                out.push(first);
            } else {
                out.push(ch);
            }
        }
    }
    out
}

fn ci_regex(pattern: &str) -> Option<Regex> {
    RegexBuilder::new(pattern)
        .case_insensitive(true)
        .build()
        .ok()
}

static STRONG_PATTERNS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    [
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----",
        r"^Bearer\s+\S+",
        r"^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$",
        r"^(sk|pk|rk)_(live|test)_[A-Za-z0-9]{10,}$",
        r"^gh[pousr]_[A-Za-z0-9]{20,}$",
        r"^github_pat_[A-Za-z0-9_]{20,}$",
        r"^xox[baprs]-[A-Za-z0-9-]{10,}$",
        r"^AKIA[0-9A-Z]{16}$",
        r"^AIza[0-9A-Za-z_-]{35}$",
        r"^[A-Za-z][A-Za-z0-9+.-]*://[^/@\s]+:[^/@\s]+@",
        r"[?&](token|access_token|api_key|apikey|password|secret)=[^&\s]+",
    ]
    .iter()
    .filter_map(|p| ci_regex(p))
    .collect()
});

static RE_EMAIL: LazyLock<Option<Regex>> =
    LazyLock::new(|| ci_regex(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$"));
static RE_SCHEME: LazyLock<Option<Regex>> =
    LazyLock::new(|| ci_regex(r"^[A-Za-z][A-Za-z0-9+.-]*://"));
static RE_KEY_SPLIT: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"[_\-.]").ok());
static RE_COMPOUND_KEY: LazyLock<Option<Regex>> = LazyLock::new(|| {
    ci_regex(
        r"(^|_)(?:PRIVATE_KEY|CLIENT_SECRET|API_KEY|ACCESS_KEY|SIGNING_KEY|WEBHOOK_SECRET|SESSION_KEY|ENCRYPTION_KEY)($|_)",
    )
});
static RE_BOOL: LazyLock<Option<Regex>> = LazyLock::new(|| ci_regex(r"^(?:true|false)$"));
static RE_PORT: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^[0-9]{1,5}$").ok());
static RE_ENV_NAME: LazyLock<Option<Regex>> =
    LazyLock::new(|| ci_regex(r"^(?:development|dev|test|staging|preview|production|prod)$"));
static RE_IPV4: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^([0-9]{1,3}\.){3}[0-9]{1,3}$").ok());
static RE_HTTP: LazyLock<Option<Regex>> = LazyLock::new(|| ci_regex(r"^https?://"));
static RE_DOMAIN: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$").ok()
});
static RE_SHORT_ALPHA: LazyLock<Option<Regex>> = LazyLock::new(|| ci_regex(r"^[a-z]{2,6}$"));
static RE_BOUNDED_PUBLIC: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]$").ok());

/// Port of `Get-KeyOverrideList` (`hooks/Secrets-Check/_classify.ps1:22`).
pub fn get_key_override_list(raw: &str) -> Vec<String> {
    if raw.trim().is_empty() {
        return Vec::new();
    }
    raw.split(',')
        .map(|tok| dotnet_to_upper_invariant(tok.trim()))
        .filter(|t| !t.is_empty() && t != "*")
        .collect()
}

/// Port of `Test-KeyMatchesOverride` (`hooks/Secrets-Check/_classify.ps1:36`).
pub fn test_key_matches_override(upper_key: &str, overrides: &[String]) -> bool {
    for entry in overrides {
        if let Some(prefix) = entry.strip_suffix('*') {
            if upper_key.starts_with(prefix) {
                return true;
            }
        } else if upper_key == entry {
            return true;
        }
    }
    false
}

/// Port of `Get-SecretValueText` (`hooks/Secrets-Check/_classify.ps1:127`).
pub fn get_secret_value_text(value: &str) -> String {
    let text = value.trim();
    let bytes = text.as_bytes();
    if bytes.len() >= 2 && bytes[0] == bytes[bytes.len() - 1] && matches!(bytes[0], b'"' | b'\'') {
        return text[1..text.len() - 1].to_owned();
    }
    value.to_owned()
}

/// Port of `Test-CredentialLikeValue` (`hooks/Secrets-Check/_classify.ps1:141`).
pub fn test_credential_like_value(value: &str, strong_only: bool) -> bool {
    let v = get_secret_value_text(value);
    if v.trim().is_empty() {
        return false;
    }
    if STRONG_PATTERNS.iter().any(|re| re.is_match(&v)) {
        return true;
    }
    if strong_only {
        return false;
    }
    if RE_EMAIL.as_ref().is_some_and(|re| re.is_match(&v)) {
        return false;
    }
    let has_ws = v.chars().any(char::is_whitespace);
    let utf16_len = v.encode_utf16().count();
    let has_scheme = RE_SCHEME.as_ref().is_some_and(|re| re.is_match(&v));
    let has_upper = v.chars().any(|c| c.is_ascii_uppercase());
    let has_lower = v.chars().any(|c| c.is_ascii_lowercase());
    let has_digit = v.chars().any(|c| c.is_ascii_digit());
    !has_ws && utf16_len >= 24 && !has_scheme && has_upper && has_lower && has_digit
}

/// Port of `Test-CredentialLikeKey` (`hooks/Secrets-Check/_classify.ps1:173`).
pub fn test_credential_like_key(upper_key: &str) -> bool {
    let token_set: HashSet<&str> = match RE_KEY_SPLIT.as_ref() {
        Some(re) => re.split(upper_key).filter(|s| !s.is_empty()).collect(),
        None => upper_key
            .split(['_', '-', '.'])
            .filter(|s| !s.is_empty())
            .collect(),
    };

    if CREDENTIAL_STANDALONE_TOKENS
        .iter()
        .any(|w| token_set.contains(w))
    {
        return true;
    }
    if (token_set.contains("AUTH") || token_set.contains("OAUTH"))
        && CREDENTIAL_AUTH_PAIRED_TOKENS
            .iter()
            .any(|w| token_set.contains(w))
    {
        return true;
    }
    RE_COMPOUND_KEY
        .as_ref()
        .is_some_and(|re| re.is_match(upper_key))
}

/// Port of `Test-PublicConfigValue` (`hooks/Secrets-Check/_classify.ps1:203`).
pub fn test_public_config_value(value: &str) -> bool {
    if value.trim().is_empty() || value.chars().any(char::is_whitespace) {
        return false;
    }
    if test_credential_like_value(value, false) {
        return false;
    }
    if RE_BOOL.as_ref().is_some_and(|re| re.is_match(value)) {
        return true;
    }
    if RE_PORT.as_ref().is_some_and(|re| re.is_match(value))
        && let Ok(port) = value.parse::<i32>()
        && (1..=65535).contains(&port)
    {
        return true;
    }
    if RE_ENV_NAME.as_ref().is_some_and(|re| re.is_match(value)) {
        return true;
    }
    if RE_IPV4.as_ref().is_some_and(|re| re.is_match(value)) {
        return true;
    }
    if RE_HTTP.as_ref().is_some_and(|re| re.is_match(value)) {
        return true;
    }
    let utf16_len = value.encode_utf16().count();
    if utf16_len <= 253 && RE_DOMAIN.as_ref().is_some_and(|re| re.is_match(value)) {
        return true;
    }
    if RE_SHORT_ALPHA.as_ref().is_some_and(|re| re.is_match(value)) {
        return true;
    }
    if (3..=63).contains(&utf16_len)
        && RE_BOUNDED_PUBLIC
            .as_ref()
            .is_some_and(|re| re.is_match(value))
        && (value.contains(['-', '.', '_']) || value.chars().any(|c| c.is_ascii_digit()))
    {
        return true;
    }
    false
}

/// Port of `Get-KeyValueClassification` (`hooks/Secrets-Check/_classify.ps1:261`).
pub fn get_key_value_classification(
    key: &str,
    value: &str,
    secret_overrides: &[String],
    public_overrides: &[String],
) -> Classification {
    let upper_key = dotnet_to_upper_invariant(key);
    if test_key_matches_override(&upper_key, secret_overrides) {
        return Classification::Secret;
    }
    if test_credential_like_value(value, true) {
        return Classification::Secret;
    }
    if test_credential_like_key(&upper_key) {
        return Classification::Secret;
    }
    if test_key_matches_override(&upper_key, public_overrides) {
        return Classification::PublicConfig;
    }
    if test_credential_like_value(value, false) {
        return Classification::Secret;
    }
    let is_public_shape = PUBLIC_KEY_PREFIXES.iter().any(|p| upper_key.starts_with(p))
        || PUBLIC_KEY_SUFFIXES.iter().any(|s| upper_key.ends_with(s))
        || PUBLIC_KEY_CONTAINS.iter().any(|c| upper_key.contains(c));
    if is_public_shape && test_public_config_value(value) {
        return Classification::PublicConfig;
    }
    Classification::Unknown
}

fn split_markdown_headings(content: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let bytes = content.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let at_line_start = i == 0 || bytes[i - 1] == b'\n';
        if at_line_start && content[i..].starts_with("## ") {
            parts.push(&content[start..i]);
            start = i;
        }
        i += 1;
    }
    parts.push(&content[start..]);
    parts
}

/// Port of `Remove-StalePublicConfigEntries` (`hooks/Secrets-Check/_classify.ps1:284`).
pub fn remove_stale_public_config_entries_map(
    content: &str,
    discovered: &BTreeMap<String, DiscoveredEntry>,
    secret_overrides: &[String],
    public_overrides: &[String],
) -> (String, Vec<String>) {
    let has_marker =
        ci_regex(r"\(auto-added by Secrets-Check\)").is_some_and(|re| re.is_match(content));
    if !has_marker {
        return (content.to_owned(), Vec::new());
    }
    let Ok(key_re) = Regex::new(r"(?m)^## (\S+)") else {
        return (content.to_owned(), Vec::new());
    };
    let mut removed = Vec::new();
    let mut kept = Vec::new();

    for part in split_markdown_headings(content) {
        if let Some(caps) = key_re.captures(part) {
            let block_key = &caps[1];
            if let Some(entry) = discovered.get(block_key)
                && entry.classification == Classification::PublicConfig
            {
                let pat = format!(
                    r"\A## {}\r?\n- Purpose: TODO - describe what this secret is used for\r?\n- Used by: \(auto-detected from {}; update if used elsewhere\)\r?\n- Source: {}\r?\n- Created: \d{{4}}-\d{{2}}-\d{{2}} \(auto-added by Secrets-Check\)\r?\n- Value: (?P<value>[^\r\n]+)\r?\n(?:\r?\n)*\z",
                    regex::escape(block_key),
                    regex::escape(&entry.source),
                    regex::escape(&entry.source_path),
                );
                if let Ok(re) = Regex::new(&pat)
                    && let Some(m) = re.captures(part)
                    && let Some(val_m) = m.name("value")
                    && val_m.as_str() == entry.value
                    && get_key_value_classification(
                        block_key,
                        val_m.as_str(),
                        secret_overrides,
                        public_overrides,
                    ) == Classification::PublicConfig
                {
                    removed.push(block_key.to_owned());
                    continue;
                }
            }
        }
        kept.push(part);
    }
    if removed.is_empty() {
        return (content.to_owned(), Vec::new());
    }
    (kept.concat(), removed)
}

/// FFI-compatible wrapper for `Remove-StalePublicConfigEntries` matching `cases.jsonl`.
pub fn remove_stale_public_config_json(content: &str, discovered: Option<&Value>) -> Value {
    let mut map = BTreeMap::new();
    if let Some(Value::Object(obj)) = discovered {
        let public_defaults: Vec<String> = BUILTIN_PUBLIC_CONFIG_KEYS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        for (k, v) in obj {
            let field_str = |name: &str| -> String {
                v.get(name)
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_owned()
            };
            let class_str = field_str("Classification");
            let classification = match class_str.as_str() {
                "Secret" => Classification::Secret,
                "PublicConfig" => Classification::PublicConfig,
                _ => Classification::Unknown,
            };
            map.insert(
                k.clone(),
                DiscoveredEntry {
                    value: field_str("Value"),
                    source: field_str("Source"),
                    source_path: field_str("SourcePath"),
                    classification,
                },
            );
        }
        let (out_content, removed) =
            remove_stale_public_config_entries_map(content, &map, &[], &public_defaults);
        return json!({ "Content": out_content, "Removed": removed });
    }
    let mut obj = Map::new();
    obj.insert("Content".to_owned(), Value::String(content.to_owned()));
    obj.insert("Removed".to_owned(), Value::Array(Vec::new()));
    Value::Object(obj)
}
