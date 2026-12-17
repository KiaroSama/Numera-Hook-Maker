//! Classification, exception registry, and Git path unquoting (`hooks/Utf8-Encoding-Check/_classification.ps1` + `_detection.ps1`).

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;

use encoding_rs::{UTF_8, UTF_16BE, UTF_16LE};
use nhm_core::paths::is_path_inside;
use regex::{Regex, RegexBuilder};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const EXCLUDED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "vendor",
    "vendors",
    "dist",
    "build",
    "out",
    "target",
    "coverage",
    ".cache",
    "cache",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    ".ai",
    "graphify-out",
    ".claude",
    ".codex",
    ".agents",
    "bin",
    "obj",
    ".ci-runner",
    ".tox",
    "site-packages",
];

pub const KNOWN_BINARY_EXTENSIONS: &[&str] = &[
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".avif", ".pdf", ".zip", ".gz",
    ".tgz", ".bz2", ".xz", ".7z", ".rar", ".jar", ".war", ".exe", ".dll", ".so", ".dylib", ".pdb",
    ".lib", ".a", ".o", ".obj", ".bin", ".dat", ".db", ".sqlite", ".sqlite3", ".mdb", ".mp3",
    ".mp4", ".m4a", ".avi", ".mov", ".mkv", ".wav", ".ogg", ".flac", ".woff", ".woff2", ".ttf",
    ".otf", ".eot", ".class", ".pyc", ".pyo", ".pyd", ".wasm", ".node", ".iso", ".dmg", ".msi",
    ".cab", ".nupkg", ".snupkg", ".whl", ".egg", ".parquet", ".xls", ".xlsx", ".doc", ".docx",
    ".ppt", ".pptx", ".swf", ".psd", ".ai0",
];

pub const RECOGNIZED_ENCODINGS: &[&str] = &[
    "utf-16le",
    "utf-16be",
    "windows-1252",
    "iso-8859-1",
    "latin-1",
    "shift_jis",
    "euc-jp",
    "gb18030",
];

pub const PLACEHOLDER_REASONS: &[&str] = &[
    "todo", "tbd", "n/a", "none", "-", "x", "fixme", "because", "reason",
];

pub const HEURISTIC_WINDOW_BYTES: usize = 8192;
pub const VIOLATION_CLASSES: &[&str] = &["invalid", "utf16le", "utf16be"];

/// Validated exception entry from `.utf8-encoding-exceptions.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Utf8Exception {
    pub path: String,
    pub is_glob: bool,
    pub encoding: String,
    pub reason: String,
}

/// Checks whether a relative slash-delimited path enters an excluded directory.
pub fn test_path_excluded(relative_path: &str) -> bool {
    relative_path
        .split('/')
        .any(|seg| EXCLUDED_DIRS.contains(&seg.to_ascii_lowercase().as_str()))
}

/// Narrow complete-object binary opacity heuristic (`HookMakerUtf8.BinaryEvidence.IsOpaque`).
pub fn binary_evidence_is_opaque(bytes: &[u8], complete: bool) -> bool {
    let count = bytes.len();
    if !complete || !(64..=HEURISTIC_WINDOW_BYTES).contains(&count) {
        return false;
    }
    if (bytes[0] == 255 && bytes[1] == 254)
        || (bytes[0] == 254 && bytes[1] == 255)
        || (bytes[0] == 239 && bytes[1] == 187 && bytes[2] == 191)
    {
        return false;
    }
    let mut controls = 0usize;
    let mut high = 0usize;
    for &b in bytes {
        if b < 32 && b != 9 && b != 10 && b != 13 {
            controls += 1;
        }
        if b >= 128 {
            high += 1;
        }
    }
    if controls < 8 || controls * 16 < count || high * 4 < count {
        return false;
    }
    if UTF_8
        .decode_without_bom_handling_and_without_replacement(bytes)
        .is_some()
    {
        return false;
    }
    if count.is_multiple_of(2)
        && (UTF_16LE
            .decode_without_bom_handling_and_without_replacement(bytes)
            .is_some()
            || UTF_16BE
                .decode_without_bom_handling_and_without_replacement(bytes)
                .is_some())
    {
        return false;
    }
    true
}

/// Strict raw-byte UTF-8 classification (`Get-Utf8Classification`).
pub fn get_utf8_classification(bytes: &[u8], truncated: bool) -> &'static str {
    let len = bytes.len();
    if len == 0 {
        return "utf8";
    }
    if len >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE {
        return "utf16le";
    }
    if len >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF {
        return "utf16be";
    }
    let has_bom = len >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF;
    if !truncated
        && !has_bom
        && (64..=HEURISTIC_WINDOW_BYTES).contains(&len)
        && UTF_8
            .decode_without_bom_handling_and_without_replacement(bytes)
            .is_none()
        && binary_evidence_is_opaque(bytes, true)
    {
        return "binary";
    }

    let window = len.min(HEURISTIC_WINDOW_BYTES);
    let mut even_zeros = 0usize;
    let mut odd_zeros = 0usize;
    for (i, &b) in bytes[..window].iter().enumerate() {
        if b == 0 {
            if i % 2 == 0 {
                even_zeros += 1;
            } else {
                odd_zeros += 1;
            }
        }
    }
    if (even_zeros + odd_zeros) > 0 && (even_zeros + odd_zeros) * 16 >= window {
        if odd_zeros >= 2 && odd_zeros >= 3 * even_zeros {
            return "utf16le";
        }
        if even_zeros >= 2 && even_zeros >= 3 * odd_zeros {
            return "utf16be";
        }
        return "binary";
    }
    if truncated {
        return "oversized";
    }
    let payload_offset = if has_bom { 3 } else { 0 };
    if UTF_8
        .decode_without_bom_handling_and_without_replacement(&bytes[payload_offset..])
        .is_some()
    {
        if has_bom { "utf8bom" } else { "utf8" }
    } else {
        "invalid"
    }
}

/// Extension downgrade only for ambiguous `invalid`/`oversized` verdicts (`Resolve-ClassWithExtension`).
pub fn resolve_class_with_extension(relative_path: &str, raw_class: &str) -> String {
    if (raw_class == "invalid" || raw_class == "oversized")
        && let Some(ext) = Path::new(relative_path).extension()
    {
        let dotted = format!(".{}", ext.to_string_lossy().to_ascii_lowercase());
        if KNOWN_BINARY_EXTENSIONS.contains(&dotted.as_str()) {
            return "binary".to_owned();
        }
    }
    raw_class.to_owned()
}

/// Port of `Get-ClassLabel` (`hooks/Utf8-Encoding-Check/_classification.ps1:93`).
pub fn get_class_label(class: &str) -> &str {
    match class {
        "invalid" => "an invalid UTF-8 byte sequence",
        "utf16le" => "UTF-16 LE text (not UTF-8)",
        "utf16be" => "UTF-16 BE text (not UTF-8)",
        other => other,
    }
}

/// Port of `ConvertFrom-GitQuotedPath` (`hooks/Utf8-Encoding-Check/_detection.ps1:46`).
pub fn convert_from_git_quoted_path(path: &str) -> Result<String, String> {
    if !path.starts_with('"') {
        return Ok(path.to_owned());
    }
    if path.len() < 2 || !path.ends_with('"') {
        return Err("Malformed Git quoted path".to_owned());
    }
    let inner = &path[1..path.len() - 1];
    let chars: Vec<char> = inner.chars().collect();
    let mut bytes: Vec<u8> = Vec::with_capacity(inner.len());
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == '"' {
            return Err("Malformed Git quoted path".to_owned());
        }
        if c != '\\' {
            let mut buf = [0u8; 4];
            bytes.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            i += 1;
            continue;
        }
        i += 1;
        if i >= chars.len() {
            return Err("Truncated Git path escape".to_owned());
        }
        let esc = match chars[i] {
            'a' => Some(7u8),
            'b' => Some(8u8),
            'f' => Some(12u8),
            'n' => Some(10u8),
            'r' => Some(13u8),
            't' => Some(9u8),
            'v' => Some(11u8),
            '\\' => Some(92u8),
            '"' => Some(34u8),
            _ => None,
        };
        if let Some(b) = esc {
            bytes.push(b);
            i += 1;
            continue;
        }
        if i + 2 >= chars.len() {
            return Err("Invalid Git path octal escape".to_owned());
        }
        let (d0, d1, d2) = (chars[i], chars[i + 1], chars[i + 2]);
        if !('0'..='3').contains(&d0) || !('0'..='7').contains(&d1) || !('0'..='7').contains(&d2) {
            return Err("Invalid Git path octal escape".to_owned());
        }
        let val = ((d0 as u8 - b'0') << 6) | ((d1 as u8 - b'0') << 3) | (d2 as u8 - b'0');
        bytes.push(val);
        i += 3;
    }
    let decoded = UTF_8
        .decode_without_bom_handling_and_without_replacement(&bytes)
        .ok_or_else(|| "Invalid UTF-8 in Git quoted path".to_owned())?;
    if decoded.contains('\0') {
        return Err("NUL is not a Git path".to_owned());
    }
    Ok(decoded.into_owned())
}

fn read_file_bytes_bounded(path: &Path, max_full_bytes: u64) -> Option<(Vec<u8>, bool)> {
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let truncated = len > max_full_bytes;
    let to_read = if truncated {
        (HEURISTIC_WINDOW_BYTES as u64).min(len)
    } else {
        len
    } as usize;
    let mut buf = vec![0u8; to_read];
    file.read_exact(&mut buf).ok()?;
    Some((buf, truncated))
}

/// Loads and strictly validates `.utf8-encoding-exceptions.json`.
pub fn get_utf8_exceptions(
    project_root: &str,
    exception_file_setting: &str,
    max_file_bytes: u64,
    warnings: &mut Vec<String>,
) -> Vec<Utf8Exception> {
    let mut valid = Vec::new();
    let rel = exception_file_setting.replace('\\', "/");
    let has_parent_ref = rel.split('/').any(|s| s == "..");
    if Path::new(exception_file_setting).is_absolute()
        || exception_file_setting.starts_with('/')
        || has_parent_ref
    {
        warnings.push("UTF8_EXCEPTION_FILE not relative, rejected.".to_owned());
        return valid;
    }
    let candidate = Path::new(project_root).join(exception_file_setting);
    let candidate_str = candidate.to_string_lossy();
    if !is_path_inside(&candidate_str, project_root) {
        warnings.push("UTF8_EXCEPTION_FILE outside root.".to_owned());
        return valid;
    }
    if !candidate.is_file() {
        return valid;
    }
    let cap = max_file_bytes.min(1_048_576);
    let Some((bytes, truncated)) = read_file_bytes_bounded(&candidate, cap) else {
        warnings.push(format!("exceptions {exception_file_setting} unreadable."));
        return valid;
    };
    if truncated {
        warnings.push(format!("exceptions {exception_file_setting} unreadable."));
        return valid;
    }
    let reg_class = get_utf8_classification(&bytes, false);
    if reg_class != "utf8" && reg_class != "utf8bom" {
        warnings.push(format!(
            "exceptions {exception_file_setting} invalid UTF-8 ({reg_class})."
        ));
        return valid;
    }
    let payload_offset = if reg_class == "utf8bom" { 3 } else { 0 };
    let Ok(text) = std::str::from_utf8(&bytes[payload_offset..]) else {
        warnings.push(format!(
            "exceptions {exception_file_setting} invalid UTF-8."
        ));
        return valid;
    };
    let Ok(doc) = serde_json::from_str::<Value>(text) else {
        warnings.push(format!("exceptions {exception_file_setting} invalid JSON."));
        return valid;
    };
    let version_ok = match doc.get("version") {
        Some(Value::Number(n)) => n.as_i64() == Some(1),
        Some(Value::String(s)) => s == "1",
        _ => false,
    };
    if !version_ok {
        warnings.push(format!("exceptions {exception_file_setting} version!=1."));
        return valid;
    }
    let Some(entries) = doc.get("exceptions").and_then(Value::as_array) else {
        return valid;
    };

    let drive_re = Regex::new(r"^[A-Za-z]:").ok();
    for (idx, entry) in entries.iter().enumerate() {
        if entry.is_null() {
            continue;
        }
        let path = entry
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .replace('\\', "/");
        let encoding = entry
            .get("encoding")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let reason = entry
            .get("reason")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim()
            .to_owned();

        let star_count = path.chars().filter(|&c| c == '*').count();
        let literal_count = path.chars().filter(|&c| c != '*' && c != '/').count();
        let has_dotdot = path.split('/').any(|s| s == "..");
        let is_rooted = Path::new(&path).is_absolute()
            || path.starts_with('/')
            || drive_re.as_ref().is_some_and(|re| re.is_match(&path));

        let reject = if path.is_empty() {
            "empty path".to_owned()
        } else if is_rooted {
            "must be relative".to_owned()
        } else if has_dotdot {
            "\"..\" escapes root".to_owned()
        } else if path.contains("**") {
            "no \"**\"".to_owned()
        } else if path.contains(['?', '[', ']']) {
            "use \"*\" only".to_owned()
        } else if star_count > 1 {
            "multiple \"*\"".to_owned()
        } else if literal_count < 3 {
            "<3 literals".to_owned()
        } else if !RECOGNIZED_ENCODINGS.contains(&encoding.as_str()) {
            format!("bad encoding \"{encoding}\"")
        } else if reason.encode_utf16().count() < 5
            || PLACEHOLDER_REASONS.contains(&reason.to_ascii_lowercase().as_str())
        {
            "missing reason".to_owned()
        } else if !path.contains('*') {
            let entry_full = Path::new(project_root).join(&path);
            let entry_str = entry_full.to_string_lossy();
            if !is_path_inside(&entry_str, project_root) {
                "outside root".to_owned()
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        if !reject.is_empty() {
            warnings.push(format!("entry {} ({path}) rejected: {reject}.", idx + 1));
            continue;
        }
        valid.push(Utf8Exception {
            is_glob: path.contains('*'),
            path,
            encoding,
            reason,
        });
    }
    valid
}

/// PowerShell `-like` wildcard matching (case-insensitive).
pub fn ps_like_match(text: &str, pattern: &str) -> bool {
    let mut regex_pat = String::from("^");
    for ch in pattern.chars() {
        match ch {
            '*' => regex_pat.push_str(".*"),
            '?' => regex_pat.push('.'),
            other => regex_pat.push_str(&regex::escape(&other.to_string())),
        }
    }
    regex_pat.push('$');
    RegexBuilder::new(&regex_pat)
        .case_insensitive(true)
        .dot_matches_new_line(true)
        .build()
        .is_ok_and(|re| re.is_match(text))
}

/// Checks whether `relative_path` matches any validated exception.
pub fn test_exception_match_typed(exceptions: &[Utf8Exception], relative_path: &str) -> bool {
    for entry in exceptions {
        if entry.is_glob {
            if ps_like_match(relative_path, &entry.path) {
                return true;
            }
        } else if relative_path.eq_ignore_ascii_case(&entry.path) {
            return true;
        }
    }
    false
}

/// Ensures any stale `fs` import warning is avoided when tests only exercise pure functions.
pub fn ensure_parent_dir(path: &Path) -> bool {
    path.parent().is_none_or(|p| fs::create_dir_all(p).is_ok())
}
