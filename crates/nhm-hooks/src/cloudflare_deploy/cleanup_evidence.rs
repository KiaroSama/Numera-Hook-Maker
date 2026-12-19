//! Port of `hooks/Cloudflare-Deploy/_cleanupevidence.ps1`.

use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use chrono::{DateTime, Duration, Utc};
use nhm_core::git_meta::get_repo_state_fingerprint;
use nhm_core::hash::{sha256_hex, short_hash};
use nhm_core::paths::{is_path_inside, normalize_path, test_is_marker_pruned_directory};
use nhm_core::tokens::{program_name, tokenize_command};
use serde_json::Value;

pub const CLEANUP_CATEGORIES: &[&str] = &[
    "clean",
    "review-required",
    "residue-confirmed",
    "partial",
    "unknown",
];
pub const CLEANUP_RELEASE_READY_CATEGORIES: &[&str] = &["clean"];
pub const CLEANUP_RESULT_SCHEMA_VERSION: i64 = 3;
pub const CLEANUP_RESULT_PRODUCER_GENERATION: i64 = 3;

const CLEANUP_RESULT_MAX_AGE_MINUTES: i64 = 120;
const CLEANUP_RESULT_SKEW_SECONDS: i64 = 2;
const CLEANUP_WITNESS_MAX_NAME_LEN: usize = 64;
const CLEANUP_WITNESS_MAX_EXTRA_NAMES: usize = 200;
const CLEANUP_WITNESS_MAX_ENTRIES: usize = 60_000;
const CLEANUP_WITNESS_MAX_SECONDS: u64 = 5;

const CLEANUP_RESULT_REQUIRED_FIELDS: &[&str] = &[
    "schemaVersion",
    "producerGeneration",
    "sessionId",
    "fingerprint",
    "category",
    "scanComplete",
    "partialCauses",
    "candidateCount",
    "reviewCount",
    "residueCount",
    "evidenceFingerprint",
    "timestampUtc",
    "scanStartedUtc",
    "extraCandidateNames",
    "extraReviewNames",
];

const CLEANUP_WITNESS_NAMES: &[&str] = &[
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    ".hypothesis",
    ".nyc_output",
    ".test-tmp",
    ".test-temp",
    "test-tmp",
    "test-temp",
    ".jest-cache",
    ".vitest-cache",
    "__pycache__",
    "coverage",
    "htmlcov",
    "test-results",
    "playwright-report",
    "blob-report",
    "TestResults",
];

const CLEANUP_WITNESS_PRUNE_NAMES: &[&str] = &[
    ".git",
    ".ai",
    ".claude",
    ".codex",
    "node_modules",
    ".venv",
    "venv",
    "env",
    "__pypackages__",
    "vendor",
    "target",
    "dist",
    "build",
    "out",
    ".next",
    ".nuxt",
    ".tox",
    ".svn",
    ".hg",
    "graphify-out",
    "logs",
    ".cache",
    ".ci-runner",
    ".ci-work",
    ".ci-runner-win",
    ".ci-cache",
    ".codebase-memory",
    ".specify",
];

pub fn cleanup_project_key(root: &str) -> String {
    short_hash(&normalize_path(root).to_lowercase())
}

pub fn cleanup_result_path(root: &str, state_dir: &Path) -> PathBuf {
    state_dir.join(format!(
        "TestTempCleanup-result-{}.json",
        cleanup_project_key(root)
    ))
}

fn get_cleanup_witness_names(record: &serde_json::Map<String, Value>) -> Option<Vec<String>> {
    let mut names: Vec<String> = CLEANUP_WITNESS_NAMES
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let mut extra_count = 0usize;
    for field in ["extraCandidateNames", "extraReviewNames"] {
        let Some(Value::Array(arr)) = record.get(field) else {
            continue;
        };
        for item in arr {
            let s = item.as_str().unwrap_or("").trim();
            if s.is_empty() {
                continue;
            }
            if s.len() > CLEANUP_WITNESS_MAX_NAME_LEN
                || s.contains(['\\', '/', '\0', ':', '*', '?', '"', '<', '>', '|'])
            {
                return None;
            }
            extra_count += 1;
            if extra_count > CLEANUP_WITNESS_MAX_EXTRA_NAMES {
                return None;
            }
            if !names.iter().any(|n| n.eq_ignore_ascii_case(s)) {
                names.push(s.to_owned());
            }
        }
    }
    Some(names)
}

fn test_cleanup_witness_match(name: &str, is_dir: bool, names: &[String]) -> bool {
    let set: Vec<&str> = if names.is_empty() {
        CLEANUP_WITNESS_NAMES.to_vec()
    } else {
        names.iter().map(String::as_str).collect()
    };
    if set.iter().any(|n| n.eq_ignore_ascii_case(name)) {
        return true;
    }
    if !is_dir {
        let lower = name.to_ascii_lowercase();
        if lower.ends_with(".pyc")
            || lower.ends_with(".pyo")
            || lower == ".coverage"
            || lower == "coverage.xml"
        {
            return true;
        }
    }
    false
}

fn test_cleanup_evidence_still_current(
    root: &Path,
    recorded_utc: DateTime<Utc>,
    witness_names: &[String],
) -> bool {
    if !root.is_dir() {
        return false;
    }
    let mut queue = VecDeque::new();
    queue.push_back(root.to_path_buf());
    let mut examined = 0usize;
    let started = Instant::now();

    while let Some(dir) = queue.pop_front() {
        if started.elapsed().as_secs() > CLEANUP_WITNESS_MAX_SECONDS {
            return false;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            return false;
        };
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                return false;
            };
            examined += 1;
            if examined > CLEANUP_WITNESS_MAX_ENTRIES {
                return false;
            }
            let path = entry.path();
            let Ok(meta) = fs::symlink_metadata(&path) else {
                return false;
            };
            let is_link = is_reparse_or_symlink_meta(&meta);
            let is_dir = meta.is_dir();
            let name = entry.file_name().to_string_lossy().into_owned();
            if is_dir
                && CLEANUP_WITNESS_PRUNE_NAMES
                    .iter()
                    .any(|p| p.eq_ignore_ascii_case(&name))
            {
                continue;
            }
            if is_dir
                && !is_link
                && let Some(p_str) = path.to_str()
                && test_is_marker_pruned_directory(p_str)
            {
                continue;
            }
            if test_cleanup_witness_match(&name, is_dir, witness_names) {
                let mtime = meta.modified().ok().map(DateTime::<Utc>::from);
                let ctime = meta.created().ok().map(DateTime::<Utc>::from);
                let latest = match (mtime, ctime) {
                    (Some(m), Some(c)) => Some(m.max(c)),
                    (Some(m), None) | (None, Some(m)) => Some(m),
                    (None, None) => None,
                };
                let Some(stamp) = latest else {
                    return false;
                };
                if stamp > recorded_utc {
                    return false;
                }
                continue;
            }
            if is_dir && !is_link {
                queue.push_back(path);
            }
        }
    }
    true
}

pub fn get_cleanup_evidence_verdict(root: &str, session_id: &str, state_dir: &Path) -> String {
    let result_path = cleanup_result_path(root, state_dir);
    let Ok(raw) = fs::read_to_string(&result_path) else {
        return "unknown".to_owned();
    };
    let Ok(Value::Object(record)) = serde_json::from_str::<Value>(&raw) else {
        return "unknown".to_owned();
    };
    for field in CLEANUP_RESULT_REQUIRED_FIELDS {
        if !record.contains_key(*field) {
            return "unknown".to_owned();
        }
    }
    if record.get("schemaVersion").and_then(Value::as_i64) != Some(CLEANUP_RESULT_SCHEMA_VERSION)
        || record.get("producerGeneration").and_then(Value::as_i64)
            != Some(CLEANUP_RESULT_PRODUCER_GENERATION)
    {
        return "unknown".to_owned();
    }
    let recorded_session = record
        .get("sessionId")
        .and_then(Value::as_str)
        .unwrap_or("");
    if recorded_session.trim().is_empty()
        || session_id.trim().is_empty()
        || recorded_session != session_id
    {
        return "unknown".to_owned();
    }
    if record.get("scanComplete").and_then(Value::as_bool) != Some(true) {
        return "unknown".to_owned();
    }
    if record
        .get("partialCauses")
        .and_then(Value::as_array)
        .is_some_and(|a| !a.is_empty())
    {
        return "unknown".to_owned();
    }
    let category = record.get("category").and_then(Value::as_str).unwrap_or("");
    if !CLEANUP_CATEGORIES.contains(&category) {
        return "unknown".to_owned();
    }
    if category == "clean"
        && (record.get("reviewCount").and_then(Value::as_i64) != Some(0)
            || record.get("residueCount").and_then(Value::as_i64) != Some(0))
    {
        return "unknown".to_owned();
    }
    let Some(raw_stamp) = record.get("scanStartedUtc").and_then(Value::as_str) else {
        return "unknown".to_owned();
    };
    let Ok(recorded_utc) = DateTime::parse_from_rfc3339(raw_stamp)
        .map(|dt| dt.with_timezone(&Utc))
        .or_else(|_| {
            chrono::NaiveDateTime::parse_from_str(raw_stamp, "%Y-%m-%dT%H:%M:%S%.f")
                .map(|n| n.and_utc())
        })
    else {
        return "unknown".to_owned();
    };
    let now = Utc::now();
    if recorded_utc > now + Duration::seconds(CLEANUP_RESULT_SKEW_SECONDS)
        || (now - recorded_utc).num_minutes() > CLEANUP_RESULT_MAX_AGE_MINUTES
    {
        return "unknown".to_owned();
    }
    let fp = record
        .get("fingerprint")
        .and_then(Value::as_str)
        .unwrap_or("");
    if fp != get_repo_state_fingerprint(root) {
        return "unknown".to_owned();
    }
    let Some(witness_names) = get_cleanup_witness_names(&record) else {
        return "unknown".to_owned();
    };
    if !test_cleanup_evidence_still_current(Path::new(root), recorded_utc, &witness_names) {
        return "unknown".to_owned();
    }
    category.to_owned()
}

pub fn test_cleanup_installed(root: &str) -> bool {
    let project_key = cleanup_project_key(root);
    let user_profile = std::env::var("USERPROFILE")
        .ok()
        .or_else(|| std::env::var("HOME").ok())
        .unwrap_or_default();

    for (scope, base, expected_pk) in [
        ("project", root, project_key.as_str()),
        ("global", user_profile.as_str(), ""),
    ] {
        if base.trim().is_empty() || !Path::new(base).is_dir() {
            continue;
        }
        let claude_rel = if scope == "project" {
            ".claude/settings.local.json"
        } else {
            ".claude/settings.json"
        };
        if test_cleanup_settings_registration("claude", scope, base, claude_rel, expected_pk) {
            return true;
        }
        if test_cleanup_settings_registration(
            "codex",
            scope,
            base,
            ".codex/hooks.json",
            expected_pk,
        ) {
            return true;
        }
    }
    false
}

fn test_cleanup_settings_registration(
    client: &str,
    scope: &str,
    base: &str,
    reg_rel: &str,
    expected_project_key: &str,
) -> bool {
    let path = Path::new(base).join(reg_rel);
    if !path.is_file() {
        return false;
    }
    let Ok(raw) = fs::read_to_string(&path) else {
        return false;
    };
    let Ok(doc) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    let Some(stop_groups) = doc
        .get("hooks")
        .and_then(|h| h.get("Stop"))
        .and_then(Value::as_array)
    else {
        return false;
    };
    for group in stop_groups {
        let Some(handlers) = group.get("hooks").and_then(Value::as_array) else {
            continue;
        };
        for handler in handlers {
            if handler.get("type").and_then(Value::as_str) != Some("command") {
                continue;
            }
            for field in ["command", "commandWindows", "command_windows"] {
                let Some(cmd) = handler.get(field).and_then(Value::as_str) else {
                    continue;
                };
                if cmd.trim().is_empty() {
                    continue;
                }
                if test_cleanup_managed_command(cmd, client, scope, base, expected_project_key) {
                    return true;
                }
            }
        }
    }
    false
}

fn test_cleanup_managed_command(
    command: &str,
    client: &str,
    scope: &str,
    base: &str,
    expected_project_key: &str,
) -> bool {
    if is_nhm_binary_cleanup_command(command) {
        return true;
    }
    let Some(target) = extract_ps_file_target(command) else {
        return false;
    };
    for runtime_sub in [
        format!(".{client}/hooks/Numera Hook Maker"),
        format!(".{client}/hooks/Hook-Maker"),
    ] {
        let runtime_root = normalize_path(&Path::new(base).join(&runtime_sub).to_string_lossy());
        let resolved_raw = if Path::new(&target).is_absolute() {
            target.clone()
        } else {
            Path::new(base).join(&target).to_string_lossy().into_owned()
        };
        let resolved_target = normalize_path(&resolved_raw);
        if !is_path_inside(&resolved_target, &runtime_root)
            || !Path::new(&resolved_target).is_file()
        {
            continue;
        }
        if test_reparse_escape(Path::new(&resolved_target), Path::new(&runtime_root)) {
            continue;
        }
        let meta_path = Path::new(&runtime_root)
            .join("Test-Temp-Cleanup")
            .join(".hookmaker-runtime.json");
        let Ok(meta_raw) = fs::read_to_string(&meta_path) else {
            continue;
        };
        let Ok(meta) = serde_json::from_str::<Value>(&meta_raw) else {
            continue;
        };
        let get_s = |k: &str| -> String {
            meta.get(k)
                .map(|v| {
                    v.as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| v.to_string())
                })
                .unwrap_or_default()
        };
        if get_s("schemaVersion") != "1"
            || get_s("friendlyName") != "Test-Temp-Cleanup"
            || get_s("client") != client
            || get_s("scope") != scope
            || get_s("projectKey") != expected_project_key
            || get_s("recordId").trim().is_empty()
        {
            continue;
        }
        let reg_name = get_s("registrationName");
        let leaf = Path::new(&runtime_root)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("Hook-Maker");
        if reg_name != format!("{leaf}/Test-Temp-Cleanup") {
            continue;
        }
        let rec_rel = get_s("runtimeScriptRelativePath").trim().replace('\\', "/");
        if rec_rel.is_empty() {
            continue;
        }
        let rec_full = normalize_path(&Path::new(&runtime_root).join(&rec_rel).to_string_lossy());
        if !rec_full.eq_ignore_ascii_case(&resolved_target) {
            continue;
        }
        if test_cleanup_manifest(&meta, Path::new(&runtime_root), &rec_rel) {
            return true;
        }
    }
    false
}

fn is_nhm_binary_cleanup_command(command: &str) -> bool {
    let tokens = tokenize_command(command);
    let Some(first) = tokens.first() else {
        return false;
    };
    let prog = program_name(first);
    let is_nhm = matches!(
        prog.as_str(),
        "numera hook maker"
            | "numera hook maker.exe"
            | "numera-hook-maker"
            | "numera-hook-maker.exe"
            | "hook maker"
            | "hook maker.exe"
            | "hook-maker"
            | "hook-maker.exe"
            | "nhm-cli"
            | "nhm-cli.exe"
    );
    is_nhm
        && tokens
            .get(1)
            .is_some_and(|t| t.eq_ignore_ascii_case("hook"))
        && tokens
            .get(2)
            .is_some_and(|t| t.eq_ignore_ascii_case("test-temp-cleanup"))
}

fn extract_ps_file_target(command: &str) -> Option<String> {
    let lower = command.to_ascii_lowercase();
    let idx = lower.find("-file")?;
    let after = command[idx + 5..].trim_start();
    let rest = after.strip_prefix('"')?;
    let end = rest.find('"')?;
    Some(rest[..end].to_owned())
}

fn test_cleanup_manifest(meta: &Value, runtime_root: &Path, registered_rel: &str) -> bool {
    let Some(entries) = meta.get("runtimeManifest").and_then(Value::as_array) else {
        return false;
    };
    if entries.is_empty() || entries.len() > 64 {
        return false;
    }
    let wanted = registered_rel
        .replace('\\', "/")
        .trim_start_matches('/')
        .to_owned();
    let mut listed = HashSet::new();
    let mut saw_reg = false;
    let norm_root = normalize_path(&runtime_root.to_string_lossy());
    for entry in entries {
        let rel = entry
            .get("path")
            .and_then(Value::as_str)
            .unwrap_or("")
            .replace('\\', "/")
            .trim_start_matches('/')
            .to_owned();
        if rel.is_empty() || !listed.insert(rel.to_ascii_lowercase()) {
            return false;
        }
        let expected = entry
            .get("sha256")
            .and_then(Value::as_str)
            .unwrap_or("")
            .trim();
        if expected.len() != 64 || !expected.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let full = normalize_path(&runtime_root.join(&rel).to_string_lossy());
        if !is_path_inside(&full, &norm_root) || test_reparse_escape(Path::new(&full), runtime_root)
        {
            return false;
        }
        let Ok(bytes) = fs::read(&full) else {
            return false;
        };
        if !sha256_hex(&bytes).eq_ignore_ascii_case(expected) {
            return false;
        }
        if rel.eq_ignore_ascii_case(&wanted) {
            saw_reg = true;
        }
    }
    saw_reg
}

fn test_reparse_escape(path: &Path, root: &Path) -> bool {
    let norm_root = normalize_path(&root.to_string_lossy());
    let mut cur = Some(path.to_path_buf());
    for _ in 0..64 {
        let Some(p) = cur else {
            return true;
        };
        let Ok(meta) = fs::symlink_metadata(&p) else {
            return true;
        };
        if is_reparse_or_symlink_meta(&meta) {
            return true;
        }
        if normalize_path(&p.to_string_lossy()).eq_ignore_ascii_case(&norm_root) {
            return false;
        }
        cur = p.parent().map(Path::to_path_buf);
    }
    true
}

fn is_reparse_or_symlink_meta(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x0400 != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/cf_cleanup_evidence.rs"]
mod coverage_cf_cleanup_evidence;
