//! Directory walk, `.env` configuration loading, state persistence, and git pre-push evaluation.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, UNIX_EPOCH};

use chrono::Utc;
use nhm_core::budget::HookDeadline;
use nhm_core::paths::test_is_marker_pruned_directory;
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use serde_json::json;

use super::classification::{
    EXCLUDED_DIRS, Utf8Exception, VIOLATION_CLASSES, convert_from_git_quoted_path, get_class_label,
    get_utf8_exceptions, resolve_class_with_extension, test_exception_match_typed,
};
use super::stream::{get_utf8_file_classification, read_git_blobs_batch};

pub(super) const HOOK_NAME: &str = "Utf8-Encoding-Check";
pub(super) const DOTNET_UNIX_EPOCH_TICKS: i64 = 621_355_968_000_000_000;
pub(super) const TICKS_PER_SECOND: i64 = 10_000_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct BaselineEntry {
    pub(super) p: String,
    pub(super) s: i64,
    pub(super) t: String,
    pub(super) c: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct BaselineDoc {
    #[serde(rename = "createdUtcTicks")]
    pub(super) created_utc_ticks: String,
    pub(super) head: String,
    pub(super) partial: bool,
    pub(super) files: Vec<BaselineEntry>,
}

pub(super) struct WalkResult {
    pub(super) entries: Vec<BaselineEntry>,
    pub(super) partial: bool,
    pub(super) partial_cause: String,
}

pub(super) struct Utf8Config {
    pub(super) max_files: usize,
    pub(super) max_file_bytes: u64,
    pub(super) max_dirs: usize,
    pub(super) max_seconds: u64,
    pub(super) max_findings: usize,
    pub(super) advisory_only: bool,
    pub(super) exception_file: String,
    pub(super) warnings: Vec<String>,
}

pub(super) fn hookmaker_state_dir() -> Option<PathBuf> {
    std::env::var("LOCALAPPDATA")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(dirs::data_local_dir)
        .map(|b| b.join("HookMaker").join("state"))
}

pub(super) fn load_config() -> (Utf8Config, Instant) {
    let mut env_dir = None;
    let mut candidates = Vec::new();
    if let Ok(root) = std::env::var("HOOKMAKER_ROOT")
        && !root.trim().is_empty()
    {
        candidates.push(PathBuf::from(root).join("hooks").join(HOOK_NAME));
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        candidates.push(dir.join("hooks").join(HOOK_NAME));
        if let Some(parent) = dir.parent() {
            candidates.push(parent.join("hooks").join(HOOK_NAME));
        }
    }
    let mut raw_map = HashMap::new();
    for dir in candidates {
        let env_path = dir.join(".env");
        if env_path.is_file() {
            env_dir = Some(dir);
            if let Ok(raw) = fs::read_to_string(&env_path) {
                for line in raw.lines() {
                    let trimmed = line.trim();
                    if trimmed.is_empty() || trimmed.starts_with('#') {
                        continue;
                    }
                    if let Some((k, v)) = trimmed.split_once('=') {
                        raw_map.insert(k.trim().to_owned(), v.trim().to_owned());
                    }
                }
            }
            break;
        }
    }

    let deadline = match env_dir {
        Some(dir) => HookDeadline::from_runtime(&dir),
        None => HookDeadline::uninitialized(),
    };
    let hook_deadline = Instant::now() + deadline.remaining_duration();

    let mut warnings = Vec::new();
    let mut read_int = |key: &str, default: i64, min: i64, max: i64| -> i64 {
        let Some(raw) = raw_map.get(key) else {
            return default;
        };
        if let Ok(val) = raw.trim().parse::<i64>()
            && (min..=max).contains(&val)
        {
            return val;
        }
        if !raw.trim().is_empty() {
            warnings.push(format!(
                "{key} is not an integer in {min}..{max}; default {default}."
            ));
        }
        default
    };

    let max_files = read_int("UTF8_MAX_FILES", 400, 1, 100_000) as usize;
    let max_file_bytes = 1024 * read_int("UTF8_MAX_FILE_KB", 65536, 1, 1_048_576) as u64;
    let max_dirs = read_int("UTF8_MAX_DIRECTORIES", 4000, 1, 1_000_000) as usize;
    let max_seconds = read_int("UTF8_MAX_SCAN_SECONDS", 10, 1, 3600) as u64;
    let max_findings = read_int("UTF8_MAX_FINDINGS", 8, 1, 1000) as usize;

    let mut advisory_only = false;
    if let Some(raw) = raw_map.get("UTF8_ADVISORY_ONLY") {
        let trimmed = raw.trim();
        if RegexBuilder::new(r"^(true|1|yes)$")
            .case_insensitive(true)
            .build()
            .is_ok_and(|re| re.is_match(trimmed))
        {
            advisory_only = true;
        } else if !trimmed.is_empty()
            && !RegexBuilder::new(r"^(false|0|no)$")
                .case_insensitive(true)
                .build()
                .is_ok_and(|re| re.is_match(trimmed))
        {
            advisory_only = true;
            warnings.push(
                "UTF8_ADVISORY_ONLY: true/false required; invalid -> advisory(true), never wider blocking."
                    .to_owned(),
            );
        }
    }

    let exception_file = raw_map
        .get("UTF8_EXCEPTION_FILE")
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .unwrap_or(".utf8-encoding-exceptions.json")
        .to_owned();

    (
        Utf8Config {
            max_files,
            max_file_bytes,
            max_dirs,
            max_seconds,
            max_findings,
            advisory_only,
            exception_file,
            warnings,
        },
        hook_deadline,
    )
}

fn is_reparse_point(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || (meta.file_attributes() & 0x400) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn file_mtime_ticks(meta: &fs::Metadata) -> i64 {
    let Ok(modified) = meta.modified() else {
        return 0;
    };
    let Ok(dur) = modified.duration_since(UNIX_EPOCH) else {
        return 0;
    };
    DOTNET_UNIX_EPOCH_TICKS
        + (dur.as_secs() as i64) * TICKS_PER_SECOND
        + (dur.subsec_nanos() as i64) / 100
}

pub(super) fn invoke_utf8_walk(
    root: &str,
    exceptions: &[Utf8Exception],
    cfg: &Utf8Config,
    hook_deadline: Instant,
) -> WalkResult {
    let mut file_limit = false;
    let mut dir_limit = false;
    let mut time_limit = false;
    let mut scan_incomplete = false;
    let mut dirs_visited = 0usize;
    let mut entries = Vec::new();
    let start = Instant::now();
    let walk_deadline = (start + Duration::from_secs(cfg.max_seconds)).min(hook_deadline);

    let root_path = PathBuf::from(root.trim_end_matches(['\\', '/']));
    let root_reparse = is_reparse_point(&root_path);
    let mut stack = Vec::new();
    if !root_reparse {
        stack.push(root_path.clone());
    }

    while let Some(current) = stack.pop() {
        if entries.len() >= cfg.max_files {
            file_limit = true;
            break;
        }
        if dirs_visited >= cfg.max_dirs {
            dir_limit = true;
            break;
        }
        if start.elapsed().as_secs_f64() >= cfg.max_seconds as f64 {
            time_limit = true;
            break;
        }
        dirs_visited += 1;

        let Ok(read_dir) = fs::read_dir(&current) else {
            scan_incomplete = true;
            continue;
        };
        let mut subdirs = Vec::new();
        let mut files = Vec::new();
        for item in read_dir.flatten() {
            let path = item.path();
            if is_reparse_point(&path) {
                continue;
            }
            if let Ok(ft) = item.file_type() {
                if ft.is_dir() {
                    subdirs.push(path);
                } else if ft.is_file() {
                    files.push(path);
                }
            }
        }

        for dir in subdirs {
            if start.elapsed().as_secs_f64() >= cfg.max_seconds as f64 {
                time_limit = true;
                break;
            }
            if test_is_marker_pruned_directory(&dir.to_string_lossy()) {
                continue;
            }
            let name_lower = dir
                .file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
                .unwrap_or_default();
            if !EXCLUDED_DIRS.contains(&name_lower.as_str()) {
                stack.push(dir);
            }
        }
        if time_limit {
            break;
        }

        for file in files {
            if entries.len() >= cfg.max_files {
                file_limit = true;
                break;
            }
            if start.elapsed().as_secs_f64() >= cfg.max_seconds as f64 {
                time_limit = true;
                break;
            }
            let Ok(meta) = fs::symlink_metadata(&file) else {
                continue;
            };
            let rel = file
                .strip_prefix(&root_path)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or_else(|_| file.to_string_lossy().replace('\\', "/"));

            let class = if test_exception_match_typed(exceptions, &rel) {
                "excepted".to_owned()
            } else {
                let read = get_utf8_file_classification(&file, cfg.max_file_bytes, walk_deadline);
                if read.failed {
                    scan_incomplete = true;
                    "unreadable".to_owned()
                } else {
                    resolve_class_with_extension(&rel, &read.class)
                }
            };
            entries.push(BaselineEntry {
                p: rel,
                s: meta.len() as i64,
                t: file_mtime_ticks(&meta).to_string(),
                c: class,
            });
        }
        if time_limit {
            break;
        }
    }

    let mut causes = Vec::new();
    if root_reparse {
        causes.push("root junction/symlink not followed".to_owned());
    }
    if file_limit {
        causes.push(format!("file ceiling {} reached", cfg.max_files));
    }
    if dir_limit {
        causes.push(format!("directory ceiling {} reached", cfg.max_dirs));
    }
    if time_limit {
        causes.push(format!("scan time limit {}s reached", cfg.max_seconds));
    }
    if scan_incomplete {
        causes.push("unreadable files/directories".to_owned());
    }
    WalkResult {
        entries,
        partial: !causes.is_empty(),
        partial_cause: causes.join(" and "),
    }
}

pub(super) fn run_git(cwd: &Path, args: &[&str]) -> Option<(i32, Vec<u8>)> {
    let out = Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(args)
        .output()
        .ok()?;
    Some((out.status.code().unwrap_or(1), out.stdout))
}

pub(super) fn dotnet_to_lower_invariant(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\u{0130}' | '\u{017F}' => out.push(ch),
            _ => out.extend(ch.to_lowercase()),
        }
    }
    out
}

pub(super) fn save_state(state_path: &Path, baseline: Option<&BaselineDoc>, fingerprint: &str) {
    let doc = json!({
        "schema": 1,
        "baseline": baseline,
        "lastBlockFingerprint": fingerprint,
        "updatedUtc": Utc::now().to_rfc3339(),
    });
    if let Some(parent) = state_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(state_path, doc.to_string().as_bytes());
}

/// Evaluates `Utf8-Encoding-Check` in `-GitPrePush` mode, returning `(stderr_msg, exit_code)`.
pub fn evaluate_git_pre_push(cwd: &str, ref_update_lines: &[String]) -> Option<(String, i32)> {
    if ref_update_lines.is_empty() {
        return None;
    }
    let cwd_path = Path::new(cwd);
    if !cwd_path.is_dir() {
        return None;
    }
    let (cfg, hook_deadline) = load_config();
    let mut warnings = cfg.warnings.clone();
    let exceptions =
        get_utf8_exceptions(cwd, &cfg.exception_file, cfg.max_file_bytes, &mut warnings);

    let mut tips = Vec::new();
    let mut exclude = Vec::new();
    let mut coverage_errors = Vec::new();
    let is_oid = |s: &str| {
        (s.len() == 40 || s.len() == 64)
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };

    for line in ref_update_lines {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() != 4 {
            coverage_errors.push("Malformed ref.".to_owned());
            continue;
        }
        if !is_oid(parts[1]) || !is_oid(parts[3]) {
            coverage_errors.push(format!("ref {} malformed.", parts[0]));
            continue;
        }
        if parts[1].bytes().all(|b| b == b'0') {
            continue;
        }
        tips.push(parts[1].to_owned());
        if !parts[3].bytes().all(|b| b == b'0') {
            exclude.push(parts[3].to_owned());
        }
    }

    let mut blobs: Vec<(String, String)> = Vec::new();
    if coverage_errors.is_empty() && !tips.is_empty() {
        let mut range: Vec<&str> = tips.iter().map(String::as_str).collect();
        range.push("--not");
        range.push("--remotes");
        range.extend(exclude.iter().map(String::as_str));

        let mut rev_args = vec![
            "rev-list",
            "--ignore-missing",
            "--objects-edge-aggressive",
            "--no-object-names",
            "--filter=object:type=blob",
        ];
        rev_args.extend(range.iter().copied());
        let sent: HashSet<String> = match run_git(cwd_path, &rev_args) {
            Some((0, out)) => String::from_utf8_lossy(&out)
                .lines()
                .map(|l| l.trim().to_owned())
                .filter(|l| !l.is_empty())
                .collect(),
            _ => {
                coverage_errors.push("rev-list failed.".to_owned());
                HashSet::new()
            }
        };

        let mut log_args = vec![
            "log",
            "--ignore-missing",
            "--root",
            "--raw",
            "-r",
            "--no-abbrev",
            "--no-renames",
            "--format=",
            "--diff-filter=d",
        ];
        log_args.extend(range.iter().copied());
        if let Some((0, out)) = run_git(cwd_path, &log_args) {
            let mut seen_blobs = HashSet::new();
            for line in String::from_utf8_lossy(&out).lines() {
                if !line.starts_with(':') {
                    continue;
                }
                let Some((meta_str, raw_path)) = line[1..].split_once('\t') else {
                    continue;
                };
                let meta: Vec<&str> = meta_str.split_whitespace().collect();
                if meta.len() < 5 {
                    continue;
                }
                let new_sha = meta[3];
                if new_sha.bytes().all(|b| b == b'0') || !sent.contains(new_sha) {
                    continue;
                }
                match convert_from_git_quoted_path(raw_path) {
                    Ok(p) => {
                        let norm = p.replace('\\', "/");
                        if seen_blobs.insert(format!("{new_sha}|{norm}")) {
                            blobs.push((new_sha.to_owned(), norm));
                        }
                    }
                    Err(_) => coverage_errors.push("path decode UNKNOWN".to_owned()),
                }
            }
        } else {
            coverage_errors.push("inventory failed.".to_owned());
        }
    }

    let mut violations = Vec::new();
    let mut violated_paths = HashSet::new();
    if coverage_errors.is_empty() {
        let to_check: Vec<(String, String)> = blobs
            .into_iter()
            .filter(|(_, p)| !test_exception_match_typed(&exceptions, p))
            .collect();
        let shas: Vec<String> = to_check.iter().map(|(s, _)| s.clone()).collect();
        let reads = read_git_blobs_batch(cwd_path, &shas, cfg.max_file_bytes, hook_deadline);
        for (sha, path) in to_check {
            let Some(read) = reads.get(&sha) else {
                continue;
            };
            if read.failed {
                coverage_errors.push(format!("{path} unreadable ({})", read.failure));
                continue;
            }
            let class = resolve_class_with_extension(&path, &read.class);
            if VIOLATION_CLASSES.contains(&class.as_str()) {
                if violated_paths.insert(path.clone()) {
                    violations.push(format!("{path} - {} (outgoing)", get_class_label(&class)));
                }
            } else if class == "oversized" {
                coverage_errors.push(format!("{path} >UTF8_MAX_FILE_KB."));
            }
        }
    }

    if violations.is_empty() && coverage_errors.is_empty() {
        return None;
    }
    let mut lines = vec!["UTF8 advisory, outgoing findings:".to_owned()];
    for (idx, v) in violations.iter().enumerate() {
        if idx >= cfg.max_findings {
            lines.push(format!("(+{} more)", violations.len() - idx));
            break;
        }
        lines.push(format!("- {v}"));
    }
    for ce in &coverage_errors {
        lines.push(format!("- Outgoing PARTIAL: {ce}."));
    }
    lines.push(if !violations.is_empty() {
        format!("Exception: {}.", cfg.exception_file)
    } else {
        "UNKNOWN: fix transport/resources.".to_owned()
    });
    for w in &warnings {
        lines.push(format!("{HOOK_NAME} .env: {w}"));
    }
    Some((lines.join(" "), 0))
}
