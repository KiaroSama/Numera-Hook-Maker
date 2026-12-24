//! Port of `hooks/Test-Temp-Cleanup/_discovery.ps1`.

use std::collections::{BTreeSet, HashSet, VecDeque};
use std::fs;
use std::path::Path;
use std::time::Instant;

use nhm_core::paths::test_is_marker_pruned_directory;
#[cfg(windows)]
use nhm_protocol::scope::is_reparse_metadata;
use nhm_protocol::scope::is_reparse_or_symlink;

fn entry_dir_and_link(entry: &fs::DirEntry) -> Option<(bool, bool)> {
    #[cfg(windows)]
    {
        let meta = entry.metadata().ok()?;
        Some((meta.is_dir(), is_reparse_metadata(&meta)))
    }
    #[cfg(not(windows))]
    {
        let ft = entry.file_type().ok()?;
        Some((ft.is_dir(), ft.is_symlink()))
    }
}

pub const CLEANUP_EXTRA_NAME_MAX_LENGTH: usize = 64;
pub const CLEANUP_EXTRA_NAME_MAX_COUNT: usize = 200;

pub const DISPOSABLE_CACHE_NAMES: &[&str] = &[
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
];
pub const TASK_CREATED_ONLY_NAMES: &[&str] = &["__pycache__"];
pub const REVIEW_ONLY_NAMES: &[&str] = &[
    "coverage",
    "htmlcov",
    "test-results",
    "playwright-report",
    "blob-report",
    "TestResults",
];
pub const HARD_PRUNE_NAMES: &[&str] = &[
    ".git",
    ".ai",
    ".claude",
    ".codex",
    ".kiro",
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

const SIZE_WALK_MAX_ENTRIES: usize = 2000;
const SIZE_WALK_MAX_SECONDS: f64 = 5.0;
const SIZE_WALK_MAX_DEPTH: usize = 8;

#[derive(Clone, Debug)]
pub struct CandidateEntry {
    pub path: String,
    pub name: String,
    pub is_dir: bool,
    pub kind: &'static str,
    pub is_link: bool,
}

pub struct CleanupScanResult {
    pub candidates: Vec<CandidateEntry>,
    pub partial_causes: BTreeSet<String>,
}

pub struct CandidateSizeResult {
    pub bytes: i64,
    pub bounded: bool,
    pub ok: bool,
}

pub fn test_candidate_name_token(token: &str) -> bool {
    let t = token.trim();
    if t.is_empty() || t.len() > CLEANUP_EXTRA_NAME_MAX_LENGTH {
        return false;
    }
    if t.contains('\\')
        || t.contains('/')
        || t.contains("..")
        || t.starts_with("\\\\")
        || t.contains('%')
        || t.contains('$')
    {
        return false;
    }
    let bytes = t.as_bytes();
    !(bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
}

fn size_walk_seconds_budget() -> f64 {
    std::env::var("TESTTEMPCLEANUP_TEST_SIZE_WALK_MAX_SECONDS")
        .ok()
        .and_then(|s| s.trim().parse::<f64>().ok())
        .filter(|&v| (0.0..=SIZE_WALK_MAX_SECONDS).contains(&v))
        .unwrap_or(SIZE_WALK_MAX_SECONDS)
}

pub fn get_cleanup_scan(
    root: &Path,
    extra_candidates: &[String],
    extra_reviews: &[String],
    max_entries: usize,
    max_depth: usize,
) -> CleanupScanResult {
    let candidate_set: HashSet<String> = DISPOSABLE_CACHE_NAMES
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .chain(
            extra_candidates
                .iter()
                .map(|s| s.trim().to_ascii_lowercase()),
        )
        .collect();
    let task_set: HashSet<String> = TASK_CREATED_ONLY_NAMES
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();
    let review_set: HashSet<String> = REVIEW_ONLY_NAMES
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .chain(extra_reviews.iter().map(|s| s.trim().to_ascii_lowercase()))
        .collect();
    let prune_set: HashSet<String> = HARD_PRUNE_NAMES
        .iter()
        .map(|s| s.to_ascii_lowercase())
        .collect();

    let mut found = Vec::new();
    let mut causes = BTreeSet::new();
    let mut stack = VecDeque::new();
    stack.push_back((root.to_path_buf(), 0usize));
    let mut scanned = 0usize;
    let mut limit_reached = false;

    while let Some((dir_path, depth)) = stack.pop_back() {
        if scanned >= max_entries {
            limit_reached = true;
            break;
        }
        let Ok(entries) = fs::read_dir(&dir_path) else {
            causes.insert("directory-unreadable".to_owned());
            continue;
        };
        for entry_res in entries {
            if scanned >= max_entries {
                limit_reached = true;
                break;
            }
            scanned += 1;
            let Ok(entry) = entry_res else {
                causes.insert("directory-unreadable".to_owned());
                continue;
            };
            let path = entry.path();
            let Some((is_dir, is_link)) = entry_dir_and_link(&entry) else {
                causes.insert("directory-unreadable".to_owned());
                continue;
            };
            let name = entry.file_name().to_string_lossy().into_owned();
            let name_lower = name.to_ascii_lowercase();

            if !is_dir {
                let kind = if name_lower.ends_with(".pyc") || name_lower.ends_with(".pyo") {
                    "task-created-file"
                } else if name_lower == ".coverage" || name_lower == "coverage.xml" {
                    "review-file"
                } else {
                    continue;
                };
                found.push(CandidateEntry {
                    path: path.to_string_lossy().into_owned(),
                    name,
                    is_dir: false,
                    kind,
                    is_link,
                });
                continue;
            }

            if prune_set.contains(&name_lower) {
                continue;
            }
            if let Some(p_str) = path.to_str()
                && test_is_marker_pruned_directory(p_str)
            {
                continue;
            }
            let kind = if review_set.contains(&name_lower) {
                Some("review-dir")
            } else if task_set.contains(&name_lower) {
                Some("task-created-dir")
            } else if candidate_set.contains(&name_lower) {
                Some("cache-dir")
            } else {
                None
            };
            if let Some(k) = kind {
                found.push(CandidateEntry {
                    path: path.to_string_lossy().into_owned(),
                    name,
                    is_dir: true,
                    kind: k,
                    is_link,
                });
                continue;
            }
            if is_link {
                continue;
            }
            if depth >= max_depth {
                causes.insert("max-scan-depth-reached".to_owned());
                continue;
            }
            stack.push_back((path, depth + 1));
        }
    }
    if limit_reached || !stack.is_empty() {
        causes.insert("max-scan-entries-reached".to_owned());
    }
    CleanupScanResult {
        candidates: found,
        partial_causes: causes,
    }
}

pub fn get_candidate_size(path: &Path, is_dir: bool, is_link: bool) -> CandidateSizeResult {
    if is_link {
        return CandidateSizeResult {
            bytes: -1,
            bounded: false,
            ok: true,
        };
    }
    if !is_dir {
        return match fs::metadata(path) {
            Ok(m) => CandidateSizeResult {
                bytes: m.len() as i64,
                bounded: false,
                ok: true,
            },
            Err(_) => CandidateSizeResult {
                bytes: -1,
                bounded: false,
                ok: false,
            },
        };
    }
    let mut sum = 0i64;
    let mut examined = 0usize;
    let mut bounded = false;
    let mut ceiling_hit = false;
    let mut ok = true;
    let budget = size_walk_seconds_budget();
    let timer = Instant::now();
    let mut stack = VecDeque::new();
    stack.push_back((path.to_path_buf(), 0usize));

    while let Some((cur, depth)) = stack.pop_back() {
        if ceiling_hit {
            break;
        }
        let Ok(entries) = fs::read_dir(&cur) else {
            ok = false;
            continue;
        };
        for entry_res in entries {
            if examined >= SIZE_WALK_MAX_ENTRIES || timer.elapsed().as_secs_f64() >= budget {
                bounded = true;
                ceiling_hit = true;
                break;
            }
            examined += 1;
            let Ok(entry) = entry_res else {
                ok = false;
                continue;
            };
            let child = entry.path();
            if is_reparse_or_symlink(&child) {
                continue;
            }
            let Ok(meta) = fs::symlink_metadata(&child) else {
                ok = false;
                continue;
            };
            if meta.is_dir() {
                if depth >= SIZE_WALK_MAX_DEPTH {
                    bounded = true;
                    continue;
                }
                stack.push_back((child, depth + 1));
            } else {
                sum = sum.saturating_add(meta.len() as i64);
            }
        }
    }
    CandidateSizeResult {
        bytes: sum,
        bounded,
        ok,
    }
}
