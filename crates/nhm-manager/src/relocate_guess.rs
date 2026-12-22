//! Bounded auto-guessing of relocated/renamed project roots from ownership metadata,
//! stale settings references, and installed hook-name overlap.

use crate::installer::settings::parse_nhm_command;
use crate::path_canonical::{
    paths_equal_platform, resolve_real_directory_path, trim_trailing_dir_sep,
};
use crate::relocate::{RelocationCandidate, test_text_names_root};
use serde_json::Value;
use std::collections::{HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

const GUESS_MAX_DEPTH: usize = 3;
const GUESS_MAX_DIRS: usize = 2000;
const GUESS_MAX_MS: u128 = 3000;
const GUESS_MAX_FILE_BYTES: u64 = 262_144;
const SKIP_DIRS: &[&str] = &[
    "node_modules",
    ".venv",
    "venv",
    "__pycache__",
    "dist",
    "build",
    "bin",
    "obj",
    "target",
    "logs",
    ".git",
];
const SETTINGS_REL_PATHS: &[&str] = &[
    ".claude/settings.local.json",
    ".claude/settings.json",
    ".codex/hooks.json",
    ".agents/numera-hooks.json",
    ".opencode/numera-hooks.json",
];
const HOOK_DIR_REL_PATHS: &[&str] = &[
    ".claude/hooks/Hook-Maker",
    ".claude/hooks/Numera-Hook-Maker",
    ".codex/hooks/Hook-Maker",
    ".codex/hooks/Numera-Hook-Maker",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelocationGuess {
    pub path: String,
    pub reason: String,
    pub proven: bool,
}

fn nearest_existing_ancestor(old_root: &str) -> Option<PathBuf> {
    let mut cur = Path::new(old_root).parent();
    while let Some(p) = cur {
        if p.is_dir() {
            return Some(p.to_path_buf());
        }
        cur = p.parent();
    }
    None
}

pub(crate) fn collect_folder_record_ids(dir: &Path) -> HashSet<String> {
    let mut ids = HashSet::new();
    for rel in HOOK_DIR_REL_PATHS {
        let base = dir.join(rel);
        let Ok(entries) = fs::read_dir(&base) else {
            continue;
        };
        for entry in entries.flatten() {
            let meta_path = entry.path().join(".hookmaker-runtime.json");
            let Ok(meta) = fs::metadata(&meta_path) else {
                continue;
            };
            if !meta.is_file() || meta.len() > GUESS_MAX_FILE_BYTES {
                continue;
            }
            if !meta_path
                .canonicalize()
                .is_ok_and(|p| dir.canonicalize().is_ok_and(|d| p.starts_with(d)))
            {
                continue;
            }
            let Ok(text) = fs::read_to_string(&meta_path) else {
                continue;
            };
            let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
            if let Ok(val) = serde_json::from_str::<Value>(trimmed)
                && let Some(id) = val.get("recordId").and_then(Value::as_str)
                && !id.trim().is_empty()
            {
                ids.insert(id.trim().to_owned());
            }
        }
    }
    ids
}

fn collect_folder_hook_names(dir: &Path) -> HashSet<String> {
    let mut names = HashSet::new();
    for rel in HOOK_DIR_REL_PATHS {
        if let Ok(entries) = fs::read_dir(dir.join(rel)) {
            for entry in entries.flatten() {
                if entry.path().is_dir()
                    && let Some(name) = entry.file_name().to_str()
                    && !name.is_empty()
                {
                    names.insert(name.to_ascii_lowercase());
                }
            }
        }
    }
    for rel in SETTINGS_REL_PATHS {
        let path = dir.join(rel);
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.len() > GUESS_MAX_FILE_BYTES {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        let trimmed = text.strip_prefix('\u{FEFF}').unwrap_or(&text);
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        let Some(hooks) = val.get("hooks").and_then(Value::as_object) else {
            continue;
        };
        for groups in hooks.values().filter_map(Value::as_array) {
            for group in groups {
                let Some(handlers) = group.get("hooks").and_then(Value::as_array) else {
                    continue;
                };
                for h in handlers {
                    for field in ["command", "commandWindows", "command_windows"] {
                        if let Some(cmd) = h.get(field).and_then(Value::as_str)
                            && let Some((hook_name, _)) = parse_nhm_command(cmd)
                        {
                            names.insert(hook_name.to_ascii_lowercase());
                        }
                    }
                }
            }
        }
    }
    names
}

fn settings_reference_old_root(dir: &Path, old_root: &str) -> bool {
    for rel in SETTINGS_REL_PATHS {
        let path = dir.join(rel);
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if !meta.is_file() || meta.len() > GUESS_MAX_FILE_BYTES {
            continue;
        }
        if let Ok(text) = fs::read_to_string(&path)
            && test_text_names_root(&text, old_root)
        {
            return true;
        }
    }
    false
}

/// Discovers likely new paths for a renamed/moved project using three evidence tiers:
/// 1. Matching `recordId` inside runtime metadata (`proven: true`).
/// 2. Settings files still referencing `old_root` (`proven: true`).
/// 3. Installed hook-name overlap against `cand.records` (`proven: false`).
pub fn guess_relocated_project_roots(
    cand: &RelocationCandidate,
    registered_existing: &HashSet<String>,
) -> Vec<RelocationGuess> {
    if cand.is_alias && !cand.real_root.is_empty() && Path::new(&cand.real_root).is_dir() {
        return vec![RelocationGuess {
            path: cand.real_root.clone(),
            reason: "canonical target of path alias".to_owned(),
            proven: true,
        }];
    }
    let Some(search_root) = nearest_existing_ancestor(&cand.old_root) else {
        return Vec::new();
    };
    let wanted_ids: HashSet<String> = cand
        .records
        .iter()
        .map(|r| r.id.clone())
        .filter(|id| !id.is_empty())
        .collect();
    let expected_hooks: HashSet<String> = cand
        .records
        .iter()
        .map(|r| r.friendly_name.to_ascii_lowercase())
        .filter(|n| !n.is_empty())
        .collect();

    let mut queue = VecDeque::new();
    queue.push_back((search_root, 0usize));
    let mut visited = 0usize;
    let started = Instant::now();
    let mut seen_paths = HashSet::new();
    let mut ranked: Vec<(bool, usize, String, String)> = Vec::new();

    while let Some((dir, depth)) = queue.pop_front() {
        if visited >= GUESS_MAX_DIRS || started.elapsed().as_millis() >= GUESS_MAX_MS {
            break;
        }
        visited += 1;

        let is_project = [".git", ".claude", ".codex", ".agents", ".opencode"]
            .iter()
            .any(|m| dir.join(m).exists());
        if is_project && depth > 0 {
            let clean = trim_trailing_dir_sep(&resolve_real_directory_path(&dir.to_string_lossy()));
            let key = clean.to_ascii_lowercase();
            if !paths_equal_platform(&clean, &cand.old_root)
                && !registered_existing.contains(&key)
                && seen_paths.insert(key)
            {
                let folder_ids = if wanted_ids.is_empty() {
                    HashSet::new()
                } else {
                    collect_folder_record_ids(&dir)
                };
                if wanted_ids.iter().any(|id| folder_ids.contains(id)) {
                    ranked.push((
                        true,
                        usize::MAX,
                        clean,
                        "matched runtime recordId".to_owned(),
                    ));
                } else if settings_reference_old_root(&dir, &cand.old_root) {
                    ranked.push((
                        true,
                        usize::MAX - 1,
                        clean,
                        "settings reference old path".to_owned(),
                    ));
                } else if !expected_hooks.is_empty() {
                    let found_hooks = collect_folder_hook_names(&dir);
                    let overlap = expected_hooks
                        .iter()
                        .filter(|h| found_hooks.contains(*h))
                        .count();
                    let min_needed = expected_hooks.len().min(6);
                    if overlap >= 1 && overlap * 2 >= min_needed {
                        ranked.push((
                            false,
                            overlap,
                            clean,
                            format!("matched {overlap}/{} hook(s)", expected_hooks.len()),
                        ));
                    }
                }
            }
            continue;
        }
        if depth >= GUESS_MAX_DEPTH {
            continue;
        }
        let Ok(children) = fs::read_dir(&dir) else {
            continue;
        };
        for child in children.flatten() {
            let Ok(ft) = child.file_type() else {
                continue;
            };
            let path = child.path();
            if !ft.is_dir() || ft.is_symlink() || nhm_protocol::scope::is_reparse_or_symlink(&path)
            {
                continue;
            }
            let leaf = child.file_name().to_string_lossy().to_ascii_lowercase();
            if SKIP_DIRS.contains(&leaf.as_str()) {
                continue;
            }
            queue.push_back((path, depth + 1));
        }
    }

    ranked.sort_by(|a, b| {
        b.0.cmp(&a.0)
            .then_with(|| b.1.cmp(&a.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    ranked
        .into_iter()
        .map(|(proven, _, path, reason)| RelocationGuess {
            path,
            reason,
            proven,
        })
        .collect()
}
