//! Git worktree, branch, and bounded dirty-fingerprint inspection for `Git-Sync-Check`.

use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

use nhm_core::hash::{sha256_hex, short_hash};
use nhm_core::paths::{is_path_inside, normalize_path};
use nhm_protocol::scope::is_reparse_or_symlink;

use super::extras::git_cmd;

pub(super) const MAX_WORKTREES_TO_INSPECT: usize = 50;
pub(super) const MAX_BRANCHES_TO_INSPECT: usize = 300;
pub(super) const MAX_SCAN_SECONDS: f64 = 5.0;
const DIRTY_FP_MAX_FILES: usize = 500;
const DIRTY_FP_MAX_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Default)]
pub(super) struct WorktreeEntry {
    pub path: String,
    pub head: String,
    pub branch: String,
    pub detached: bool,
    pub bare: bool,
    pub locked: bool,
    pub lock_reason: String,
    pub prunable: bool,
    pub prunable_reason: String,
}

pub(super) struct LocalBranchEntry {
    pub name: String,
    pub head: String,
    pub upstream: String,
    pub is_ahead: bool,
}

pub(super) fn get_repo_common_dir(repo_path: &str) -> String {
    let (ok, _, out) = git_cmd(repo_path, &["rev-parse", "--git-common-dir"]);
    if !ok || out.is_empty() || out[0].trim().is_empty() {
        return repo_path.to_owned();
    }
    let raw = out[0].trim();
    let combined = if Path::new(raw).is_absolute() {
        raw.to_owned()
    } else {
        Path::new(repo_path)
            .join(raw)
            .to_string_lossy()
            .into_owned()
    };
    normalize_path(&combined)
}

pub(super) fn get_worktree_list(repo_path: &str) -> Vec<WorktreeEntry> {
    let (ok, _, out) = git_cmd(repo_path, &["worktree", "list", "--porcelain"]);
    if !ok {
        return Vec::new();
    }
    let mut items = Vec::new();
    let mut cur: Option<WorktreeEntry> = None;
    for line in out {
        if line.is_empty() {
            if let Some(item) = cur.take() {
                items.push(item);
            }
            continue;
        }
        if line.starts_with("worktree ")
            && let Some(item) = cur.take()
        {
            items.push(item);
        }
        let entry = cur.get_or_insert_with(WorktreeEntry::default);
        let (key, val) = line.split_once(' ').unwrap_or((&line, ""));
        match key {
            "worktree" => entry.path = val.to_owned(),
            "HEAD" => entry.head = val.to_owned(),
            "branch" => entry.branch = val.strip_prefix("refs/heads/").unwrap_or(val).to_owned(),
            "detached" => entry.detached = true,
            "bare" => entry.bare = true,
            "locked" => {
                entry.locked = true;
                entry.lock_reason = val.to_owned();
            }
            "prunable" => {
                entry.prunable = true;
                entry.prunable_reason = val.to_owned();
            }
            _ => {}
        }
    }
    if let Some(item) = cur {
        items.push(item);
    }
    items
}

pub(super) fn get_local_branch_list(repo_path: &str) -> Vec<LocalBranchEntry> {
    let (ok, _, out) = git_cmd(
        repo_path,
        &[
            "for-each-ref",
            "refs/heads",
            "--format=%(refname:short)%09%(objectname)%09%(upstream:short)%09%(upstream:track)",
        ],
    );
    if !ok {
        return Vec::new();
    }
    out.into_iter()
        .filter_map(|line| {
            if line.trim().is_empty() {
                return None;
            }
            let mut parts = line.split('\t');
            let name = parts.next()?.to_owned();
            let head = parts.next()?.to_owned();
            let upstream = parts.next().unwrap_or("").to_owned();
            let track = parts.next().unwrap_or("");
            Some(LocalBranchEntry {
                name,
                head,
                upstream,
                is_ahead: track.contains("ahead"),
            })
        })
        .collect()
}

pub(super) fn get_worktree_dirty_fingerprint(worktree_path: &str) -> String {
    let timer = Instant::now();
    let Ok(out) = Command::new("git")
        .args([
            "-C",
            worktree_path,
            "status",
            "--porcelain=v2",
            "-z",
            "--untracked-files=all",
        ])
        .output()
    else {
        return String::new();
    };
    if !out.status.success() || timer.elapsed().as_millis() >= 5000 {
        return String::new();
    }
    let root = normalize_path(worktree_path);
    let mut records = out.stdout.split(|&b| b == 0);
    let mut parts_to_hash: Vec<String> = Vec::new();
    let mut total_bytes = 0u64;
    let mut file_count = 0usize;

    while let Some(raw_rec) = records.next() {
        if raw_rec.is_empty() {
            continue;
        }
        file_count += 1;
        if file_count > DIRTY_FP_MAX_FILES || timer.elapsed().as_millis() >= 5000 {
            return String::new();
        }
        let rec = String::from_utf8_lossy(raw_rec).into_owned();
        let (xy, relative, rec_full) = if let Some(rel) = rec.strip_prefix("? ") {
            let rel_owned = rel.to_owned();
            (String::new(), rel_owned, rec)
        } else if rec.starts_with("1 ") || rec.starts_with("2 ") {
            let n = if rec.starts_with("2 ") { 10 } else { 9 };
            let (xy_owned, rel_owned) = {
                let fields: Vec<&str> = rec.splitn(n, ' ').collect();
                if fields.len() != n || fields[2] != "N..." {
                    return String::new();
                }
                (fields[1].to_owned(), fields[n - 1].to_owned())
            };
            if n == 10 {
                let Some(next_rec) = records.next() else {
                    return String::new();
                };
                if next_rec.is_empty() {
                    return String::new();
                }
                let from_path = String::from_utf8_lossy(next_rec);
                (xy_owned, rel_owned, format!("{rec}\0from:{from_path}"))
            } else {
                (xy_owned, rel_owned, rec)
            }
        } else {
            return String::new();
        };

        let full = normalize_path(&Path::new(&root).join(&relative).to_string_lossy());
        if !is_path_inside(&full, &root) {
            return String::new();
        }
        let full_path = Path::new(&full);
        if !full_path.is_file() {
            if xy.contains('D') {
                parts_to_hash.push(format!("{rec_full}\0deleted"));
                continue;
            }
            return String::new();
        }
        if full_path
            .ancestors()
            .take_while(|p| normalize_path(&p.to_string_lossy()) != root)
            .any(is_reparse_or_symlink)
        {
            return String::new();
        }
        let Ok(meta) = fs::metadata(full_path) else {
            return String::new();
        };
        if total_bytes + meta.len() > DIRTY_FP_MAX_BYTES {
            return String::new();
        }
        let Ok(mut f) = File::open(full_path) else {
            return String::new();
        };
        let mut buf = Vec::new();
        if f.read_to_end(&mut buf).is_err() {
            return String::new();
        }
        total_bytes += buf.len() as u64;
        if total_bytes > DIRTY_FP_MAX_BYTES {
            return String::new();
        }
        let hex = sha256_hex(&buf).to_ascii_uppercase();
        parts_to_hash.push(format!("{rec_full}\0{hex}"));
    }
    parts_to_hash.sort();
    format!("v2:{}", short_hash(&parts_to_hash.join("\0")))
}
