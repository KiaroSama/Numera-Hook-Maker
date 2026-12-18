//! Pure-Rust read-only Git ref, index, tree, and diff inspection.
//!
//! Spawns no subprocesses; reads `.git/HEAD`, `.git/refs`, `.git/packed-refs`,
//! `.git/index`, and objects directly.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::Regex;
use walkdir::WalkDir;

use super::pack_inflate::read_object;

const MAX_ANCESTOR_VISITS: usize = 4_096;
const MAX_LINE_DIFF_LINES: usize = 4_000;

static RE_OID: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^[0-9a-fA-F]{40}$").ok());

#[derive(Debug, Clone)]
pub struct GitDirs {
    pub repo_root: PathBuf,
    pub git_dir: PathBuf,
    pub common_dir: PathBuf,
}

#[derive(Debug, Clone)]
pub struct IndexEntry {
    pub path: String,
    pub oid: [u8; 20],
    pub mtime_sec: u32,
    pub size: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangedEntry {
    pub status: String,
    pub path: String,
}

pub fn resolve_git_dirs(root: &Path) -> Option<GitDirs> {
    let marker = root.join(".git");
    let meta = fs::symlink_metadata(&marker).ok()?;
    let git_dir = if meta.is_dir() {
        marker
    } else if meta.is_file() {
        let txt = fs::read_to_string(&marker).ok()?;
        let target = txt.lines().next()?.trim().strip_prefix("gitdir:")?.trim();
        let p = Path::new(target);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            root.join(p)
        }
    } else {
        return None;
    };

    let common_dir = match fs::read_to_string(git_dir.join("commondir")) {
        Ok(rel) if !rel.trim().is_empty() => {
            let p = Path::new(rel.trim());
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                git_dir.join(p)
            }
        }
        _ => git_dir.clone(),
    };
    Some(GitDirs {
        repo_root: root.to_path_buf(),
        git_dir,
        common_dir,
    })
}

pub fn rev_parse_head(dirs: &GitDirs) -> Option<String> {
    let head = fs::read_to_string(dirs.git_dir.join("HEAD")).ok()?;
    let trimmed = head.trim();
    if let Some(r) = trimmed.strip_prefix("ref:") {
        resolve_ref(dirs, r.trim())
    } else if RE_OID.as_ref().is_some_and(|re| re.is_match(trimmed)) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

pub fn rev_parse_upstream(dirs: &GitDirs) -> Option<String> {
    let head = fs::read_to_string(dirs.git_dir.join("HEAD")).ok()?;
    let branch = head
        .trim()
        .strip_prefix("ref:")?
        .trim()
        .strip_prefix("refs/heads/")?;
    let cfg = fs::read_to_string(dirs.common_dir.join("config")).ok()?;
    let (remote, merge) = parse_branch_tracking(&cfg, branch)?;
    let merge_branch = merge.strip_prefix("refs/heads/").unwrap_or(&merge);
    resolve_ref(dirs, &format!("refs/remotes/{remote}/{merge_branch}"))
}

fn parse_branch_tracking(cfg: &str, target_branch: &str) -> Option<(String, String)> {
    let (mut in_target, mut remote, mut merge) = (false, None, None);
    for raw in cfg.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let inner = line[1..line.len() - 1].trim();
            in_target = inner
                .split_once(char::is_whitespace)
                .is_some_and(|(sec, rest)| {
                    sec.eq_ignore_ascii_case("branch")
                        && rest.trim().trim_matches('"') == target_branch
                });
            continue;
        }
        if in_target && let Some((k, v)) = line.split_once('=') {
            let val = v.trim().trim_matches('"').to_owned();
            if k.trim().eq_ignore_ascii_case("remote") {
                remote = Some(val);
            } else if k.trim().eq_ignore_ascii_case("merge") {
                merge = Some(val);
            }
        }
    }
    Some((remote?, merge?))
}

fn resolve_ref(dirs: &GitDirs, ref_name: &str) -> Option<String> {
    let rel = ref_name.trim_start_matches('/');
    for base in [&dirs.git_dir, &dirs.common_dir] {
        if let Ok(txt) = fs::read_to_string(base.join(rel)) {
            let val = txt.trim();
            if let Some(sym) = val.strip_prefix("ref:") {
                return resolve_ref(dirs, sym.trim());
            }
            if RE_OID.as_ref().is_some_and(|re| re.is_match(val)) {
                return Some(val.to_ascii_lowercase());
            }
        }
    }
    let packed = fs::read_to_string(dirs.common_dir.join("packed-refs")).ok()?;
    for line in packed.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') || t.starts_with('^') {
            continue;
        }
        let mut parts = t.split_whitespace();
        if let (Some(oid), Some(name)) = (parts.next(), parts.next())
            && name == rel
            && RE_OID.as_ref().is_some_and(|re| re.is_match(oid))
        {
            return Some(oid.to_ascii_lowercase());
        }
    }
    None
}

pub fn list_index_entries(dirs: &GitDirs) -> Vec<IndexEntry> {
    let Ok(data) = fs::read(dirs.git_dir.join("index")) else {
        return Vec::new();
    };
    if data.len() < 12 || &data[0..4] != b"DIRC" {
        return Vec::new();
    }
    let version = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    if !matches!(version, 2..=4) {
        return Vec::new();
    }
    let count = u32::from_be_bytes([data[8], data[9], data[10], data[11]]) as usize;
    let mut pos = 12usize;
    let mut entries = Vec::with_capacity(count.min(65_536));
    let mut prev_name = String::new();

    for _ in 0..count {
        let entry_start = pos;
        if pos + 62 > data.len() {
            break;
        }
        let mtime_sec =
            u32::from_be_bytes([data[pos + 8], data[pos + 9], data[pos + 10], data[pos + 11]]);
        let size = u32::from_be_bytes([
            data[pos + 36],
            data[pos + 37],
            data[pos + 38],
            data[pos + 39],
        ]);
        let mut oid = [0u8; 20];
        oid.copy_from_slice(&data[pos + 40..pos + 60]);
        let flags = u16::from_be_bytes([data[pos + 60], data[pos + 61]]);
        pos += 62;
        if version >= 3 && (flags & 0x4000) != 0 {
            if pos + 2 > data.len() {
                break;
            }
            pos += 2;
        }
        let path = if version == 4 {
            let mut strip = 0usize;
            while pos < data.len() {
                let b = data[pos];
                pos += 1;
                strip = (strip << 7) | usize::from(b & 0x7F);
                if (b & 0x80) == 0 {
                    break;
                }
                strip += 1;
            }
            let nul = data[pos..].iter().position(|&b| b == 0).unwrap_or(0);
            let suffix = String::from_utf8_lossy(&data[pos..pos + nul]).into_owned();
            pos += nul + 1;
            let keep = prev_name.len().saturating_sub(strip);
            let full = format!("{}{suffix}", &prev_name[..keep.min(prev_name.len())]);
            prev_name = full.clone();
            full
        } else {
            let Some(nul) = data[pos..].iter().position(|&b| b == 0) else {
                break;
            };
            let full = String::from_utf8_lossy(&data[pos..pos + nul]).into_owned();
            pos += nul + 1;
            pos += (8 - ((pos - entry_start) % 8)) % 8;
            full
        };
        entries.push(IndexEntry {
            path,
            oid,
            mtime_sec,
            size,
        });
    }
    entries
}

pub fn git_blob_sha1(content: &[u8]) -> [u8; 20] {
    let header = format!("blob {}\0", content.len());
    let mut h: [u32; 5] = [
        0x6745_2301,
        0xEFCD_AB89,
        0x98BA_DCFE,
        0x1032_5476,
        0xC3D2_E1F0,
    ];
    let total_bits = ((header.len() + content.len()) as u64).wrapping_mul(8);
    let mut buf = Vec::with_capacity(header.len() + content.len() + 72);
    buf.extend_from_slice(header.as_bytes());
    buf.extend_from_slice(content);
    buf.push(0x80);
    while (buf.len() % 64) != 56 {
        buf.push(0);
    }
    buf.extend_from_slice(&total_bits.to_be_bytes());
    let (chunks, _) = buf.as_chunks::<64>();
    for chunk in chunks {
        let mut w = [0u32; 80];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h[0], h[1], h[2], h[3], h[4]);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999),
                20..=39 => (b ^ c ^ d, 0x6ED9_EBA1),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC),
                _ => (b ^ c ^ d, 0xCA62_C1D6),
            };
            let tmp = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = tmp;
        }
        h = [
            h[0].wrapping_add(a),
            h[1].wrapping_add(b),
            h[2].wrapping_add(c),
            h[3].wrapping_add(d),
            h[4].wrapping_add(e),
        ];
    }
    let mut out = [0u8; 20];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

pub fn oid_hex(oid: &[u8; 20]) -> String {
    hex::encode(oid)
}

pub fn parse_oid_hex(hex_str: &str) -> Option<[u8; 20]> {
    let bytes = hex::decode(hex_str.trim()).ok()?;
    if bytes.len() != 20 {
        return None;
    }
    let mut out = [0u8; 20];
    out.copy_from_slice(&bytes);
    Some(out)
}

pub fn diff_commit_vs_worktree(
    dirs: &GitDirs,
    commit_hex: &str,
    with_untracked: bool,
) -> Option<Vec<ChangedEntry>> {
    let commit_oid = parse_oid_hex(commit_hex)?;
    let (tree_oid, _) = read_commit_tree_and_parents(dirs, &commit_oid)?;
    let base_tree = read_tree_recursive(dirs, &tree_oid)?;
    let index_map: HashMap<String, IndexEntry> = list_index_entries(dirs)
        .into_iter()
        .map(|e| (e.path.clone(), e))
        .collect();
    let wt_files = walk_worktree(&dirs.repo_root, &dirs.git_dir);

    let mut out = Vec::new();
    for path in base_tree.keys() {
        if !wt_files.contains(path) {
            out.push(ChangedEntry {
                status: "D".to_owned(),
                path: path.clone(),
            });
        }
    }
    for path in &wt_files {
        if let Some(base_oid) = base_tree.get(path) {
            let full = dirs
                .repo_root
                .join(path.replace('/', std::path::MAIN_SEPARATOR_STR));
            if let Some(idx_e) = index_map.get(path)
                && &idx_e.oid == base_oid
                && worktree_matches_index_stat(&full, idx_e)
            {
                continue;
            }
            if let Ok(bytes) = fs::read(&full)
                && git_blob_sha1(&bytes) != *base_oid
            {
                out.push(ChangedEntry {
                    status: "M".to_owned(),
                    path: path.clone(),
                });
            }
        } else if index_map.contains_key(path) || with_untracked {
            out.push(ChangedEntry {
                status: "A".to_owned(),
                path: path.clone(),
            });
        }
    }
    Some(out)
}

pub fn diff_merge_base_to_head(
    dirs: &GitDirs,
    upstream_hex: &str,
    head_hex: &str,
) -> Option<(String, Vec<ChangedEntry>)> {
    let up_oid = parse_oid_hex(upstream_hex)?;
    let head_oid = parse_oid_hex(head_hex)?;
    let base_oid = find_merge_base(dirs, &up_oid, &head_oid).unwrap_or(up_oid);
    let (base_tree_oid, _) = read_commit_tree_and_parents(dirs, &base_oid)?;
    let (head_tree_oid, _) = read_commit_tree_and_parents(dirs, &head_oid)?;
    let base_tree = read_tree_recursive(dirs, &base_tree_oid)?;
    let head_tree = read_tree_recursive(dirs, &head_tree_oid)?;

    let mut out = Vec::new();
    for (p, b_oid) in &base_tree {
        match head_tree.get(p) {
            None => out.push(ChangedEntry {
                status: "D".to_owned(),
                path: p.clone(),
            }),
            Some(h_oid) if h_oid != b_oid => out.push(ChangedEntry {
                status: "M".to_owned(),
                path: p.clone(),
            }),
            _ => {}
        }
    }
    for p in head_tree.keys() {
        if !base_tree.contains_key(p) {
            out.push(ChangedEntry {
                status: "A".to_owned(),
                path: p.clone(),
            });
        }
    }
    Some((oid_hex(&base_oid), out))
}

pub fn has_real_content_change(
    dirs: &GitDirs,
    base_commit_hex: &str,
    rel_path: &str,
    target_commit_hex: Option<&str>,
    comment_prefix: Option<&str>,
) -> bool {
    let Some(base_oid) = parse_oid_hex(base_commit_hex) else {
        return true;
    };
    let Some((base_tree_oid, _)) = read_commit_tree_and_parents(dirs, &base_oid) else {
        return true;
    };
    let Some(base_tree) = read_tree_recursive(dirs, &base_tree_oid) else {
        return true;
    };
    let old_bytes = base_tree
        .get(rel_path)
        .and_then(|oid| read_object(dirs, oid))
        .map(|(_, data)| data)
        .unwrap_or_default();

    let new_bytes = match target_commit_hex {
        Some(t_hex) => {
            let Some(t_oid) = parse_oid_hex(t_hex) else {
                return true;
            };
            let Some((t_tree_oid, _)) = read_commit_tree_and_parents(dirs, &t_oid) else {
                return true;
            };
            let Some(t_tree) = read_tree_recursive(dirs, &t_tree_oid) else {
                return true;
            };
            t_tree
                .get(rel_path)
                .and_then(|oid| read_object(dirs, oid))
                .map(|(_, d)| d)
                .unwrap_or_default()
        }
        None => {
            let full = dirs
                .repo_root
                .join(rel_path.replace('/', std::path::MAIN_SEPARATOR_STR));
            fs::read(full).unwrap_or_default()
        }
    };
    let (old_text, new_text) = (
        String::from_utf8_lossy(&old_bytes),
        String::from_utf8_lossy(&new_bytes),
    );
    diff_lines_has_real_change(
        &old_text.lines().collect::<Vec<_>>(),
        &new_text.lines().collect::<Vec<_>>(),
        comment_prefix,
    )
}

fn diff_lines_has_real_change(
    old_lines: &[&str],
    new_lines: &[&str],
    comment_prefix: Option<&str>,
) -> bool {
    let is_real = |line: &str| {
        let t = line.trim();
        !t.is_empty() && !comment_prefix.is_some_and(|pref| t.starts_with(pref))
    };
    if old_lines.len() + new_lines.len() > MAX_LINE_DIFF_LINES {
        let old_r: Vec<&str> = old_lines.iter().copied().filter(|l| is_real(l)).collect();
        let new_r: Vec<&str> = new_lines.iter().copied().filter(|l| is_real(l)).collect();
        return old_r != new_r;
    }
    let (n, m) = (old_lines.len(), new_lines.len());
    let mut dp = vec![vec![0u32; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if old_lines[i] == new_lines[j] {
                dp[i + 1][j + 1] + 1
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if old_lines[i] == new_lines[j] {
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            if is_real(old_lines[i]) {
                return true;
            }
            i += 1;
        } else {
            if is_real(new_lines[j]) {
                return true;
            }
            j += 1;
        }
    }
    old_lines[i..].iter().any(|l| is_real(l)) || new_lines[j..].iter().any(|l| is_real(l))
}

fn worktree_matches_index_stat(full: &Path, entry: &IndexEntry) -> bool {
    let Ok(meta) = fs::metadata(full) else {
        return false;
    };
    let Ok(modified) = meta.modified() else {
        return false;
    };
    let Ok(dur) = modified.duration_since(std::time::UNIX_EPOCH) else {
        return false;
    };
    meta.len() == u64::from(entry.size) && dur.as_secs() == u64::from(entry.mtime_sec)
}

fn walk_worktree(repo_root: &Path, git_dir: &Path) -> BTreeSet<String> {
    let ignore_set = load_gitignore(repo_root, git_dir);
    let mut files = BTreeSet::new();
    let walker = WalkDir::new(repo_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let Ok(rel) = e.path().strip_prefix(repo_root) else {
                return false;
            };
            let rel_str = rel.to_string_lossy().replace('\\', "/");
            rel_str != ".git"
                && !rel_str.starts_with(".git/")
                && !ignore_set.as_ref().is_some_and(|gs| gs.is_match(&rel_str))
        });
    for entry in walker.flatten() {
        if entry.file_type().is_file()
            && let Ok(rel) = entry.path().strip_prefix(repo_root)
        {
            files.insert(rel.to_string_lossy().replace('\\', "/"));
        }
    }
    files
}

fn load_gitignore(repo_root: &Path, git_dir: &Path) -> Option<GlobSet> {
    let mut builder = GlobSetBuilder::new();
    let mut count = 0usize;
    for path in [
        repo_root.join(".gitignore"),
        git_dir.join("info").join("exclude"),
    ] {
        let Ok(content) = fs::read_to_string(path) else {
            continue;
        };
        for raw in content.lines() {
            let line = raw.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with('!') {
                continue;
            }
            let cleaned = line.trim_end_matches('/');
            if cleaned.is_empty() {
                continue;
            }
            let pat = if let Some(a) = cleaned.strip_prefix('/') {
                a.to_owned()
            } else if cleaned.contains('/') {
                cleaned.to_owned()
            } else {
                format!("**/{cleaned}")
            };
            if let Ok(g) = Glob::new(&pat) {
                builder.add(g);
                count += 1;
            }
            if !cleaned.contains('/')
                && let Ok(g2) = Glob::new(cleaned)
            {
                builder.add(g2);
                count += 1;
            }
        }
    }
    if count == 0 {
        None
    } else {
        builder.build().ok()
    }
}

fn find_merge_base(dirs: &GitDirs, a: &[u8; 20], b: &[u8; 20]) -> Option<[u8; 20]> {
    let (mut ancestors_a, mut q) = (HashSet::new(), VecDeque::from([*a]));
    while let Some(cur) = q.pop_front() {
        if !ancestors_a.insert(cur) || ancestors_a.len() > MAX_ANCESTOR_VISITS {
            continue;
        }
        if let Some((_, parents)) = read_commit_tree_and_parents(dirs, &cur) {
            q.extend(parents);
        }
    }
    let (mut seen_b, mut qb) = (HashSet::new(), VecDeque::from([*b]));
    while let Some(cur) = qb.pop_front() {
        if ancestors_a.contains(&cur) {
            return Some(cur);
        }
        if !seen_b.insert(cur) || seen_b.len() > MAX_ANCESTOR_VISITS {
            continue;
        }
        if let Some((_, parents)) = read_commit_tree_and_parents(dirs, &cur) {
            qb.extend(parents);
        }
    }
    None
}

fn read_commit_tree_and_parents(
    dirs: &GitDirs,
    commit_oid: &[u8; 20],
) -> Option<([u8; 20], Vec<[u8; 20]>)> {
    let (kind, data) = read_object(dirs, commit_oid)?;
    if kind != "commit" {
        return None;
    }
    let (mut tree_oid, mut parents) = (None, Vec::new());
    for line in String::from_utf8_lossy(&data).lines() {
        if line.is_empty() {
            break;
        }
        if let Some(h) = line.strip_prefix("tree ") {
            tree_oid = parse_oid_hex(h);
        } else if let Some(h) = line.strip_prefix("parent ")
            && let Some(p) = parse_oid_hex(h)
        {
            parents.push(p);
        }
    }
    Some((tree_oid?, parents))
}

fn read_tree_recursive(dirs: &GitDirs, tree_oid: &[u8; 20]) -> Option<BTreeMap<String, [u8; 20]>> {
    let mut map = BTreeMap::new();
    walk_tree_into(dirs, tree_oid, "", &mut map, 0)?;
    Some(map)
}

fn walk_tree_into(
    dirs: &GitDirs,
    tree_oid: &[u8; 20],
    prefix: &str,
    out: &mut BTreeMap<String, [u8; 20]>,
    depth: usize,
) -> Option<()> {
    if depth > 64 {
        return None;
    }
    let (kind, data) = read_object(dirs, tree_oid)?;
    if kind != "tree" {
        return None;
    }
    let mut pos = 0usize;
    while pos < data.len() {
        let space = data[pos..].iter().position(|&b| b == b' ')?;
        let mode = std::str::from_utf8(&data[pos..pos + space]).ok()?;
        pos += space + 1;
        let nul = data[pos..].iter().position(|&b| b == 0)?;
        let name = String::from_utf8_lossy(&data[pos..pos + nul]).into_owned();
        pos += nul + 1;
        let mut oid = [0u8; 20];
        oid.copy_from_slice(data.get(pos..pos + 20)?);
        pos += 20;
        let full_path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        if mode == "40000" || mode == "040000" {
            walk_tree_into(dirs, &oid, &full_path, out, depth + 1)?;
        } else if mode != "160000" {
            out.insert(full_path, oid);
        }
    }
    Some(())
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/git_ro.rs"]
mod coverage_tests;
