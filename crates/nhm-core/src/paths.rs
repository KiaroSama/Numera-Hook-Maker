use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;

const MAX_CANONICAL_HOPS: usize = 63;
const PRUNE_MARKER_FILES: &[&str] = &["pyvenv.cfg", "CACHEDIR.TAG"];

static ENV_VAR_PATTERN: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"%([^%]+)%").ok());

/// Expands `%VAR%` environment placeholders, matching Windows `ExpandEnvironmentVariables`.
fn expand_env_vars(input: &str) -> String {
    if !input.contains('%') {
        return input.to_string();
    }
    let Some(re) = ENV_VAR_PATTERN.as_ref() else {
        return input.to_string();
    };
    re.replace_all(input, |caps: &regex::Captures<'_>| {
        let name = &caps[1];
        if let Ok(val) = std::env::var(name) {
            return val;
        }
        if cfg!(windows)
            && let Some((_, val)) = std::env::vars().find(|(k, _)| k.eq_ignore_ascii_case(name))
        {
            return val;
        }
        caps[0].to_string()
    })
    .into_owned()
}

/// Strips NT `\??\` / `\\??\` and Win32 `\\?\` prefixes via `dunce`.
fn strip_nt_and_verbatim_prefix(raw: &str) -> PathBuf {
    let without_nt = raw
        .strip_prefix(r"\\??\")
        .or_else(|| raw.strip_prefix(r"\??\"))
        .unwrap_or(raw);
    let simplified = dunce::simplified(Path::new(without_nt));
    simplified.to_path_buf()
}

fn path_root_len(path: &str) -> usize {
    let bytes = path.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && (bytes[2] == b'\\' || bytes[2] == b'/')
    {
        return 3;
    }
    if let Some(rest) = path.strip_prefix(r"\\").or_else(|| path.strip_prefix("//")) {
        let mut parts = rest.split(['\\', '/']).filter(|s| !s.is_empty());
        if let (Some(server), Some(share)) = (parts.next(), parts.next()) {
            return 2 + server.len() + 1 + share.len();
        }
        return 2;
    }
    if path.starts_with('/') || path.starts_with('\\') {
        return 1;
    }
    0
}

/// Trims trailing directory separators unless the path is a filesystem root.
pub fn trim_directory_path(path: &str) -> String {
    let root_len = path_root_len(path);
    if path.len() <= root_len {
        return path.to_string();
    }
    let trimmed = path.trim_end_matches(['\\', '/']);
    if trimmed.len() < root_len {
        path[..root_len].to_string()
    } else {
        trimmed.to_string()
    }
}

/// Lexically resolves `.` and `..` components relative to `current_dir()` without hitting disk.
fn lexical_full_path(raw: &str) -> String {
    let sep = if cfg!(windows) { '\\' } else { '/' };
    let cleaned_prefix = strip_nt_and_verbatim_prefix(raw);
    let mut text = cleaned_prefix.to_string_lossy().into_owned();
    if cfg!(windows) {
        text = text.replace('/', "\\");
    }

    let base_path = if Path::new(&text).is_absolute() {
        PathBuf::from(&text)
    } else {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(&text),
            Err(_) => PathBuf::from(&text),
        }
    };

    let mut prefix_part: Option<String> = None;
    let mut has_root = false;
    let mut segments: Vec<String> = Vec::new();

    for comp in base_path.components() {
        match comp {
            Component::Prefix(p) => {
                prefix_part = Some(p.as_os_str().to_string_lossy().into_owned());
            }
            Component::RootDir => {
                has_root = true;
            }
            Component::CurDir => {}
            Component::ParentDir => {
                let _ = segments.pop();
            }
            Component::Normal(s) => {
                segments.push(s.to_string_lossy().into_owned());
            }
        }
    }

    let mut out = String::new();
    if let Some(pref) = prefix_part {
        let simp = dunce::simplified(Path::new(&pref));
        out.push_str(&simp.to_string_lossy());
    }
    if has_root {
        out.push(sep);
    }
    for (idx, seg) in segments.iter().enumerate() {
        if idx > 0 {
            out.push(sep);
        }
        out.push_str(seg);
    }
    if out.is_empty() { sep.to_string() } else { out }
}

/// Normalizes a path by expanding `%ENV%` variables, resolving `.`/`..` lexically, and trimming trailing separators.
pub fn normalize_path(path: &str) -> String {
    if path.trim().is_empty() {
        return String::new();
    }
    let expanded = expand_env_vars(path);
    let full = lexical_full_path(&expanded);
    trim_directory_path(&full)
}

#[cfg(windows)]
fn is_directory_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    let attrs = meta.file_attributes();
    meta.file_type().is_symlink()
        || ((attrs & FILE_ATTRIBUTE_REPARSE_POINT) != 0 && (attrs & FILE_ATTRIBUTE_DIRECTORY) != 0)
}

#[cfg(not(windows))]
fn is_directory_reparse_point(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Returns the target of a directory symlink or NTFS junction, stripping `\??\` and `\\?\`.
fn get_directory_link_target(path: &Path) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !is_directory_reparse_point(&meta) {
        return None;
    }
    let target = std::fs::read_link(path).ok()?;
    let target_str = target.to_string_lossy();
    let cleaned = strip_nt_and_verbatim_prefix(&target_str);
    let text = cleaned.to_string_lossy().into_owned();
    if text.trim().is_empty() {
        None
    } else {
        Some(text)
    }
}

/// Resolves directory symlinks and NTFS junctions segment-by-segment up to 63 hops without failing on missing tails or broken links.
pub fn resolve_real_directory_path(path: &str) -> String {
    if path.trim().is_empty() {
        return path.to_string();
    }
    let text = normalize_path(path);
    if text.is_empty() {
        return path.to_string();
    }

    let mut current = text.clone();
    let mut hops: usize = 0;

    loop {
        let root_len = path_root_len(&current);
        if root_len == 0 || root_len > current.len() {
            return text;
        }
        let root = &current[..root_len];
        let rest = &current[root_len..];
        let parts: Vec<&str> = rest.split(['\\', '/']).filter(|s| !s.is_empty()).collect();

        let mut prefix = PathBuf::from(root);
        let mut restarted = false;

        for (i, part) in parts.iter().enumerate() {
            let candidate = prefix.join(part);
            if let Some(target_raw) = get_directory_link_target(&candidate) {
                hops += 1;
                if hops > MAX_CANONICAL_HOPS {
                    return text;
                }
                let target_path = if Path::new(&target_raw).is_absolute() {
                    PathBuf::from(&target_raw)
                } else {
                    prefix.join(&target_raw)
                };
                let mut next = PathBuf::from(lexical_full_path(&target_path.to_string_lossy()));
                for tail in &parts[i + 1..] {
                    next.push(tail);
                }
                current = trim_directory_path(&lexical_full_path(&next.to_string_lossy()));
                restarted = true;
                break;
            }

            if !candidate.is_dir() {
                let mut resolved_tail = candidate;
                for tail in &parts[i + 1..] {
                    resolved_tail.push(tail);
                }
                return trim_directory_path(&resolved_tail.to_string_lossy());
            }
            prefix = candidate;
        }

        if !restarted {
            return trim_directory_path(&prefix.to_string_lossy());
        }
    }
}

/// Typed helper returning `true` when `candidate` equals or sits inside `parent`.
pub fn is_path_inside(candidate: &str, parent: &str) -> bool {
    let candidate_path = normalize_path(candidate);
    let parent_path = normalize_path(parent);
    if candidate_path.is_empty() || parent_path.is_empty() {
        return false;
    }

    let equal = if cfg!(windows) {
        candidate_path.to_lowercase() == parent_path.to_lowercase()
    } else {
        candidate_path == parent_path
    };
    if equal {
        return true;
    }

    let sep = if cfg!(windows) { '\\' } else { '/' };
    let prefix = if parent_path.ends_with(sep) {
        parent_path
    } else {
        format!("{parent_path}{sep}")
    };

    if cfg!(windows) {
        let cand_lower = candidate_path.to_lowercase();
        let pref_lower = prefix.to_lowercase();
        cand_lower.starts_with(&pref_lower)
    } else {
        candidate_path.starts_with(&prefix)
    }
}

/// Returns the normalized raw path plus its symlink/junction-resolved path when distinct.
pub fn canonical_directory_candidates(path: &str) -> Vec<String> {
    let norm = normalize_path(path);
    if norm.is_empty() {
        return Vec::new();
    }
    let mut out = vec![norm.clone()];
    let is_win_drive = {
        let b = norm.as_bytes();
        b.len() >= 3
            && b[0].is_ascii_alphabetic()
            && b[1] == b':'
            && (b[2] == b'/' || b[2] == b'\\')
    };
    if cfg!(windows) || !is_win_drive {
        let resolved = resolve_real_directory_path(path);
        if !resolved.is_empty() {
            let same = if cfg!(windows) || is_win_drive {
                resolved.eq_ignore_ascii_case(&norm)
            } else {
                resolved == norm
            };
            if !same {
                out.push(resolved);
            }
        }
    }
    out
}

/// Returns `true` when `a` and `b` refer to the same directory directly or through symlinks/junctions.
pub fn same_directory_path(a: &str, b: &str) -> bool {
    let ca = canonical_directory_candidates(a);
    let cb = canonical_directory_candidates(b);
    ca.iter().any(|pa| {
        let is_win = {
            let bytes = pa.as_bytes();
            bytes.len() >= 3
                && bytes[0].is_ascii_alphabetic()
                && bytes[1] == b':'
                && (bytes[2] == b'/' || bytes[2] == b'\\')
        };
        cb.iter().any(|pb| {
            if cfg!(windows) || is_win {
                pa.eq_ignore_ascii_case(pb)
            } else {
                pa == pb
            }
        })
    })
}

/// Returns `true` when `candidate` equals or sits inside `parent`, comparing both raw and symlink-resolved forms.
pub fn is_path_inside_or_resolved(candidate: &str, parent: &str) -> bool {
    let cc = canonical_directory_candidates(candidate);
    let cp = canonical_directory_candidates(parent);
    cc.iter().any(|c| cp.iter().any(|p| is_path_inside(c, p)))
}

/// Port of `Test-PathInside` (`hooks/_hooklib.ps1:34`).
pub fn test_path_inside(candidate: String, parent: String) -> Result<serde_json::Value, String> {
    Ok(serde_json::Value::Bool(is_path_inside(&candidate, &parent)))
}

#[cfg(windows)]
pub fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
    meta.file_type().is_symlink() || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
}

#[cfg(not(windows))]
pub fn is_reparse_point(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}

/// Returns `true` when `path` is a real directory containing `pyvenv.cfg` or `CACHEDIR.TAG`, never probing reparse points.
pub fn test_is_marker_pruned_directory(path: &str) -> bool {
    if path.trim().is_empty() {
        return false;
    }
    let dir = Path::new(path);
    let Ok(meta) = std::fs::symlink_metadata(dir) else {
        return false;
    };
    if is_reparse_point(&meta) {
        return false;
    }
    PRUNE_MARKER_FILES
        .iter()
        .any(|marker| dir.join(marker).is_file())
}

/// Walks upward from `path` looking for a `.git` directory or file without spawning `git`.
pub fn find_git_project_root(path: &str) -> String {
    if path.trim().is_empty() {
        return path.to_string();
    }
    let start_raw = strip_nt_and_verbatim_prefix(path);
    let start = if start_raw.is_file() {
        start_raw
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or(start_raw)
    } else {
        start_raw
    };

    let ceilings = std::env::var_os("GIT_CEILING_DIRECTORIES")
        .map(|value| std::env::split_paths(&value).collect::<Vec<_>>())
        .unwrap_or_default();
    for ancestor in start.ancestors() {
        if ancestor != start
            && ceilings.iter().any(|path| {
                if cfg!(windows) {
                    let norm = |p: &Path| {
                        trim_directory_path(&normalize_path(
                            &dunce::simplified(p).to_string_lossy(),
                        ))
                        .to_lowercase()
                    };
                    norm(path) == norm(ancestor)
                } else {
                    path == ancestor
                }
            })
        {
            break;
        }
        let git_marker = ancestor.join(".git");
        if std::fs::symlink_metadata(&git_marker).is_ok() {
            let simplified = dunce::simplified(ancestor);
            let mut text = simplified.to_string_lossy().into_owned();
            if cfg!(windows) {
                text = text.replace('/', "\\");
            }
            return trim_directory_path(&text);
        }
    }
    path.to_string()
}

/// Port of `Resolve-HookProjectRoot` (`hooks/_scope.ps1:210`), walking upward for `.git` without spawning `git`.
pub fn resolve_hook_project_root(path: String) -> Result<serde_json::Value, String> {
    Ok(serde_json::Value::String(find_git_project_root(&path)))
}

/// Check existing ancestors before creating a state directory. A dangling link
/// must not be mistaken for a missing child of an ordinary directory.
pub fn check_state_file(path: &Path) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    if path.file_name().is_none()
        || path
            .components()
            .any(|c| c == std::path::Component::ParentDir)
    {
        return Err(Error::new(ErrorKind::InvalidInput, "invalid state path"));
    }
    let absolute = std::path::absolute(path)?;
    for (i, part) in absolute.ancestors().enumerate() {
        match std::fs::symlink_metadata(part) {
            Ok(m) if !is_reparse_point(&m) && if i == 0 { m.is_file() } else { m.is_dir() } => {}
            Ok(_) => {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    "unexpected state file or directory type",
                ));
            }
            Err(e) if e.kind() == ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

/// Shared hook state directory: explicit local app data, then the platform data directory.
pub fn hookmaker_state_dir(data_local_dir: impl FnOnce() -> Option<PathBuf>) -> Option<PathBuf> {
    let base = std::env::var("LOCALAPPDATA")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(data_local_dir)?;
    Some(base.join("HookMaker").join("state"))
}
