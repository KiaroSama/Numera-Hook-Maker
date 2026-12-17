//! Link-aware canonical project directory path identity.
//!
//! Delegates real-directory symlink/junction resolution to `nhm_core::paths` and
//! provides platform-aware equality and canonical lookup keys.

use nhm_core::paths::{
    normalize_path, resolve_real_directory_path as core_resolve, trim_directory_path,
};
use nhm_protocol::scope::is_reparse_or_symlink;
use std::fs;
use std::path::Path;

/// Returns true if `path` or any existing ancestor is a reparse point or symlink.
pub fn path_has_reparse_component(path: &Path) -> bool {
    let mut current = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    loop {
        if current.exists() && is_reparse_or_symlink(&current) {
            return true;
        }
        let Some(parent) = current.parent() else {
            break;
        };
        if parent == current {
            break;
        }
        current = parent.to_path_buf();
    }
    false
}

/// Strictly reads a UTF-8 file up to `max_bytes`, failing cleanly on oversize or invalid UTF-8.
pub fn read_utf8_strict(path: &Path, max_bytes: u64) -> Result<String, String> {
    let meta = fs::metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() {
        return Err("Target path is not a regular file.".to_owned());
    }
    if meta.len() > max_bytes {
        return Err(format!("File exceeds maximum {max_bytes} byte limit."));
    }
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    String::from_utf8(bytes).map_err(|e| format!("Invalid UTF-8 content: {e}"))
}

/// Resolves symlinks/junctions when the directory exists, falling back cleanly to
/// normalized textual path resolution for missing tails.
pub fn resolve_real_directory_path(path: &str) -> String {
    core_resolve(path)
}

/// Resolves symlinks/junctions and Windows 8.3 short paths (e.g. `RUNNER~1` -> `runneradmin`)
/// for an existing directory, falling back to `resolve_real_directory_path`.
pub fn canonical_physical_dir(path: &str) -> String {
    let resolved = resolve_real_directory_path(path);
    match dunce::canonicalize(Path::new(&resolved)) {
        Ok(canon) => trim_trailing_dir_sep(&canon.to_string_lossy()),
        Err(_) => resolved,
    }
}

pub fn canonical_path_key(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    let resolved = trim_directory_path(&core_resolve(trimmed));
    #[cfg(windows)]
    {
        resolved.to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        resolved
    }
}

/// True when `path` is a different spelling that resolves to `real_path`.
pub fn is_path_alias_of(path: &str, real_path: &str) -> bool {
    let resolved = resolve_real_directory_path(path);
    let real_trimmed = trim_trailing_dir_sep(real_path);
    if !paths_equal_platform(&resolved, &real_trimmed) {
        return false;
    }
    let plain = trim_trailing_dir_sep(&normalize_path(path));
    !paths_equal_platform(&plain, &resolved)
}

pub fn trim_trailing_dir_sep(path: &str) -> String {
    trim_directory_path(&normalize_path(path))
}

pub fn paths_equal_platform(a: &str, b: &str) -> bool {
    let left = trim_trailing_dir_sep(a);
    let right = trim_trailing_dir_sep(b);
    #[cfg(windows)]
    {
        left.eq_ignore_ascii_case(&right)
    }
    #[cfg(not(windows))]
    {
        left == right
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trims_trailing_separators_preserving_drive_roots() {
        #[cfg(not(windows))]
        assert_eq!(trim_trailing_dir_sep("/"), "/");
        #[cfg(windows)]
        assert!(trim_trailing_dir_sep("g:/").eq_ignore_ascii_case("g:\\"));
        assert!(!trim_trailing_dir_sep("g:/tmp/demo/").ends_with(['\\', '/']));
    }
}
