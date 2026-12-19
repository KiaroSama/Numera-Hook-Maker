//! Resolve the originally requested launcher without constructing shell text.

#[cfg(windows)]
use std::env;
use std::path::{Path, PathBuf};

pub(super) fn resolve(file: &str, working_directory: &Path) -> Result<PathBuf, String> {
    let path = Path::new(file);
    let path_like = file.contains('/') || (cfg!(windows) && file.contains('\\'));
    if path_like || path.has_root() || path.components().count() > 1 {
        let project_path = working_directory.join(path);
        for candidate in [project_path.as_path(), path] {
            if let Ok(absolute) = std::path::absolute(candidate)
                && absolute.is_file()
            {
                return Ok(absolute);
            }
        }
        // Never reinterpret a missing explicit path as a bare PATH lookup.
        return Err(format!(
            "Executable '{}' not found in {} or the caller directory.",
            path.display(),
            working_directory.display()
        ));
    }

    #[cfg(windows)]
    if let Some(resolved) = windows_path_lookup(file) {
        return Ok(resolved);
    }
    Ok(path.to_path_buf())
}

#[cfg(windows)]
fn windows_path_lookup(program: &str) -> Option<PathBuf> {
    const DEFAULT_EXTS: &[&str] = &[".EXE", ".CMD", ".BAT"];
    const STARTABLE: &[&str] = &[".COM", ".EXE", ".BAT", ".CMD"];
    let pathext = env::var("PATHEXT").unwrap_or_default();
    let mut extensions: Vec<_> = pathext
        .split(';')
        .map(str::trim)
        .filter(|ext| {
            STARTABLE
                .iter()
                .any(|known| known.eq_ignore_ascii_case(ext))
        })
        .collect();
    if extensions.is_empty() {
        extensions.extend_from_slice(DEFAULT_EXTS);
    }
    let explicit = Path::new(program).extension().is_some();
    let search = env::var_os("PATH")?;
    for directory in env::split_paths(&search).filter(|dir| !dir.as_os_str().is_empty()) {
        let candidates = if explicit {
            vec![directory.join(program)]
        } else {
            extensions
                .iter()
                .map(|ext| directory.join(format!("{program}{ext}")))
                .collect()
        };
        for candidate in candidates {
            if let Ok(absolute) = std::path::absolute(candidate)
                && absolute.is_file()
            {
                return Some(absolute);
            }
        }
    }
    None
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/guarded_program.rs"]
mod coverage_guarded_program;
