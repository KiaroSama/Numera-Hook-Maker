//! Physical path resolution and bounded install queries (`hooks/Install-Location-Check/_physicalpath.ps1`).

use crate::ci_status_check::api::capture_command;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use nhm_core::hash::short_hash;
use nhm_core::paths::resolve_real_directory_path;

/// Returns the normalized uppercase system drive (e.g. `C:`).
pub fn get_install_system_drive() -> String {
    let drive = std::env::var("SystemDrive")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "C:".to_owned());
    drive.trim_end_matches('\\').to_ascii_uppercase()
}

/// Resolves directory junctions and symlinks across all existing components (`Resolve-PhysicalPath`).
pub fn resolve_physical_path(path: &str) -> String {
    resolve_real_directory_path(path)
}

/// Checks whether `physical_path` resides on the system drive (`Test-OnSystemDrive`).
pub fn test_on_system_drive(physical_path: &str) -> bool {
    let drive = get_install_system_drive();
    physical_path
        .get(..drive.len())
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(&drive))
}

struct PrefixQuery {
    executable: PathBuf,
    selector: Option<String>,
    safe_path: std::ffi::OsString,
    kind: &'static str,
}

impl PrefixQuery {
    fn validate(
        kind: &str,
        program: &str,
        arguments: &[String],
        project_root: &Path,
    ) -> Option<Self> {
        let program = if cfg!(windows) {
            program.to_ascii_lowercase()
        } else {
            program.to_owned()
        };
        let name = match (kind, program.as_str()) {
            ("npm-prefix", "npm" | "npm.cmd" | "npm.exe") if arguments.is_empty() => "npm",
            ("python-prefix" | "python-user", "python" | "python.exe") => "python",
            ("python-prefix" | "python-user", "python3" | "python3.exe") => "python3",
            ("python-prefix" | "python-user", "py" | "py.exe") => "py",
            _ => return None,
        };
        let selector = if arguments.is_empty() {
            None
        } else if name == "py" && arguments.len() == 1 {
            static SELECTOR: std::sync::LazyLock<Option<regex::Regex>> =
                std::sync::LazyLock::new(|| {
                    regex::Regex::new(r"^-(?:V:)?[23](?:\.[0-9]{1,2})?(?:-32|-64)?$").ok()
                });
            let arg = &arguments[0];
            if !SELECTOR.as_ref().is_some_and(|re| re.is_match(arg)) {
                return None;
            }
            Some(arg.clone())
        } else {
            return None;
        };
        let extensions: &[&str] = if cfg!(windows) {
            &[".exe", ".cmd", ".bat", ".com"]
        } else {
            &[""]
        };
        let current = std::env::current_dir().ok()?;
        let root = fs::canonicalize(project_root).ok()?;
        let cwd = fs::canonicalize(current).ok()?;
        let paths = std::env::var_os("PATH")?;
        let allowed_dirs: Vec<_> = std::env::split_paths(&paths)
            .filter(|dir| dir.is_absolute())
            .filter_map(|dir| fs::canonicalize(dir).ok())
            .filter(|dir| !dir.starts_with(&root) && dir != &cwd)
            .collect();
        let safe_path = std::env::join_paths(&allowed_dirs).ok()?;
        let mut executable = None;
        'search: for dir in allowed_dirs {
            for ext in extensions {
                let candidate = dir.join(format!("{name}{ext}"));
                if let Ok(path) = fs::canonicalize(candidate)
                    && path.is_file()
                    && !path.starts_with(&root)
                    && path.parent() != Some(cwd.as_path())
                    && !nhm_protocol::scope::is_reparse_or_symlink(&path)
                {
                    executable = Some(path);
                    break 'search;
                }
            }
        }
        let kind = match kind {
            "npm-prefix" => "npm-prefix",
            "python-prefix" => "python-prefix",
            "python-user" => "python-user",
            _ => return None,
        };
        Some(Self {
            executable: executable?,
            selector,
            safe_path,
            kind,
        })
    }

    fn execute(&self, timeout_seconds: u64) -> Option<String> {
        let mut cmd = Command::new(&self.executable);
        cmd.current_dir(self.executable.parent()?)
            .env("PATH", &self.safe_path);
        match self.kind {
            "npm-prefix" => {
                cmd.env_remove("NODE_OPTIONS")
                    .env_remove("NODE_PATH")
                    .args(["config", "get", "prefix"]);
            }
            _ => {
                cmd.env_remove("PYTHONPATH").env_remove("PYTHONHOME");
                if let Some(selector) = &self.selector {
                    cmd.arg(selector);
                }
                let snippet = if self.kind == "python-prefix" {
                    "import sys; print(sys.prefix)"
                } else {
                    "import site; print(site.USER_BASE)"
                };
                cmd.args(["-I", "-c", snippet]);
            }
        }
        let (ok, _, text) = capture_command(&mut cmd, timeout_seconds, 65_536);
        if !ok {
            return None;
        }
        let result = text.lines().rfind(|line| !line.trim().is_empty())?.trim();
        valid_prefix(result).then(|| result.to_owned())
    }

    fn key(&self) -> String {
        query_key(
            self.kind,
            self.executable.to_str().unwrap_or(""),
            &self.selector.iter().cloned().collect::<Vec<_>>(),
        )
    }
}

/// Runs one bounded read-only prefix query.
pub fn invoke_install_location_query(
    kind: &str,
    program: &str,
    arguments: &[String],
    timeout_seconds: u64,
) -> Option<String> {
    PrefixQuery::validate(kind, program, arguments, &std::env::current_dir().ok()?)?
        .execute(timeout_seconds)
}

fn valid_prefix(value: &str) -> bool {
    Path::new(value).is_absolute() && !value.chars().any(char::is_control)
}

fn query_key(kind: &str, program: &str, arguments: &[String]) -> String {
    short_hash(&serde_json::json!([2, kind, program, arguments]).to_string())
}

/// Per-session cached query lookup (`Get-CachedInstallQuery`).
pub fn get_cached_install_query(
    cache_path: &Path,
    kind: &str,
    program: &str,
    arguments: &[String],
    timeout_seconds: u64,
) -> Option<String> {
    get_cached_install_query_for_project(
        cache_path,
        kind,
        program,
        arguments,
        timeout_seconds,
        &std::env::current_dir().ok()?,
    )
}

pub(super) fn get_cached_install_query_for_project(
    cache_path: &Path,
    kind: &str,
    program: &str,
    arguments: &[String],
    timeout_seconds: u64,
    project_root: &Path,
) -> Option<String> {
    let query = PrefixQuery::validate(kind, program, arguments, project_root)?;
    let key = query.key();
    let safe_file = |path: &Path| {
        nhm_core::paths::check_state_file(path).is_ok()
            && (fs::symlink_metadata(path).is_err()
                || nhm_core::verified_file::is_regular_single_link(path))
    };
    let lock_path = PathBuf::from(format!("{}.lock", cache_path.to_string_lossy()));
    if !safe_file(cache_path) || !safe_file(&lock_path) {
        return None;
    }
    let _lock = nhm_core::json_io::acquire_file_lock(cache_path, 500).ok()?;
    if !safe_file(cache_path) {
        return None;
    }
    if fs::metadata(cache_path).is_ok_and(|m| m.len() <= 1_048_576)
        && let Ok(raw) = fs::read_to_string(cache_path)
    {
        for line in raw.lines() {
            if let Some((k, v)) = line.split_once('\t')
                && k == key
                && valid_prefix(v)
            {
                return Some(v.to_owned());
            }
        }
    }
    let answer = query.execute(timeout_seconds)?;
    if let Some(parent) = cache_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if safe_file(cache_path)
        && let Ok(mut file) = fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(cache_path)
    {
        use std::io::Write;
        let _ = write!(file, "{key}\t{answer}\r\n");
    }
    Some(answer)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regression_ci165_location_cache() {
        let left = query_key("python-prefix", "python", &["one two".into()]);
        let right = query_key("python-prefix", "python", &["one".into(), "two".into()]);
        assert_ne!(left, right);
        assert_eq!(
            left,
            query_key("python-prefix", "python", &["one two".into()])
        );
        assert_ne!(
            left,
            query_key("python-user", "python", &["one two".into()])
        );
        assert!(!valid_prefix("partial"));
        let root = Path::new(".");
        for (kind, program, args) in [
            ("python-prefix", "evil.exe", Vec::new()),
            ("python-prefix", "./python", Vec::new()),
            (
                "python-prefix",
                "python",
                vec!["-c".into(), "malicious".into()],
            ),
            ("python-prefix", "py", vec!["-V:provider/launch".into()]),
        ] {
            assert!(PrefixQuery::validate(kind, program, &args, root).is_none());
        }
    }
}
