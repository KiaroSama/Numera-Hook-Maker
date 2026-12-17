//! Physical path resolution and bounded install queries (`hooks/Install-Location-Check/_physicalpath.ps1`).

use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};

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

fn dotnet_to_lower_invariant(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\u{0130}' | '\u{017F}' => out.push(ch),
            _ => out.extend(ch.to_lowercase()),
        }
    }
    out
}

/// Runs one bounded read-only prefix query (`Invoke-InstallLocationQuery`).
pub fn invoke_install_location_query(
    kind: &str,
    program: &str,
    arguments: &[String],
    _timeout_seconds: u64,
) -> Option<String> {
    let output = match kind {
        "npm-prefix" => Command::new("npm")
            .args(["config", "get", "prefix"])
            .stdin(Stdio::null())
            .output()
            .ok()?,
        "python-prefix" => {
            let mut cmd = Command::new(program);
            cmd.args(arguments)
                .args(["-c", "import sys; print(sys.prefix)"])
                .stdin(Stdio::null());
            cmd.output().ok()?
        }
        "python-user" => {
            let mut cmd = Command::new(program);
            cmd.args(arguments)
                .args(["-c", "import site; print(site.USER_BASE)"])
                .stdin(Stdio::null());
            cmd.output().ok()?
        }
        _ => return None,
    };
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let last = text.lines().rfind(|l| !l.trim().is_empty())?.trim();
    if last.is_empty() {
        None
    } else {
        Some(last.to_owned())
    }
}

/// Per-session cached query lookup (`Get-CachedInstallQuery`).
pub fn get_cached_install_query(
    cache_path: &Path,
    kind: &str,
    program: &str,
    arguments: &[String],
    timeout_seconds: u64,
) -> Option<String> {
    let key = short_hash(&dotnet_to_lower_invariant(&format!(
        "{kind}|{program}|{}",
        arguments.join(" ")
    )));
    if let Ok(raw) = fs::read_to_string(cache_path) {
        for line in raw.lines() {
            if let Some((k, v)) = line.split_once('\t')
                && k == key
            {
                return Some(v.to_owned());
            }
        }
    }
    let answer = invoke_install_location_query(kind, program, arguments, timeout_seconds)?;
    if let Some(parent) = cache_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    if let Ok(mut file) = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(cache_path)
    {
        use std::io::Write;
        let _ = write!(file, "{key}\t{answer}\r\n");
    }
    Some(answer)
}
