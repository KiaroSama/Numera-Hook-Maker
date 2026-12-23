//! Shared guarded test writer/reader identity and filename contract.

use crate::hash::{sha256_hex, short_hash};
use serde_json::Value;
use std::fs;
use std::path::{Path, PathBuf};

/// Use the same key for local markers and the fallback binding outside Git.
pub fn normalized_project_key(root: &str) -> String {
    if cfg!(windows) || root.is_empty() {
        short_hash(&root.to_lowercase())
    } else {
        format!("v2-{}", short_hash(root))
    }
}

pub fn state_dir(data_local_dir: impl FnOnce() -> Option<PathBuf>) -> PathBuf {
    std::env::var_os("HOOKMAKER_STATE_DIR")
        .filter(|value| !value.to_string_lossy().trim().is_empty())
        .map(PathBuf::from)
        .or_else(|| crate::paths::hookmaker_state_dir(data_local_dir))
        .unwrap_or_else(|| {
            #[cfg(unix)]
            {
                let uid = fs::symlink_metadata("/proc/self")
                    .ok()
                    .map(|m| {
                        use std::os::unix::fs::MetadataExt;
                        m.uid()
                    })
                    .unwrap_or(0);
                let dir = std::env::temp_dir()
                    .join(format!("HookMaker-{uid}"))
                    .join("state");
                if fs::symlink_metadata(&dir).is_err() && fs::create_dir_all(&dir).is_ok() {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o700));
                }
                dir
            }
            #[cfg(not(unix))]
            {
                std::env::temp_dir().join("HookMaker").join("state")
            }
        })
}

pub fn command_fingerprint(executable: &str, arguments: &[String]) -> String {
    let mut joined = executable.to_lowercase();
    for argument in arguments {
        joined.push('\0');
        joined.push_str(argument);
    }
    sha256_hex(joined.as_bytes())[..32].to_owned()
}

pub fn safe_run_id(run_id: &str) -> String {
    if !run_id.is_empty()
        && run_id.len() <= 64
        && run_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
    {
        run_id.to_owned()
    } else {
        format!("id-{}", sha256_hex(run_id.as_bytes()))
    }
}

pub fn state_path(state_dir: &Path, kind: &str, project_key: &str, run_id: &str) -> PathBuf {
    state_dir.join(format!(
        "TestRunGuard-{kind}-{project_key}-{}.json",
        safe_run_id(run_id)
    ))
}

pub fn filename_matches(name: &str, kind: &str, project_key: &str) -> bool {
    let prefix = format!("TestRunGuard-{kind}-{project_key}");
    name == format!("{prefix}.json")
        || (name.starts_with(&format!("{prefix}-")) && name.ends_with(".json"))
}

/// Lists canonical evidence and previous writer layouts for this one project.
/// Old layouts are accepted only after checking their document identity.
pub fn candidate_paths(
    state_dir: &Path,
    kind: &str,
    project_key: &str,
    project_root: Option<&str>,
) -> Result<Vec<PathBuf>, String> {
    let mut roots = vec![state_dir.to_path_buf()];
    let legacy_keys = project_root.map(|root| {
        let normalized = crate::paths::normalize_path(root);
        let former_hook_key = crate::hash::short_hash(&normalized.to_lowercase());
        let former_writer_key = crate::hash::short_hash(&normalized.to_ascii_lowercase());
        (former_hook_key, former_writer_key)
    });
    if project_root.is_some()
        && state_dir.ends_with(Path::new("HookMaker").join("state"))
        && let Some(base) = state_dir.parent().and_then(Path::parent)
    {
        roots.push(base.join("NumeraHookMaker").join("state"));
    }
    let mut paths = Vec::new();
    for root in roots {
        let entries = match fs::read_dir(&root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.to_string()),
        };
        for entry in entries {
            let entry = entry.map_err(|error| error.to_string())?;
            let name = entry.file_name();
            let name = name.to_string_lossy();
            let current = root == state_dir && filename_matches(&name, kind, project_key);
            let old = legacy_keys.as_ref().is_some_and(|(hook_key, writer_key)| {
                let legacy_prefix = match kind {
                    "result" => format!("TestCompletion-Result-{writer_key}-"),
                    "active" => format!("RunTestsGuarded-Active-{writer_key}-"),
                    _ => String::new(),
                };
                (root == state_dir && filename_matches(&name, kind, hook_key))
                    || (!legacy_prefix.is_empty()
                        && name.starts_with(&legacy_prefix)
                        && name.ends_with(".json"))
            });
            if current || old {
                paths.push(entry.path());
            }
        }
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

/// Checks a receipt's internal project/raw run identity against its discovered pathname.
pub fn document_matches(
    path: &Path,
    state_dir: &Path,
    kind: &str,
    project_key: &str,
    project_root: Option<&str>,
    doc: &Value,
) -> bool {
    let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
        return false;
    };
    let current = path.parent() == Some(state_dir) && filename_matches(name, kind, project_key);
    let run = doc.get("runId").and_then(Value::as_str).unwrap_or("");
    let key = doc.get("projectKey").and_then(Value::as_str).unwrap_or("");
    if doc.get("schema").and_then(Value::as_i64) == Some(3) {
        return current
            && !run.is_empty()
            && key == project_key
            && state_path(state_dir, kind, project_key, run) == path;
    }
    if current {
        return true;
    }
    let Some(project_root) = project_root else {
        return false;
    };
    let Some(recorded_root) = doc.get("workingDirectory").and_then(Value::as_str) else {
        return false;
    };
    let actual = crate::paths::normalize_path(recorded_root);
    let wanted = crate::paths::normalize_path(project_root);
    if if cfg!(windows) {
        !actual.eq_ignore_ascii_case(&wanted)
    } else {
        actual != wanted
    } {
        return false;
    }
    let old_safe: String = run
        .to_ascii_lowercase()
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    let old_safe = if old_safe.is_empty() {
        crate::hash::short_hash(run)
    } else {
        old_safe
    };
    let old_writer_key = sha256_hex(wanted.to_ascii_lowercase().as_bytes());
    !run.is_empty()
        && (name
            == format!(
                "TestCompletion-Result-{}-{old_safe}.json",
                &old_writer_key[..10]
            )
            || name
                == format!(
                    "RunTestsGuarded-Active-{}-{old_safe}.json",
                    &old_writer_key[..10]
                )
            || name
                == format!(
                    "TestRunGuard-{kind}-{}-{old_safe}.json",
                    crate::hash::short_hash(&wanted.to_lowercase())
                ))
}
