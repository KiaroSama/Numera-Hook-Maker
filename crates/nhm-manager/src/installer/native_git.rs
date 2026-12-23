//! Native `.git/hooks/pre-push` wrapper generation and repository installation.

use crate::path_canonical::{canonical_physical_dir, paths_equal_platform};
use crate::registry::model::NativeGitSubrecord;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub const PRE_PUSH_MARKER: &str = "# Numera Hook Maker: Ignore-Rules-Check";
pub const LEGACY_PRE_PUSH_MARKER: &str = "# Hook Maker: Ignore-Rules-Check";
pub const CHAIN_STAGES: &[(&str, &str)] = &[
    ("Ignore-Rules-Check", "Ignore"),
    ("Secrets-Check", "Secrets"),
    ("Utf8-Encoding-Check", "UTF8"),
];

pub fn build_pre_push_wrapper_body(binary_path: &str) -> String {
    build_stage_wrapper(binary_path, &[])
}

pub(crate) fn build_stage_wrapper(binary_path: &str, stages: &[String]) -> String {
    let exe = binary_path
        .replace('\\', "/")
        .replace('"', "\\\"")
        .replace('$', "\\$")
        .replace('`', "\\`");
    let mut lines = vec![
        "#!/bin/sh".to_owned(),
        PRE_PUSH_MARKER.to_owned(),
        "STDIN_FILE=$(mktemp \"${TMPDIR:-/tmp}/hookmaker-prepush.XXXXXX\") || exit 1".to_owned(),
        "trap 'rm -f \"$STDIN_FILE\"' EXIT".to_owned(),
        "cat > \"$STDIN_FILE\"".to_owned(),
    ];
    for (hook_name, label) in CHAIN_STAGES {
        if !stages.is_empty() && !stages.iter().any(|s| s == hook_name) {
            continue;
        }
        lines.push(format!(
            "printf '%s\\n' '[Numera Hook Maker] pre-push: {label}' >&2"
        ));
        lines.push(format!(
            "\"{exe}\" hook {hook_name} --git-pre-push < \"$STDIN_FILE\" || exit $?"
        ));
    }
    lines.push("if [ -f \"$0.hookmaker-existing\" ]; then".to_owned());
    lines.push("  \"$0.hookmaker-existing\" \"$@\" < \"$STDIN_FILE\"".to_owned());
    lines.push("fi".to_owned());
    lines.join("\n") + "\n"
}

pub fn compare_pre_push_wrapper_body(expected: &str, actual: &str) -> bool {
    expected.replace("\r\n", "\n") == actual.replace("\r\n", "\n")
}

/// Installs `.git/hooks/pre-push` ONLY when `project_root` is the enclosing repository's
/// own `--show-toplevel`, preserving any non-NHM user pre-push hook atomically.
pub fn install_ignore_pre_push(
    friendly_name: &str,
    project_root: &Path,
    binary_path: &str,
    prior_native: Option<&NativeGitSubrecord>,
) -> Result<Option<NativeGitSubrecord>, String> {
    if !friendly_name.eq_ignore_ascii_case("Ignore-Rules-Check") {
        return Ok(None);
    }

    let Some(hooks_path) = project_hooks_dir(project_root) else {
        return Ok(None);
    };
    let top_level = project_root.to_string_lossy();
    fs::create_dir_all(&hooks_path).map_err(|e| e.to_string())?;

    let pre_push = hooks_path.join("pre-push");
    if crate::path_canonical::path_has_reparse_component(&pre_push) || pre_push.is_symlink() {
        return Err("Linked pre-push wrapper.".into());
    }
    let _guard = nhm_core::json_io::acquire_file_lock(&pre_push, 2000)?;
    let previous = hooks_path.join("pre-push.hookmaker-existing");
    if crate::path_canonical::path_has_reparse_component(&previous)
        || previous.is_symlink()
        || previous.exists() && !previous.is_file()
    {
        return Err("Invalid preserved pre-push hook. Manual review required.".into());
    }
    if let Some(native) = prior_native {
        preserved_hook_state(&pre_push, native)?;
    } else if previous.try_exists().map_err(|e| e.to_string())? {
        return Err("Untracked pre-push backup. Manual review required.".into());
    }
    let mut preserve_existing = false;
    if pre_push.exists() && !pre_push.is_file() {
        return Err("Existing pre-push is not a regular file.".into());
    }
    if pre_push.is_file() {
        let bytes = fs::read(&pre_push).map_err(|e| e.to_string())?;
        let current = String::from_utf8_lossy(&bytes);
        if !current.contains(PRE_PUSH_MARKER) && !current.contains(LEGACY_PRE_PUSH_MARKER) {
            if previous.exists() {
                return Err(format!(
                    "Cannot preserve existing pre-push hook because '{}' already exists.",
                    previous.display()
                ));
            }
            preserve_existing = true;
        }
    }

    let previous_preserved = previous.is_file() || preserve_existing;

    let stages = prior_native
        .filter(|n| n.expected_stages.iter().any(|s| s == "Ignore-Rules-Check"))
        .map_or_else(
            || CHAIN_STAGES.iter().map(|(h, _)| h.to_string()).collect(),
            |n| n.expected_stages.clone(),
        );
    let body = build_stage_wrapper(binary_path, &stages);
    let mut staged = tempfile::NamedTempFile::new_in(&hooks_path).map_err(|e| e.to_string())?;
    std::io::Write::write_all(&mut staged, body.as_bytes()).map_err(|e| e.to_string())?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let permissions = fs::Permissions::from_mode(0o755);
        staged
            .as_file()
            .set_permissions(permissions)
            .map_err(|e| e.to_string())?;
    }
    staged.as_file().sync_all().map_err(|e| e.to_string())?;
    if preserve_existing {
        fs::rename(&pre_push, &previous).map_err(|e| e.to_string())?;
    }
    if let Err(error) = staged.persist(&pre_push) {
        if preserve_existing {
            fs::rename(&previous, &pre_push).map_err(|restore| {
                format!("Could not publish pre-push: {error}; restore preserved hook: {restore}")
            })?;
        }
        return Err(error.to_string());
    }

    Ok(Some(NativeGitSubrecord {
        installed: true,
        repository_root: top_level.replace('\\', "/"),
        hooks_path: hooks_path.to_string_lossy().replace('\\', "/"),
        wrapper_path: pre_push.to_string_lossy().replace('\\', "/"),
        expected_stages: stages,
        previous_hook_path: if previous_preserved {
            previous.to_string_lossy().replace('\\', "/")
        } else {
            String::new()
        },
        previous_hook_preserved: previous_preserved,
        extra: Default::default(),
    }))
}

/// ID migration may rebind client settings, but must not adopt or replace a user hook.
pub(crate) fn unchanged_for_migration(
    project: &Path,
    binary: &str,
    prior: Option<&NativeGitSubrecord>,
) -> Result<Option<NativeGitSubrecord>, String> {
    let Some(dir) = project_hooks_dir(project) else {
        return if prior.is_none() {
            Ok(None)
        } else {
            Err("Cannot verify native owner during migration.".into())
        };
    };
    let wrapper = dir.join("pre-push");
    let native = prior
        .filter(|p| p.installed)
        .ok_or("Native ownership must be established before migration.")?;
    nhm_core::paths::check_state_file(&wrapper).map_err(|e| e.to_string())?;
    let _guard = nhm_core::json_io::acquire_file_lock(&wrapper, 2000)?;
    preserved_hook_state(&wrapper, native)?;
    let actual = fs::read_to_string(&wrapper).map_err(|e| e.to_string())?;
    if !compare_pre_push_wrapper_body(
        &build_stage_wrapper(binary, &native.expected_stages),
        &actual,
    ) {
        return Err("Pre-push changed. Resolve native ownership before migration.".into());
    }
    Ok(Some(native.clone()))
}

pub(crate) fn preserved_hook_state(
    wrapper: &Path,
    native: &NativeGitSubrecord,
) -> Result<bool, String> {
    let previous = wrapper.with_file_name("pre-push.hookmaker-existing");
    let present = match fs::symlink_metadata(&previous) {
        Ok(m) if m.is_file() => true,
        Ok(_) => return Err("Unexpected pre-push backup type. Manual review required.".into()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(e) => return Err(format!("Cannot verify preserved pre-push hook: {e}")),
    };
    if !paths_equal_platform(&native.wrapper_path, &wrapper.to_string_lossy())
        || (!present && !native.previous_hook_path.is_empty())
        || previous.is_symlink()
        || crate::path_canonical::path_has_reparse_component(&previous)
        || (previous.exists() && !present)
        || present != native.previous_hook_preserved
        || (present
            && !paths_equal_platform(&native.previous_hook_path, &previous.to_string_lossy()))
    {
        return Err("Preserved pre-push hook has changed. Manual review required.".into());
    }
    Ok(present)
}

pub(crate) fn project_hooks_dir(project_root: &Path) -> Option<PathBuf> {
    let top_level = run_git_trimmed(project_root, &["rev-parse", "--show-toplevel"])?;
    let project_str = project_root.to_string_lossy();
    let real_top = canonical_physical_dir(&top_level);
    let real_proj = canonical_physical_dir(&project_str);
    if !paths_equal_platform(&real_top, &real_proj) {
        return None;
    }

    let hooks_rel = run_git_trimmed(project_root, &["rev-parse", "--git-path", "hooks"])?;
    let hooks_path = if Path::new(&hooks_rel).is_absolute() {
        PathBuf::from(hooks_rel)
    } else {
        project_root.join(hooks_rel)
    };
    Some(hooks_path)
}

pub fn native_runtime(project: &Path, hook: &str) -> Option<PathBuf> {
    let (name, _) = CHAIN_STAGES
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case(hook))?;
    let hooks = project_hooks_dir(project)?;
    let wrapper = hooks.join("pre-push");
    if crate::path_canonical::path_has_reparse_component(&wrapper)
        || !fs::read_to_string(wrapper)
            .ok()?
            .lines()
            .any(|line| line == PRE_PUSH_MARKER)
    {
        return None;
    }
    ["Numera-Hook-Maker", "Hook-Maker"]
        .iter()
        .map(|base| hooks.join(base).join(name))
        .find(|dir| {
            dir.join(".env").is_file()
                && !crate::path_canonical::path_has_reparse_component(&dir.join(".env"))
        })
}

fn run_git_trimmed(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    if text.is_empty() { None } else { Some(text) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_fail_closed_pre_push_wrapper() {
        let body = build_pre_push_wrapper_body("G:/bin/Numera Hook Maker.exe");
        assert!(body.contains(PRE_PUSH_MARKER));
        assert!(body.contains("hook Ignore-Rules-Check --git-pre-push"));
        assert!(body.contains("hook Secrets-Check --git-pre-push"));
        assert!(body.contains("hook Utf8-Encoding-Check --git-pre-push"));
        assert!(body.contains(".hookmaker-existing"));
    }
    #[test]
    fn legacy_migration_never_replaces_a_new_user_hook() {
        let root = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let path = root.path();
        assert!(
            Command::new("git")
                .current_dir(path)
                .args(["init", "-q"])
                .status()
                .unwrap()
                .success()
        );
        let binary = "/bin/numera";
        let native = install_ignore_pre_push("Ignore-Rules-Check", path, binary, None)
            .unwrap()
            .unwrap();
        assert_eq!(
            unchanged_for_migration(path, binary, Some(&native)).unwrap(),
            Some(native.clone())
        );
        let wrapper = path.join(".git/hooks/pre-push");
        fs::write(&wrapper, "user pre-push").unwrap();
        assert!(unchanged_for_migration(path, binary, Some(&native)).is_err());
        assert_eq!(fs::read_to_string(&wrapper).unwrap(), "user pre-push");
        assert!(
            !wrapper
                .with_file_name("pre-push.hookmaker-existing")
                .exists()
        );
    }
}
