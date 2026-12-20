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
    let exe = binary_path.replace('\\', "/").replace('"', "\\\"");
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
    if pre_push.is_file() {
        let current = fs::read_to_string(&pre_push).unwrap_or_default();
        if !current.contains(PRE_PUSH_MARKER) && !current.contains(LEGACY_PRE_PUSH_MARKER) {
            if previous.exists() {
                return Err(format!(
                    "Cannot preserve existing pre-push hook because '{}' already exists.",
                    previous.display()
                ));
            }
            fs::rename(&pre_push, &previous).map_err(|e| e.to_string())?;
        }
    }

    let previous_preserved =
        previous.is_file() || prior_native.is_some_and(|prev| prev.previous_hook_preserved);

    let stages = prior_native
        .filter(|n| n.expected_stages.iter().any(|s| s == "Ignore-Rules-Check"))
        .map_or_else(
            || CHAIN_STAGES.iter().map(|(h, _)| h.to_string()).collect(),
            |n| n.expected_stages.clone(),
        );
    let body = build_stage_wrapper(binary_path, &stages);
    fs::write(&pre_push, body.as_bytes()).map_err(|e| e.to_string())?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(&pre_push) {
            let mut perms = meta.permissions();
            perms.set_mode(perms.mode() | 0o755);
            let _ = fs::set_permissions(&pre_push, perms);
        }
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
}
