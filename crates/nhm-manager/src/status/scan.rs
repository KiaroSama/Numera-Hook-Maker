//! Iterative, non-executing filesystem walk and settings/Git inspection.

use crate::installer::native_git::{LEGACY_PRE_PUSH_MARKER, PRE_PUSH_MARKER};
use crate::installer::settings::parse_nhm_command;
use crate::path_canonical::trim_trailing_dir_sep;
use nhm_core::hash::sha256_hex;
use nhm_protocol::scope::is_reparse_or_symlink;
use serde_json::Value;
use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

// Build, dist and target are not proof of a cache: a real project can live
// under one of them. Keep those names visible to the status inventory.
pub const PRUNED_DIR_NAMES: &[&str] = &["node_modules", "__pycache__", ".venv", "venv", ".cargo"];

#[derive(Debug, Clone)]
pub struct GlobalSettingsCandidate {
    pub client: &'static str,
    pub path: PathBuf,
}

#[derive(Debug, Clone)]
pub struct RegistrationFinding {
    pub client: String,
    pub scope: String,
    pub project_root: String,
    pub settings_path: String,
    pub event: String,
    pub handler_type: String,
    pub command_field: String,
    pub parsed_target: String,
    pub friendly_name: String,
    pub is_nhm_managed: bool,
    pub profile: String,
    pub record_id: String,
    pub command_fingerprint: String,
    pub handler_fingerprint: String,
    pub matcher_fingerprint: String,
}

#[derive(Debug, Clone)]
pub struct NativeFinding {
    pub repository_root: String,
    pub hooks_path: String,
    pub hook_path: String,
    pub hook_name: String,
    pub is_nhm_managed: bool,
    pub managed_stages: Vec<String>,
    pub hook_hash: String,
    pub hook_size: i64,
}

#[derive(Debug, Default)]
pub struct WalkState {
    pub directories_inspected: usize,
    pub settings_files_seen: usize,
    pub git_repositories_seen: usize,
    pub pruned_directories: usize,
    pub pruned_names: BTreeSet<String>,
    pub inaccessible: Vec<String>,
    pub skipped_reparse: Vec<String>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
    pub registrations: Vec<RegistrationFinding>,
    pub natives: Vec<NativeFinding>,
    pub include_global: bool,
    seen_settings: HashSet<String>,
    seen_git_repos: HashSet<String>,
}

pub fn get_global_settings_candidates() -> Vec<GlobalSettingsCandidate> {
    let mut out = Vec::new();
    let home = dirs::home_dir()
        .or_else(|| std::env::var("USERPROFILE").ok().map(PathBuf::from))
        .unwrap_or_else(std::env::temp_dir);
    out.push(GlobalSettingsCandidate {
        client: "claude",
        path: home.join(".claude").join("settings.json"),
    });
    out.push(GlobalSettingsCandidate {
        client: "codex",
        path: home.join(".codex").join("hooks.json"),
    });
    out
}

pub fn find_upward_context(start: &Path, state: &mut WalkState) {
    // Only inspect parent context when `start` itself is inside `.claude`, `.codex`, or `.git`.
    let mut marker_dir: Option<&Path> = None;
    for ancestor in start.ancestors() {
        let Some(name) = ancestor.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if matches!(name, ".claude" | ".codex" | ".git") {
            marker_dir = ancestor.parent();
            break;
        }
    }
    if let Some(context_root) = marker_dir
        && context_root.is_dir()
        && !is_reparse_or_symlink(context_root)
    {
        inspect_project_dir(context_root, state);
    }
}

pub fn invoke_scan_walk(root: &Path, max_depth: usize, state: &mut WalkState) {
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        state.directories_inspected += 1;
        inspect_project_dir(&dir, state);

        if max_depth > 0 && depth >= max_depth {
            continue;
        }

        let entries = match fs::read_dir(&dir) {
            Ok(rd) => rd,
            Err(e) => {
                let p = dir.to_string_lossy().into_owned();
                state.inaccessible.push(p.clone());
                state
                    .warnings
                    .push(format!("Inaccessible directory {p}: {e}"));
                continue;
            }
        };

        for entry_res in entries {
            let Ok(entry) = entry_res else {
                state.inaccessible.push(dir.to_string_lossy().into_owned());
                continue;
            };
            let path = entry.path();
            let Ok(ft) = entry.file_type() else {
                state.inaccessible.push(path.to_string_lossy().into_owned());
                continue;
            };
            if !ft.is_dir() {
                continue;
            }
            if ft.is_symlink() || is_reparse_or_symlink(&path) {
                state
                    .skipped_reparse
                    .push(path.to_string_lossy().into_owned());
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if name == ".git" || name == ".claude" || name == ".codex" {
                continue;
            }
            if PRUNED_DIR_NAMES
                .iter()
                .any(|p| p.eq_ignore_ascii_case(&name))
            {
                state.pruned_directories += 1;
                state.pruned_names.insert(name);
                continue;
            }
            stack.push((path, depth + 1));
        }
    }
}

fn inspect_project_dir(dir: &Path, state: &mut WalkState) {
    let proj_root = trim_trailing_dir_sep(&dir.to_string_lossy());
    let claude_dir = dir.join(".claude");
    if claude_dir.exists() && (is_reparse_or_symlink(&claude_dir) || !claude_dir.is_dir()) {
        state
            .inaccessible
            .push(claude_dir.to_string_lossy().into_owned());
    }
    if claude_dir.is_dir() && !is_reparse_or_symlink(&claude_dir) {
        for name in ["settings.local.json", "settings.json"] {
            let candidate = claude_dir.join(name);
            if candidate.is_file() && !is_reparse_or_symlink(&candidate) {
                read_settings_registrations(&candidate, "claude", "project", &proj_root, state);
            } else if candidate.exists() {
                state
                    .inaccessible
                    .push(candidate.to_string_lossy().into_owned());
            }
        }
    }
    let codex_file = dir.join(".codex").join("hooks.json");
    if codex_file.is_file() && !is_reparse_or_symlink(&codex_file) {
        read_settings_registrations(&codex_file, "codex", "project", &proj_root, state);
    } else if codex_file.exists() {
        state
            .inaccessible
            .push(codex_file.to_string_lossy().into_owned());
    }

    let git_entry = dir.join(".git");
    if git_entry.exists() && !is_reparse_or_symlink(&git_entry) {
        inspect_git_hooks(dir, state);
    }
}

/// Bind the whole handler to the event and matcher, including alternate command fields.
pub(crate) fn handler_fingerprint(event: &str, matcher: &str, handler: &Value) -> String {
    sha256_hex(
        serde_json::json!([event, matcher, handler])
            .to_string()
            .as_bytes(),
    )
}

pub fn read_settings_registrations(
    settings_path: &Path,
    client: &str,
    scope: &str,
    project_root: &str,
    state: &mut WalkState,
) {
    let key = crate::path_canonical::canonical_path_key(&settings_path.to_string_lossy());
    let is_global = get_global_settings_candidates().iter().any(|candidate| {
        crate::path_canonical::canonical_path_key(&candidate.path.to_string_lossy()) == key
    });
    if is_global && !state.include_global {
        return;
    }
    let scope = if is_global { "global" } else { scope };
    if !state.seen_settings.insert(key) {
        return;
    }
    state.settings_files_seen += 1;

    let Ok(raw) = fs::read_to_string(settings_path) else {
        state
            .inaccessible
            .push(settings_path.to_string_lossy().into_owned());
        state
            .warnings
            .push(format!("Could not read {}", settings_path.display()));
        return;
    };
    let Ok(doc) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) else {
        state
            .inaccessible
            .push(settings_path.to_string_lossy().into_owned());
        state
            .warnings
            .push(format!("Invalid JSON in {}", settings_path.display()));
        return;
    };
    if !doc.is_object() || doc.get("hooks").is_some_and(|hooks| !hooks.is_object()) {
        state
            .inaccessible
            .push(settings_path.to_string_lossy().into_owned());
        return;
    }
    let Some(hooks_obj) = doc.get("hooks").and_then(Value::as_object) else {
        return;
    };

    for (event_name, groups_val) in hooks_obj {
        let Some(groups) = groups_val.as_array() else {
            state
                .inaccessible
                .push(settings_path.to_string_lossy().into_owned());
            continue;
        };
        for group in groups {
            let matcher = group.get("matcher").and_then(Value::as_str).unwrap_or("");
            let matcher_fp = sha256_hex(matcher.as_bytes());
            let Some(handlers) = group.get("hooks").and_then(Value::as_array) else {
                continue;
            };
            for handler in handlers {
                let htype = handler
                    .get("type")
                    .and_then(Value::as_str)
                    .unwrap_or("command")
                    .to_owned();
                let (field_name, cmd) =
                    if let Some(s) = handler.get("command").and_then(Value::as_str) {
                        ("command", s)
                    } else if let Some(s) = handler.get("commandWindows").and_then(Value::as_str) {
                        ("commandWindows", s)
                    } else {
                        ("command", "")
                    };
                let (friendly, parsed_target, is_nhm, profile, record_id) =
                    classify_command(cmd, client);
                state.registrations.push(RegistrationFinding {
                    client: client.to_owned(),
                    scope: scope.to_owned(),
                    project_root: if scope == "project" {
                        project_root.to_owned()
                    } else {
                        String::new()
                    },
                    settings_path: trim_trailing_dir_sep(&settings_path.to_string_lossy()),
                    event: event_name.clone(),
                    handler_type: htype,
                    command_field: field_name.to_owned(),
                    parsed_target,
                    friendly_name: friendly,
                    is_nhm_managed: is_nhm,
                    profile,
                    record_id,
                    command_fingerprint: sha256_hex(cmd.trim().as_bytes()),
                    handler_fingerprint: handler_fingerprint(event_name, matcher, handler),
                    matcher_fingerprint: matcher_fp.clone(),
                });
            }
        }
    }
}

fn classify_command(cmd: &str, client: &str) -> (String, String, bool, String, String) {
    match nhm_protocol::receipts::parse_native_hook_command(cmd) {
        Ok(Some(binding)) if binding.client.as_str() == client => {
            return (
                binding.hook.clone(),
                binding.hook,
                true,
                binding.profile.unwrap_or_default(),
                binding.record_id.unwrap_or_default(),
            );
        }
        Ok(None) if cmd.to_ascii_lowercase().contains(".ps1") => {
            if let Some((hook, profile)) = parse_nhm_command(cmd) {
                let target = cmd
                    .split('"')
                    .find(|s| s.to_ascii_lowercase().ends_with(".ps1"))
                    .unwrap_or(&hook)
                    .to_owned();
                return (hook, target, true, profile, String::new());
            }
        }
        _ => {}
    }
    let trimmed = cmd.trim();
    let target = trimmed
        .split_whitespace()
        .last()
        .unwrap_or("")
        .trim_matches(['"', '\''])
        .to_owned();
    let leaf = target
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or("external-hook")
        .trim_end_matches(".ps1")
        .trim_end_matches(".exe")
        .to_owned();
    let friendly = if leaf.is_empty() {
        "external-hook".to_owned()
    } else {
        leaf
    };
    (friendly, target, false, String::new(), String::new())
}

fn inspect_git_hooks(repo_dir: &Path, state: &mut WalkState) {
    let repo_str = trim_trailing_dir_sep(&repo_dir.to_string_lossy());
    if !state
        .seen_git_repos
        .insert(crate::path_canonical::canonical_path_key(&repo_str))
    {
        return;
    }
    state.git_repositories_seen += 1;

    let hooks_dir = resolve_hooks_dir(repo_dir);
    if !hooks_dir.is_dir() || is_reparse_or_symlink(&hooks_dir) {
        return;
    }
    let Ok(rd) = fs::read_dir(&hooks_dir) else {
        state
            .inaccessible
            .push(hooks_dir.to_string_lossy().into_owned());
        return;
    };
    let hooks_path_str = trim_trailing_dir_sep(&hooks_dir.to_string_lossy());

    for entry in rd {
        let Ok(entry) = entry else {
            state
                .inaccessible
                .push(hooks_dir.to_string_lossy().into_owned());
            continue;
        };
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if !path.is_file() || is_reparse_or_symlink(&path) || name.ends_with(".sample") {
            continue;
        }
        let Ok(bytes) = fs::read(&path) else {
            state.inaccessible.push(path.to_string_lossy().into_owned());
            continue;
        };
        let text = String::from_utf8_lossy(&bytes);
        let is_nhm = text.contains(PRE_PUSH_MARKER) || text.contains(LEGACY_PRE_PUSH_MARKER);
        let mut stages = Vec::new();
        if is_nhm {
            for stage in ["Ignore-Rules-Check", "Secrets-Check", "Utf8-Encoding-Check"] {
                if text.contains(stage) {
                    stages.push(stage.to_owned());
                }
            }
        }
        state.natives.push(NativeFinding {
            repository_root: repo_str.clone(),
            hooks_path: hooks_path_str.clone(),
            hook_path: trim_trailing_dir_sep(&path.to_string_lossy()),
            hook_name: name,
            is_nhm_managed: is_nhm,
            managed_stages: stages,
            hook_hash: sha256_hex(&bytes),
            hook_size: bytes.len() as i64,
        });
    }
}

pub(crate) fn resolve_hooks_dir(repo_dir: &Path) -> PathBuf {
    if let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(["config", "--get", "core.hooksPath"])
        .output()
        && out.status.success()
    {
        let raw = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        if !raw.is_empty() {
            let p = PathBuf::from(&raw);
            return if p.is_absolute() { p } else { repo_dir.join(p) };
        }
    }
    repo_dir.join(".git").join("hooks")
}
