//! Iterative, non-executing filesystem walk and settings/Git inspection.

use crate::installer::native_git::{LEGACY_PRE_PUSH_MARKER, PRE_PUSH_MARKER};
use crate::installer::settings::parse_nhm_command;
use crate::path_canonical::trim_trailing_dir_sep;
use nhm_core::hash::sha256_hex;
use nhm_protocol::scope::is_reparse_or_symlink;
use rayon::prelude::*;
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
    global_setting_keys: Option<HashSet<String>>,
    global_hooks_path: Option<Option<String>>,
}

impl WalkState {
    fn global_keys(&mut self) -> &HashSet<String> {
        self.global_setting_keys.get_or_insert_with(|| {
            get_global_settings_candidates()
                .into_iter()
                .map(|c| crate::path_canonical::canonical_path_key(&c.path.to_string_lossy()))
                .collect()
        })
    }

    fn global_core_hooks_path(&mut self) -> Option<String> {
        self.global_hooks_path
            .get_or_insert_with(query_global_core_hooks_path)
            .clone()
    }
}

fn query_global_core_hooks_path() -> Option<String> {
    if std::env::var_os("GIT_CONFIG_GLOBAL").is_none() {
        let mut configs = Vec::new();
        if let Some(home) = dirs::home_dir() {
            configs.push(home.join(".gitconfig"));
            configs.push(home.join(".config").join("git").join("config"));
        }
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME") {
            configs.push(PathBuf::from(xdg).join("git").join("config"));
        }
        let might_define = configs.iter().any(|p| {
            fs::read_to_string(p).is_ok_and(|raw| {
                let low = raw.to_ascii_lowercase();
                low.contains("hookspath") || low.contains("[include")
            })
        });
        if !might_define {
            return None;
        }
    }
    let out = Command::new("git")
        .args(["config", "--global", "--get", "core.hooksPath"])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&out.stdout).trim().to_owned();
    (!raw.is_empty()).then_some(raw)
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
    let global_keys = state.global_keys().clone();
    let global_hooks_path = state.global_core_hooks_path();
    let mut dirs_to_inspect: Vec<PathBuf> = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root.to_path_buf(), 0)];
    while let Some((dir, depth)) = stack.pop() {
        dirs_to_inspect.push(dir.clone());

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
    state.directories_inspected += dirs_to_inspect.len();
    let ctx = ScanContext {
        include_global: state.include_global,
        global_keys: &global_keys,
        pre_seen_settings: &state.seen_settings,
        pre_seen_git_repos: &state.seen_git_repos,
        global_hooks_path: global_hooks_path.as_deref(),
    };
    let partial_states: Vec<WalkState> = dirs_to_inspect
        .into_par_iter()
        .map(|dir| {
            let mut local = WalkState {
                include_global: ctx.include_global,
                ..WalkState::default()
            };
            inspect_project_dir_inner(&dir, Some(&ctx), &mut local);
            local
        })
        .collect();
    for local in partial_states {
        state.settings_files_seen += local.settings_files_seen;
        state.git_repositories_seen += local.git_repositories_seen;
        state.inaccessible.extend(local.inaccessible);
        state.skipped_reparse.extend(local.skipped_reparse);
        state.warnings.extend(local.warnings);
        state.errors.extend(local.errors);
        state.seen_settings.extend(local.seen_settings);
        state.seen_git_repos.extend(local.seen_git_repos);
        state.registrations.extend(local.registrations);
        state.natives.extend(local.natives);
    }
}

fn inspect_entry_kind(path: &Path) -> Option<(bool, bool, bool)> {
    // Returns (is_dir, is_file, is_reparse_or_symlink) in a single symlink_metadata syscall.
    let meta = fs::symlink_metadata(path).ok()?;
    #[cfg(windows)]
    let reparse = {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || (meta.file_attributes() & 0x400) != 0
    };
    #[cfg(not(windows))]
    let reparse = meta.file_type().is_symlink();
    Some((meta.is_dir(), meta.is_file(), reparse))
}

struct ScanContext<'a> {
    include_global: bool,
    global_keys: &'a HashSet<String>,
    pre_seen_settings: &'a HashSet<String>,
    pre_seen_git_repos: &'a HashSet<String>,
    global_hooks_path: Option<&'a str>,
}

fn inspect_project_dir(dir: &Path, state: &mut WalkState) {
    inspect_project_dir_inner(dir, None, state);
}

fn inspect_project_dir_inner(dir: &Path, ctx: Option<&ScanContext<'_>>, state: &mut WalkState) {
    let proj_root = trim_trailing_dir_sep(&dir.to_string_lossy());
    let claude_dir = dir.join(".claude");
    if let Some((is_dir, _, reparse)) = inspect_entry_kind(&claude_dir) {
        if reparse || !is_dir {
            state
                .inaccessible
                .push(claude_dir.to_string_lossy().into_owned());
        } else {
            for name in ["settings.local.json", "settings.json"] {
                let candidate = claude_dir.join(name);
                if let Some((_, is_file, creparse)) = inspect_entry_kind(&candidate) {
                    if is_file && !creparse {
                        read_settings_registrations_inner(
                            &candidate, "claude", "project", &proj_root, ctx, state,
                        );
                    } else {
                        state
                            .inaccessible
                            .push(candidate.to_string_lossy().into_owned());
                    }
                }
            }
        }
    }
    let codex_file = dir.join(".codex").join("hooks.json");
    if let Some((_, is_file, reparse)) = inspect_entry_kind(&codex_file) {
        if is_file && !reparse {
            read_settings_registrations_inner(
                &codex_file,
                "codex",
                "project",
                &proj_root,
                ctx,
                state,
            );
        } else {
            state
                .inaccessible
                .push(codex_file.to_string_lossy().into_owned());
        }
    }

    let git_entry = dir.join(".git");
    if let Some((_, _, reparse)) = inspect_entry_kind(&git_entry)
        && !reparse
    {
        inspect_git_hooks_inner(dir, ctx, state);
    }
}

/// Bind the whole handler to the event and matcher, including alternate command fields.
pub(crate) fn handler_fingerprint(event: &str, matcher: &str, handler: &Value) -> String {
    let bytes = serde_json::to_vec(&(event, matcher, handler)).unwrap_or_default();
    sha256_hex(&bytes)
}

pub fn read_settings_registrations(
    settings_path: &Path,
    client: &str,
    scope: &str,
    project_root: &str,
    state: &mut WalkState,
) {
    read_settings_registrations_inner(settings_path, client, scope, project_root, None, state);
}

fn read_settings_registrations_inner(
    settings_path: &Path,
    client: &str,
    scope: &str,
    project_root: &str,
    ctx: Option<&ScanContext<'_>>,
    state: &mut WalkState,
) {
    let key = crate::path_canonical::canonical_path_key(&settings_path.to_string_lossy());
    let is_global = match ctx {
        Some(c) => c.global_keys.contains(&key),
        None => state.global_keys().contains(&key),
    };
    if is_global && !state.include_global {
        return;
    }
    let scope = if is_global { "global" } else { scope };
    if ctx.is_some_and(|c| c.pre_seen_settings.contains(&key)) || !state.seen_settings.insert(key) {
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

fn inspect_git_hooks_inner(repo_dir: &Path, ctx: Option<&ScanContext<'_>>, state: &mut WalkState) {
    let repo_str = trim_trailing_dir_sep(&repo_dir.to_string_lossy());
    let repo_key = crate::path_canonical::canonical_path_key(&repo_str);
    if ctx.is_some_and(|c| c.pre_seen_git_repos.contains(&repo_key))
        || !state.seen_git_repos.insert(repo_key)
    {
        return;
    }
    state.git_repositories_seen += 1;

    let owned_global = if ctx.is_none() {
        state.global_core_hooks_path()
    } else {
        None
    };
    let global_ref = ctx.map_or(owned_global.as_deref(), |c| c.global_hooks_path);
    let hooks_dir = resolve_hooks_dir_cached(repo_dir, global_ref);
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

fn resolve_git_dir_fast(repo_dir: &Path) -> Option<PathBuf> {
    let dot_git = repo_dir.join(".git");
    let meta = fs::symlink_metadata(&dot_git).ok()?;
    if meta.is_dir() {
        return Some(dot_git);
    }
    if meta.is_file() {
        let raw = fs::read_to_string(&dot_git).ok()?;
        let ptr = raw.lines().next()?.strip_prefix("gitdir:")?.trim();
        let p = PathBuf::from(ptr);
        return Some(if p.is_absolute() { p } else { repo_dir.join(p) });
    }
    None
}

fn resolve_hooks_dir_cached(repo_dir: &Path, global_hooks_path: Option<&str>) -> PathBuf {
    if global_hooks_path.is_none()
        && let Some(git_dir) = resolve_git_dir_fast(repo_dir)
        && let Ok(cfg) = fs::read_to_string(git_dir.join("config"))
    {
        let low = cfg.to_ascii_lowercase();
        if !low.contains("hookspath") && !low.contains("[include") {
            return git_dir.join("hooks");
        }
    }
    resolve_hooks_dir(repo_dir)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handler_fingerprint_matches_json_array_serialization() {
        let handler = serde_json::json!({
            "type": "command",
            "command": "echo hi",
            "timeout": 15
        });
        let expected = sha256_hex(
            serde_json::json!(["Stop", "Bash", handler.clone()])
                .to_string()
                .as_bytes(),
        );
        assert_eq!(handler_fingerprint("Stop", "Bash", &handler), expected);
    }
}
