//! Project relocation detection, legacy tool-root rebasing, multi-select, and execution.
//!
//! Includes both critical bug fixes requested in the rewrite:
//! 1. Rebases legacy `Hook Maker` `toolRoot`/`sourceScript`/`sourceDir`/`configPath`
//!    to the current `Numera Hook Maker` paths BEFORE validation/reinstall.
//! 2. Refuses calling `update_sync_config_root` when 0 hook reinstalls succeeded
//!    (unless relocating sync-routes-only with zero hook records).

use crate::installer::install::{InstallRequest, install_relocated_client};
use crate::installer::settings::{read_or_create_settings_object, resolve_binary_command_path};
use crate::path_canonical::{
    is_path_alias_of, paths_equal_platform, resolve_real_directory_path, trim_trailing_dir_sep,
};
use crate::registry::model::InstallRecord;
use crate::registry::storage::{
    read_install_registry, read_install_registry_state, save_install_registry_unlocked,
    with_install_registry_lock,
};
use crate::results::OverallResult;
use crate::uninstaller::{UninstallRequest, uninstall_hook};
use nhm_core::clock::Utc;
use nhm_core::json_io::acquire_file_lock;
use nhm_core::selection::{MenuSelection, parse_menu_selection};
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone)]
pub struct RelocationCandidate {
    pub old_root: String,
    pub real_root: String,
    pub is_alias: bool,
    pub records: Vec<InstallRecord>,
    pub has_sync_routes: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SyncConfigUpdateOutcome {
    pub roots: usize,
    pub names: usize,
    pub profiles: usize,
}

#[derive(Debug, Clone)]
pub struct RelocationOutcome {
    pub old_root: String,
    pub new_root: String,
    pub installed: usize,
    pub install_failed: usize,
    pub dropped: usize,
    pub drop_failed: usize,
    pub replaced: usize,
    pub config_change: SyncConfigUpdateOutcome,
    pub failures: Vec<String>,
    pub has_codex: bool,
}

impl RelocationOutcome {
    pub fn succeeded(&self) -> bool {
        self.install_failed == 0 && self.drop_failed == 0 && self.failures.is_empty()
    }
}

/// Checks if `text` names `root` either verbatim or JSON-escaped (`\\`), respecting path
/// boundaries so `C:\Numera` never falsely matches `C:\Numera Browser`.
pub fn test_text_names_root(text: &str, root: &str) -> bool {
    if text.is_empty() || root.trim().is_empty() {
        return false;
    }
    let clean = root.trim().trim_end_matches(['\\', '/']);
    let forward = clean.replace('\\', "/");
    let escaped_win = clean.replace('/', "\\").replace('\\', "\\\\");
    let variants = [clean.replace('/', "\\"), forward, escaped_win];
    for variant in &variants {
        if variant.is_empty() {
            continue;
        }
        let pat = format!(r#"(?i){}(?:$|[/\\"'\s}},\]])"#, regex::escape(variant));
        if let Ok(re) = Regex::new(&pat)
            && re.is_match(text)
        {
            return true;
        }
    }
    false
}

/// Enumerates enabled sync-route project roots from `sync-hooks.json`.
pub fn get_sync_config_roots(config_path: &Path) -> Vec<String> {
    let Ok(doc) = read_or_create_settings_object(config_path) else {
        return Vec::new();
    };
    let Some(profiles) = doc.get("profiles").and_then(Value::as_array) else {
        return Vec::new();
    };
    let mut roots: Vec<String> = Vec::new();
    for prof in profiles {
        if prof
            .get("enabled")
            .is_some_and(|v| v.as_bool() != Some(true))
        {
            continue;
        }
        let Some(routes) = prof.get("routes").and_then(Value::as_array) else {
            continue;
        };
        for route in routes {
            if route
                .get("enabled")
                .is_some_and(|v| v.as_bool() != Some(true))
            {
                continue;
            }
            for side in ["source", "destination"] {
                if let Some(root) = route
                    .get(side)
                    .and_then(|s| s.get("root"))
                    .and_then(Value::as_str)
                    .map(trim_trailing_dir_sep)
                    .filter(|r| !r.is_empty())
                    && !roots
                        .iter()
                        .any(|existing| paths_equal_platform(existing, &root))
                {
                    roots.push(root);
                }
            }
        }
    }
    roots
}

/// Finds all project roots referenced by registry or enabled sync routes that moved or are aliases.
pub fn get_relocation_candidates(tool_root: &Path, config_path: &Path) -> Vec<RelocationCandidate> {
    let reg = read_install_registry(tool_root);
    let mut by_key: BTreeMap<String, Vec<InstallRecord>> = BTreeMap::new();
    let mut display_roots: BTreeMap<String, String> = BTreeMap::new();

    for entry in reg.installs {
        let Some(m) = entry.into_managed() else {
            continue;
        };
        if m.scope != "project" || m.target_project_root.trim().is_empty() {
            continue;
        }
        let norm = trim_trailing_dir_sep(&m.target_project_root);
        let key = crate::path_canonical::canonical_path_key(&norm);
        display_roots.entry(key.clone()).or_insert(norm);
        by_key.entry(key).or_default().push(m);
    }

    let sync_roots = get_sync_config_roots(config_path);
    let mut sync_keys = HashSet::new();
    for r in &sync_roots {
        let key = crate::path_canonical::canonical_path_key(r);
        sync_keys.insert(key.clone());
        display_roots.entry(key).or_insert_with(|| r.clone());
    }

    let mut out = Vec::new();
    for (key, old_root) in display_roots {
        let exists = Path::new(&old_root).is_dir();
        let real_root = if exists {
            resolve_real_directory_path(&old_root)
        } else {
            String::new()
        };
        let is_alias = exists && is_path_alias_of(&old_root, &real_root);
        if exists && !is_alias {
            continue;
        }
        let records = by_key.remove(&key).unwrap_or_default();
        let has_sync_routes = sync_keys.contains(&key);
        out.push(RelocationCandidate {
            old_root,
            real_root,
            is_alias,
            records,
            has_sync_routes,
        });
    }
    out
}

/// Auto-discovers relocated directories matching `old_root`'s leaf folder under search parents.
pub fn find_relocated_project_root(old_root: &str, search_roots: &[PathBuf]) -> Vec<String> {
    let Some(leaf) = Path::new(old_root).file_name().and_then(|s| s.to_str()) else {
        return Vec::new();
    };
    let mut roots: Vec<PathBuf> = search_roots.to_vec();
    if let Some(parent) = Path::new(old_root).parent() {
        roots.push(parent.to_path_buf());
    }
    let mut matches: Vec<String> = Vec::new();
    for base in roots {
        let candidate = base.join(leaf);
        if candidate.is_dir() {
            let clean =
                trim_trailing_dir_sep(&resolve_real_directory_path(&candidate.to_string_lossy()));
            if !paths_equal_platform(&clean, old_root)
                && !matches.iter().any(|m| paths_equal_platform(m, &clean))
            {
                matches.push(clean);
            }
        }
    }
    matches
}

/// Bug Fix #1: Rebases legacy `Hook Maker` paths in a record onto `tool_root` / `config_path`.
pub fn rebase_legacy_paths(rec: &mut InstallRecord, tool_root: &Path, config_path: &Path) {
    let new_root = trim_trailing_dir_sep(&tool_root.to_string_lossy());
    if !rec.tool_root.is_empty() && !paths_equal_platform(&rec.tool_root, &new_root) {
        rec.tool_root = new_root.clone();
    }
    if rec.hook_type == "Engine" && !config_path.as_os_str().is_empty() {
        rec.config_path = trim_trailing_dir_sep(&config_path.to_string_lossy());
    }
    rec.source_dir = new_root;
    rec.source_script = resolve_binary_command_path(Some(tool_root));
}

/// Updates `sync-hooks.json` routes naming `old_root` -> `new_root`, preserving bytes if unchanged.
pub fn update_sync_config_root(
    config_path: &Path,
    old_root: &str,
    new_root: &str,
    keep_old_as_alias: bool,
) -> Result<SyncConfigUpdateOutcome, String> {
    if !config_path.is_file() {
        return Ok(SyncConfigUpdateOutcome::default());
    }
    let lock = acquire_file_lock(config_path, 2000)?;
    let mut doc = read_or_create_settings_object(config_path)?;
    let Some(profiles) = doc.get_mut("profiles").and_then(Value::as_array_mut) else {
        return Ok(SyncConfigUpdateOutcome::default());
    };

    let old_clean = trim_trailing_dir_sep(old_root);
    let new_clean = trim_trailing_dir_sep(new_root);
    let new_leaf = Path::new(&new_clean)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_owned();

    let mut outcome = SyncConfigUpdateOutcome::default();
    for prof in profiles.iter_mut() {
        let mut prof_changed = false;
        let Some(routes) = prof.get_mut("routes").and_then(Value::as_array_mut) else {
            continue;
        };
        for route in routes.iter_mut() {
            for side in ["source", "destination"] {
                let Some(ep) = route.get_mut(side).and_then(Value::as_object_mut) else {
                    continue;
                };
                let cur_root = ep.get("root").and_then(Value::as_str).unwrap_or("");
                if paths_equal_platform(cur_root, &old_clean) {
                    ep.insert("root".to_owned(), Value::String(new_clean.clone()));
                    outcome.roots += 1;
                    prof_changed = true;
                    if keep_old_as_alias {
                        let aliases = ep
                            .entry("aliases".to_owned())
                            .or_insert_with(|| Value::Array(Vec::new()));
                        if let Some(arr) = aliases.as_array_mut()
                            && !arr.iter().any(|v| {
                                v.as_str()
                                    .is_some_and(|s| paths_equal_platform(s, &old_clean))
                            })
                        {
                            arr.push(Value::String(old_clean.clone()));
                        }
                    }
                    if !new_leaf.is_empty()
                        && ep.get("name").and_then(Value::as_str) != Some(&new_leaf)
                    {
                        ep.insert("name".to_owned(), Value::String(new_leaf.clone()));
                        outcome.names += 1;
                    }
                }
            }
        }
        if prof_changed {
            outcome.profiles += 1;
        }
    }

    if outcome.roots > 0 {
        lock.write_json_atomic(Value::Object(doc))?;
    }
    Ok(outcome)
}

/// Relocates all hooks and (only if at least one hook succeeded, or sync-routes-only) sync routes.
pub fn invoke_project_relocation(
    old_root: &str,
    new_root: &str,
    records: &[InstallRecord],
    tool_root: &Path,
    config_path: &Path,
    alias_merge: bool,
) -> RelocationOutcome {
    let _lifecycle = match crate::registry::storage::enter_install_lifecycle(tool_root) {
        Ok(guard) => guard,
        Err(e) => {
            return RelocationOutcome {
                old_root: old_root.into(),
                new_root: new_root.into(),
                installed: 0,
                install_failed: records.len(),
                dropped: 0,
                drop_failed: 0,
                replaced: 0,
                config_change: Default::default(),
                failures: vec![e],
                has_codex: false,
            };
        }
    };
    relocate_under_lifecycle(
        old_root,
        new_root,
        records,
        tool_root,
        config_path,
        alias_merge,
    )
}

pub(crate) fn relocate_under_lifecycle(
    old_root: &str,
    new_root: &str,
    records: &[InstallRecord],
    tool_root: &Path,
    config_path: &Path,
    alias_merge: bool,
) -> RelocationOutcome {
    let real_old = crate::path_canonical::canonical_physical_dir(old_root);
    let real_new = crate::path_canonical::canonical_physical_dir(new_root);
    if paths_equal_platform(&real_old, &real_new)
        && !(alias_merge && is_path_alias_of(old_root, &real_new))
    {
        return RelocationOutcome {
            old_root: old_root.into(),
            new_root: new_root.into(),
            installed: 0,
            install_failed: 0,
            dropped: 0,
            drop_failed: 0,
            replaced: 0,
            config_change: Default::default(),
            failures: Vec::new(),
            has_codex: false,
        };
    }
    let mut installed = 0usize;
    let mut install_failed = 0usize;
    let mut dropped = 0usize;
    let mut drop_failed = 0usize;
    let mut replaced = 0usize;
    let mut failures = Vec::new();
    let mut has_codex = false;

    let mut new_records: Vec<InstallRecord> = Vec::new();
    let mut dropped_ids: HashSet<String> = HashSet::new();
    let batch_stamp = Utc::now().format("%Y%m%d%H%M%S").to_string();

    for orig_rec in records {
        let mut rec = orig_rec.clone();
        rebase_legacy_paths(&mut rec, tool_root, config_path);

        let clients = rec.installed_client_names();
        if clients.iter().any(|c| c == "codex") {
            has_codex = true;
        }
        if clients.is_empty() {
            failures.push(format!("{}: no installed clients", rec.friendly_name));
            install_failed += 1;
            continue;
        }
        let mut complete = true;
        // The first client can preserve a user hook before the registry batch commits.
        let destination_start = new_records.len();
        for client in &clients {
            let Some(sub) = rec
                .clients
                .get(client)
                .and_then(Option::as_ref)
                .filter(|s| !s.events.is_empty())
            else {
                failures.push(format!(
                    "{} / {client}: missing recorded events",
                    rec.friendly_name
                ));
                install_failed += 1;
                complete = false;
                continue;
            };
            let req = InstallRequest {
                tool_root: tool_root.to_path_buf(),
                hook_name: rec.friendly_name.clone(),
                scope: "project".to_owned(),
                target_project: new_root.to_owned(),
                events: sub.events.clone(),
                clients: vec![client.clone()],
                timeout: (sub.timeout > 0).then_some(sub.timeout),
                profile: rec.profile.clone(),
                config_path: rec.config_path.clone(),
                result_path: None,
                batch_backup_stamp: batch_stamp.clone(),
                skip_registry_write: true,
            };
            let report = install_relocated_client(&req, new_records.get(destination_start));
            if report.overall == OverallResult::Ok
                && let Some(new_rec) = report.record
                && new_rec.installed_client_names().contains(client)
            {
                installed += 1;
                new_records.push(new_rec);
            } else {
                install_failed += 1;
                complete = false;
                failures.push(format!(
                    "Failed reinstalling {} / {client} at {new_root}: {}",
                    rec.friendly_name,
                    report
                        .error
                        .unwrap_or_else(|| "see component logs".to_owned())
                ));
            }
        }
        if complete {
            replaced += 1;
            // There is no old tree to clean after a move. An alias shares the
            // destination, so uninstalling there would undo the new bindings.
            if alias_merge || !Path::new(old_root).exists() {
                dropped += 1;
                dropped_ids.insert(rec.id.clone());
                continue;
            }
            let un = uninstall_hook(&UninstallRequest {
                tool_root: tool_root.to_path_buf(),
                record_id: rec.id.clone(),
                clients: Vec::new(),
                retire_sync_routes: false,
                result_path: None,
                batch_backup_stamp: batch_stamp.clone(),
                skip_registry_write: true,
            });
            if un.overall == OverallResult::Ok && un.error.is_none() {
                dropped += 1;
                dropped_ids.insert(rec.id.clone());
            } else {
                drop_failed += 1;
                if let Some(err) = un.error {
                    failures.push(err);
                }
            }
        }
    }

    if !new_records.is_empty() || !dropped_ids.is_empty() {
        let saved = with_install_registry_lock(tool_root, || {
            let load = read_install_registry_state(tool_root);
            if load.state == crate::registry::model::RegistryStateKind::Corrupt {
                return Err(load.warning);
            }
            let mut reg = load.registry;
            if !dropped_ids.is_empty() {
                reg.installs.retain(|entry| {
                    entry
                        .as_managed()
                        .is_none_or(|m| !dropped_ids.contains(&m.id))
                });
            }
            for rec in new_records {
                reg.upsert_managed(rec);
            }
            save_install_registry_unlocked(tool_root, &reg)
        });
        if let Err(err) = saved {
            failures.push(format!("Atomic registry save failed: {err}"));
            install_failed += installed;
            installed = 0;
            dropped = 0;
            replaced = 0;
        }
    }

    // Bug Fix #2: Refuse repointing sync-group routes when ALL hook reinstalls failed.
    let config_change = if records.is_empty() || installed > 0 {
        match update_sync_config_root(config_path, old_root, new_root, alias_merge) {
            Ok(c) => c,
            Err(e) => {
                failures.push(e);
                SyncConfigUpdateOutcome::default()
            }
        }
    } else {
        SyncConfigUpdateOutcome::default()
    };

    RelocationOutcome {
        old_root: old_root.to_owned(),
        new_root: new_root.to_owned(),
        installed,
        install_failed,
        dropped,
        drop_failed,
        replaced,
        config_change,
        failures,
        has_codex,
    }
}

pub use crate::relocate_guess::{RelocationGuess, guess_relocated_project_roots};

/// Multi-select parser wrapper for relocation prompts (`,` / `-` / `All` default / `0` cancel).
pub fn parse_relocation_selection(raw: &str, max_index: usize) -> Result<MenuSelection, String> {
    parse_menu_selection(raw, max_index)
}

#[cfg(test)]
#[path = "../tests/coverage_cases/relocate.rs"]
mod coverage_relocate;
