//! A missing folder can also mean deletion. Never relocate from a name match.
use super::*;
use crate::path_canonical::{
    is_path_alias_of, path_has_reparse_component, resolve_real_directory_path,
};
use crate::registry::validate::{get_canonical_client_settings_path, validate_managed_record};
use crate::relocate::relocate_under_lifecycle;
use crate::relocate_guess::collect_folder_record_ids;
use std::time::{Duration, Instant};
use walkdir::WalkDir;

fn has_identity(dir: &Path, records: &[InstallRecord]) -> bool {
    let ids = collect_folder_record_ids(dir);
    if records.iter().any(|r| ids.contains(&r.id)) {
        return true;
    }
    let Some(root) = dir.to_str() else {
        return false;
    };
    for client in crate::capability::client_ids() {
        let Some(path) = get_canonical_client_settings_path(client, "project", root) else {
            continue;
        };
        let file = Path::new(&path);
        if !file
            .metadata()
            .is_ok_and(|m| m.is_file() && m.len() <= 262_144)
            || !file
                .canonicalize()
                .is_ok_and(|p| dir.canonicalize().is_ok_and(|d| p.starts_with(d)))
        {
            continue;
        }
        let Ok(doc) = crate::installer::settings::read_or_create_settings_object(file) else {
            continue;
        };
        let Some(hooks) = doc.get("hooks").and_then(serde_json::Value::as_object) else {
            continue;
        };
        for group in hooks
            .values()
            .filter_map(serde_json::Value::as_array)
            .flatten()
        {
            let Some(handlers) = group.get("hooks").and_then(serde_json::Value::as_array) else {
                continue;
            };
            for cmd in handlers.iter().filter_map(|h| h.get("command")?.as_str()) {
                if records.iter().any(|r| {
                    cmd.ends_with(&format!(" --record-id {}", r.id))
                        && r.clients
                            .get(*client)
                            .and_then(Option::as_ref)
                            .is_some_and(|s| s.installed && s.command == cmd)
                }) {
                    return true;
                }
            }
        }
    }
    false
}

fn unique_destination(old: &Path, records: &[InstallRecord], started: Instant) -> Option<PathBuf> {
    let root = old.ancestors().skip(1).find(|p| p.is_dir())?;
    if !root.is_absolute() || root.parent().is_none() {
        return None;
    }
    let mut found = None;
    let mut walk = WalkDir::new(root)
        .max_depth(4)
        .follow_links(false)
        .into_iter();
    let mut visited = 0;
    while let Some(next) = walk.next() {
        let Ok(entry) = next else {
            continue;
        };
        if !entry.file_type().is_dir() || entry.depth() == 0 {
            continue;
        }
        visited += 1;
        if visited > 4000 || started.elapsed() > Duration::from_secs(30) {
            return None;
        }
        let dir = entry.path();
        let name = entry.file_name().to_string_lossy();
        if name.starts_with('.')
            || matches!(
                name.as_ref(),
                "node_modules" | "target" | "build" | "dist" | "bin" | "obj"
            )
        {
            walk.skip_current_dir();
            continue;
        }
        if [".git", ".claude", ".codex", ".agents", ".opencode"]
            .iter()
            .any(|m| dir.join(m).exists())
        {
            walk.skip_current_dir();
            if has_identity(dir, records) && found.replace(dir.to_path_buf()).is_some() {
                return None;
            }
        }
    }
    found
}

pub(super) fn relocate(
    load: &InstallRegistryLoadState,
    tool: &Path,
    config: Option<&Path>,
    opts: &FleetOptions,
    apply: bool,
) -> Result<Vec<(String, String)>, String> {
    let mut raw_groups: BTreeMap<String, Vec<InstallRecord>> = BTreeMap::new();
    for rec in load
        .registry
        .installs
        .iter()
        .filter_map(RegistryRecord::as_managed)
        .filter(|r| r.scope == "project")
    {
        raw_groups
            .entry(rec.target_project_root.clone())
            .or_default()
            .push(rec.clone());
    }
    let root_checks: Vec<(String, Vec<InstallRecord>, bool, String)> = raw_groups
        .into_par_iter()
        .map(|(root, recs)| {
            let old = Path::new(&root);
            let needs_reloc = old.is_absolute()
                && (matches!(old.try_exists(), Ok(false)) || path_has_reparse_component(old));
            let key = if needs_reloc {
                String::new()
            } else {
                crate::path_canonical::canonical_path_key(&root)
            };
            (root, recs, needs_reloc, key)
        })
        .collect();
    let mut groups: BTreeMap<String, Vec<InstallRecord>> = BTreeMap::new();
    let mut occupied = HashSet::new();
    for (root, recs, needs_reloc, key) in root_checks {
        if needs_reloc {
            for rec in recs {
                if validate_managed_record(&rec).ok {
                    groups.entry(root.clone()).or_default().push(rec);
                } else {
                    occupied.insert(crate::path_canonical::canonical_path_key(&root));
                }
            }
        } else {
            occupied.insert(key);
        }
    }
    let started = Instant::now();
    let mut moves = Vec::new();
    for (old, records) in groups {
        let alias = Path::new(&old).is_dir();
        let new = if alias {
            let real = resolve_real_directory_path(&old);
            if !is_path_alias_of(&old, &real) {
                continue;
            }
            real
        } else {
            let Some(new) = unique_destination(Path::new(&old), &records, started) else {
                continue;
            };
            new.to_string_lossy().into_owned()
        };
        if (!alias && occupied.contains(&crate::path_canonical::canonical_path_key(&new)))
            || !(checks::matches_project(&old, &opts.only_project)
                || checks::matches_project(&new, &opts.only_project))
        {
            continue;
        }
        if apply {
            // Engines can share a project while using distinct configuration files.
            let mut by_config: BTreeMap<PathBuf, Vec<InstallRecord>> = BTreeMap::new();
            for record in records {
                let cfg = super::repair_config(tool, config, &record);
                by_config.entry(cfg).or_default().push(record);
            }
            for (cfg, bindings) in by_config {
                let outcome = relocate_under_lifecycle(&old, &new, &bindings, tool, &cfg, alias);
                if !outcome.succeeded() {
                    return Err(if outcome.failures.is_empty() {
                        "Incomplete project relocation".into()
                    } else {
                        outcome.failures.join(", ")
                    });
                }
            }
        }
        occupied.insert(crate::path_canonical::canonical_path_key(&new));
        moves.push((old, new));
    }
    Ok(moves)
}
