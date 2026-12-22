//! Validated snapshot cache and parallel reader/hasher for `install-registry.d/`.
//!
//! Read-only callers (`read_directory_registry_fast`) NEVER create, modify, or
//! delete the cache file. Only write paths update or remove it.

use super::journal;
use super::{
    INSTALL_REGISTRY_SCHEMA_VERSION, InstallRegistry, InstallRegistryLoadState, JournalFileEntry,
    REGISTRY_META_NAME, RegistryRecord, RegistryStateKind, corrupt_state, get_install_registry_dir,
    get_install_state_dir, is_record_id_safe,
};
use nhm_core::hash::sha256_hex;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;

pub(super) const REGISTRY_CACHE_NAME: &str = "install-registry.cache.json";
const REGISTRY_CACHE_SCHEMA: u32 = 1;
const MAX_CACHE_BYTES: u64 = 128 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct DirEntrySig {
    pub name: String,
    pub len: u64,
    pub mtime_nanos: u128,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegistryCache {
    cache_schema: u32,
    registry_version: u32,
    dir_fingerprint: Vec<DirEntrySig>,
    installs: Vec<RegistryRecord>,
}

pub(super) fn cache_path(tool_root: &Path) -> PathBuf {
    get_install_state_dir(tool_root).join(REGISTRY_CACHE_NAME)
}

fn mtime_nanos(meta: &fs::Metadata) -> u128 {
    meta.modified()
        .ok()
        .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
        .map_or(0, |d| d.as_nanos())
}

/// Enumerates `install-registry.d/*.json` in a single pass using `entry.metadata()`.
/// Validates kind (rejecting symlinks/reparse), UTF-8, case-insensitive uniqueness,
/// `MAX_FILES`, and `MAX_BYTES`.
pub(super) fn scan_dir_entries(dir: &Path) -> Result<(Vec<(PathBuf, DirEntrySig)>, u64), String> {
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    let mut total_bytes = 0u64;
    for entry in fs::read_dir(dir).map_err(|e| format!("Cannot read registry directory: {e}"))? {
        let entry = entry.map_err(|e| format!("Cannot read registry directory: {e}"))?;
        let path = entry.path();
        if !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            continue;
        }
        let name = entry
            .file_name()
            .into_string()
            .map_err(|_| "Registry contains a non-UTF8 filename.".to_owned())?;
        if !seen.insert(name.to_ascii_lowercase()) {
            return Err(format!("Duplicate registry file identity: {name}"));
        }
        let meta = entry.metadata().map_err(|e| e.to_string())?;
        journal::validate_kind(&path, &meta, false)?;
        let len = meta.len();
        total_bytes = total_bytes.saturating_add(len);
        if total_bytes > journal::MAX_BYTES {
            return Err("Registry byte bound exceeded.".into());
        }
        items.push((
            path,
            DirEntrySig {
                name,
                len,
                mtime_nanos: mtime_nanos(&meta),
            },
        ));
        if items.len() > journal::MAX_FILES {
            return Err("Registry file bound exceeded.".into());
        }
    }
    items.sort_by(|a, b| a.1.name.cmp(&b.1.name));
    Ok((items, total_bytes))
}

fn try_load_cache(tool_root: &Path, expected_fp: &[DirEntrySig]) -> Option<InstallRegistry> {
    let path = cache_path(tool_root);
    if !journal::existing(&path, false).ok()? {
        return None;
    }
    let meta = fs::symlink_metadata(&path).ok()?;
    if journal::validate_kind(&path, &meta, false).is_err() || meta.len() > MAX_CACHE_BYTES {
        return None;
    }
    let bytes = fs::read(&path).ok()?;
    let cached: RegistryCache = serde_json::from_slice(&bytes).ok()?;
    if cached.cache_schema != REGISTRY_CACHE_SCHEMA
        || cached.registry_version == 0
        || cached.registry_version > INSTALL_REGISTRY_SCHEMA_VERSION
        || cached.dir_fingerprint != expected_fp
    {
        return None;
    }
    Some(InstallRegistry {
        version: cached.registry_version,
        installs: cached.installs,
    })
}

/// Fast read-only directory registry loader. Uses `state/install-registry.cache.json`
/// when its fingerprint matches every `.json` file's `(name, len, mtime_nanos)`;
/// otherwise parses all files in parallel via `rayon`. Never writes or deletes files.
enum ParsedEntry {
    Meta(u32),
    Record(Box<RegistryRecord>),
}

pub(super) fn read_directory_registry_fast(tool_root: &Path) -> InstallRegistryLoadState {
    let dir = get_install_registry_dir(tool_root);
    let (items, _total_bytes) = match scan_dir_entries(&dir) {
        Ok(res) => res,
        Err(msg) => return corrupt_state(msg),
    };
    let fp: Vec<DirEntrySig> = items.iter().map(|(_, sig)| sig.clone()).collect();
    if let Some(registry) = try_load_cache(tool_root, &fp) {
        return InstallRegistryLoadState {
            state: RegistryStateKind::Ok,
            registry,
            warning: String::new(),
            corrupt_ids: Vec::new(),
        };
    }
    let parsed: Vec<Result<ParsedEntry, (Option<String>, String)>> = items
        .into_par_iter()
        .map(|(path, sig)| {
            let is_meta = sig.name.eq_ignore_ascii_case(REGISTRY_META_NAME);
            let raw = fs::read_to_string(&path).map_err(|e| {
                if is_meta {
                    (None, e.to_string())
                } else {
                    let stem = path.file_stem().and_then(|s| s.to_str()).map(str::to_owned);
                    (stem, e.to_string())
                }
            })?;
            if is_meta {
                journal::meta_version(&raw)
                    .map(ParsedEntry::Meta)
                    .map_err(|e| (None, e))
            } else {
                match journal::parse_record(&sig.name, &raw) {
                    Ok(record) => Ok(ParsedEntry::Record(Box::new(record))),
                    Err(e) => {
                        let stem = path.file_stem().and_then(|s| s.to_str()).map(str::to_owned);
                        Err((stem, e))
                    }
                }
            }
        })
        .collect();

    let mut registry = InstallRegistry::default();
    let mut corrupt_ids = Vec::new();
    for outcome in parsed {
        match outcome {
            Ok(ParsedEntry::Meta(version)) => registry.version = version,
            Ok(ParsedEntry::Record(record)) => registry.installs.push(*record),
            Err((Some(stem), _)) => corrupt_ids.push(stem),
            Err((None, msg)) => return corrupt_state(msg),
        }
    }
    InstallRegistryLoadState {
        state: if corrupt_ids.is_empty() {
            RegistryStateKind::Ok
        } else {
            RegistryStateKind::Corrupt
        },
        registry,
        warning: if corrupt_ids.is_empty() {
            String::new()
        } else {
            format!("{} corrupt record(s) found.", corrupt_ids.len())
        },
        corrupt_ids,
    }
}

/// Best-effort atomic cache refresh after a verified write/save.
pub(super) fn refresh_cache_from_registry(tool_root: &Path, registry: &InstallRegistry) {
    let dir = get_install_registry_dir(tool_root);
    let Ok((items, _)) = scan_dir_entries(&dir) else {
        remove_cache(tool_root);
        return;
    };
    let dir_fingerprint: Vec<DirEntrySig> = items.into_iter().map(|(_, sig)| sig).collect();
    let cache = RegistryCache {
        cache_schema: REGISTRY_CACHE_SCHEMA,
        registry_version: registry.version,
        dir_fingerprint,
        installs: registry.installs.clone(),
    };
    let Ok(bytes) = serde_json::to_vec(&cache) else {
        remove_cache(tool_root);
        return;
    };
    if bytes.len() as u64 > MAX_CACHE_BYTES {
        remove_cache(tool_root);
        return;
    }
    let path = cache_path(tool_root);
    if journal::existing(&path, false).is_err() {
        return;
    }
    let Some(parent) = path.parent() else {
        return;
    };
    if let Ok(mut tmp) = tempfile::NamedTempFile::new_in(parent) {
        use std::io::Write;
        if tmp.write_all(&bytes).is_ok() && tmp.as_file().sync_all().is_ok() {
            let _ = tmp.persist(&path);
        }
    }
}

/// Best-effort cache removal on rollback, quarantine, or invalidation.
pub(super) fn remove_cache(tool_root: &Path) {
    let path = cache_path(tool_root);
    if matches!(journal::existing(&path, false), Ok(true)) {
        let _ = fs::remove_file(&path);
    }
}

/// Parallel `files(dir)` helper for `journal.rs`.
pub(super) fn read_all_files_parallel(dir: &Path) -> Result<BTreeMap<String, String>, String> {
    if !journal::existing(dir, true)? {
        return Ok(BTreeMap::new());
    }
    let (items, _) = scan_dir_entries(dir)?;
    for (_, sig) in &items {
        if !(sig.name.eq_ignore_ascii_case(REGISTRY_META_NAME)
            || (sig.name.to_ascii_lowercase().ends_with(".json")
                && is_record_id_safe(&sig.name[..sig.name.len() - 5])))
        {
            return Err(format!(
                "Invalid or duplicate registry file identity: {}",
                sig.name
            ));
        }
    }
    let read_results: Vec<Result<(String, String), String>> = items
        .into_par_iter()
        .map(|(path, sig)| {
            let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            Ok((sig.name, raw))
        })
        .collect();
    let mut out = BTreeMap::new();
    for res in read_results {
        let (name, raw) = res?;
        out.insert(name, raw);
    }
    Ok(out)
}

/// Parallel manifest hashing for `journal.rs`.
pub(super) fn manifest_parallel(files: &BTreeMap<String, String>) -> Vec<JournalFileEntry> {
    let entries: Vec<(&String, &String)> = files.iter().collect();
    entries
        .into_par_iter()
        .map(|(name, raw)| JournalFileEntry {
            name: name.clone(),
            sha256: sha256_hex(raw.as_bytes()),
        })
        .collect()
}

/// Parallel parse & version check for `journal.rs`.
pub(super) fn load_parallel(files: &BTreeMap<String, String>) -> Result<InstallRegistry, String> {
    let entries: Vec<(&String, &String)> = files.iter().collect();
    let results: Vec<Result<ParsedEntry, String>> = entries
        .into_par_iter()
        .map(|(name, raw)| {
            if name.eq_ignore_ascii_case(REGISTRY_META_NAME) {
                Ok(ParsedEntry::Meta(journal::meta_version(raw)?))
            } else {
                let record = journal::parse_record(name, raw)?;
                journal::validate_record_version(&record)?;
                Ok(ParsedEntry::Record(Box::new(record)))
            }
        })
        .collect();
    let mut registry = InstallRegistry::default();
    for res in results {
        match res? {
            ParsedEntry::Meta(v) => registry.version = v,
            ParsedEntry::Record(r) => registry.installs.push(*r),
        }
    }
    Ok(registry)
}

/// Parallel serialization & validation for `journal::save`.
pub(super) fn serialize_intended_parallel(
    installs: &[RegistryRecord],
) -> Result<BTreeMap<String, String>, String> {
    let mut seen = HashSet::with_capacity(installs.len());
    for record in installs {
        let id = record.id();
        if !is_record_id_safe(id) || !seen.insert(id.to_ascii_lowercase()) {
            return Err(format!("Unsafe or duplicate install-record id: {id}"));
        }
        journal::validate_record_version(record)?;
    }
    let results: Vec<Result<(String, String), String>> = installs
        .par_iter()
        .map(|record| {
            let id = record.id();
            let raw = serde_json::to_string_pretty(record).map_err(|e| e.to_string())?;
            let name = format!("{id}.json");
            journal::parse_record(&name, &raw)?;
            Ok((name, raw))
        })
        .collect();
    let mut out = BTreeMap::new();
    for res in results {
        let (name, raw) = res?;
        out.insert(name, raw);
    }
    Ok(out)
}
