//! Per-record atomic storage, cross-process locking, quarantine, and rollback journal.

use crate::path_canonical::trim_trailing_dir_sep;
use crate::registry::model::{
    INSTALL_REGISTRY_SCHEMA_VERSION, InstallRecord, InstallRegistry, InstallRegistryLoadState,
    RegistryRecord, RegistryStateKind, RegistryUpdateOutcome,
};
use crate::registry::validate::validate_managed_record;
use chrono::Utc;
use fs2::FileExt;
use nhm_core::hash::short_hash;
use nhm_core::json_io::write_json_file_atomic;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use uuid::Uuid;

pub const REGISTRY_DIR_NAME: &str = "install-registry.d";
pub const REGISTRY_META_NAME: &str = "_meta.json";
pub const REGISTRY_WRITING_MARKER_NAME: &str = "_writing.json";
pub const REGISTRY_TX_NAME: &str = "install-registry.transaction.json";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RegistryMeta {
    version: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct RegistryTransactionJournal {
    pub generation: String,
    pub had_directory: bool,
    pub before_files: Vec<JournalFileEntry>,
    pub intended_files: Vec<JournalFileEntry>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct JournalFileEntry {
    pub name: String,
    pub sha256: String,
}

pub fn get_install_state_dir(tool_root: &Path) -> PathBuf {
    if let Ok(over) = env::var("HOOKMAKER_STATE_DIR")
        && !over.trim().is_empty()
    {
        return PathBuf::from(over);
    }
    tool_root.join("state")
}

pub fn get_install_registry_path(tool_root: &Path) -> PathBuf {
    get_install_state_dir(tool_root).join("install-registry.json")
}

pub fn get_install_registry_dir(tool_root: &Path) -> PathBuf {
    get_install_state_dir(tool_root).join(REGISTRY_DIR_NAME)
}

pub fn is_record_id_reserved(id: &str) -> bool {
    let lower = id.trim().to_ascii_lowercase();
    let stem = lower.split('.').next().unwrap_or("");
    matches!(stem, "_meta" | "_writing")
        || matches!(
            stem,
            "con"
                | "prn"
                | "aux"
                | "nul"
                | "com1"
                | "com2"
                | "com3"
                | "com4"
                | "com5"
                | "com6"
                | "com7"
                | "com8"
                | "com9"
                | "lpt1"
                | "lpt2"
                | "lpt3"
                | "lpt4"
                | "lpt5"
                | "lpt6"
                | "lpt7"
                | "lpt8"
                | "lpt9"
        )
}

pub fn is_record_id_safe(id: &str) -> bool {
    if id.trim().is_empty() || id.len() > 64 {
        return false;
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return false;
    }
    if id.bytes().all(|b| b == b'.') {
        return false;
    }
    if id.eq_ignore_ascii_case("_meta") {
        return false;
    }
    !is_record_id_reserved(id)
}

pub fn record_path(tool_root: &Path, id: &str) -> Result<PathBuf, String> {
    if !is_record_id_safe(id) {
        return Err(format!("Unsafe install-record id: {id}"));
    }
    Ok(get_install_registry_dir(tool_root).join(format!("{id}.json")))
}

/// Acquires an exclusive advisory lock file for the install registry and runs `f`.
pub fn with_install_registry_lock<T, F>(tool_root: &Path, f: F) -> Result<T, String>
where
    F: FnOnce() -> Result<T, String>,
{
    let state_dir = get_install_state_dir(tool_root);
    fs::create_dir_all(&state_dir).map_err(|e| e.to_string())?;
    let lock_path = state_dir.join("install-registry.lock");
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| e.to_string())?;
    file.lock_exclusive().map_err(|e| e.to_string())?;
    let res = f();
    let _ = file.unlock();
    res
}

/// Non-blocking cross-process lifecycle lock check returning held `File` guard.
pub fn enter_install_lifecycle(tool_root: &Path) -> Result<File, String> {
    let file = lifecycle_file(tool_root)?;
    file.try_lock_exclusive().map_err(|_| {
        "Another install or uninstall owns this registry. Retry after it finishes.".to_owned()
    })?;
    Ok(file)
}

/// Parallel installs may share this guard. Removal requires exclusive access.
pub(crate) fn guard_install(tool_root: &Path) -> Result<File, String> {
    let file = lifecycle_file(tool_root)?;
    let start = std::time::Instant::now();
    loop {
        match FileExt::try_lock_shared(&file) {
            Ok(()) => return Ok(file),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    && start.elapsed().as_secs() < 120 =>
            {
                std::thread::sleep(std::time::Duration::from_millis(50))
            }
            Err(e) => return Err(format!("Install lifecycle lock unavailable. {e}")),
        }
    }
}

fn lifecycle_file(tool_root: &Path) -> Result<File, String> {
    let dir = trim_trailing_dir_sep(&get_install_state_dir(tool_root).to_string_lossy());
    let key = short_hash(&dir.to_ascii_lowercase());
    let state_dir = get_install_state_dir(tool_root);
    fs::create_dir_all(&state_dir).map_err(|e| e.to_string())?;
    let path = state_dir.join(format!("lifecycle-{key}.lock"));
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| e.to_string())?;
    Ok(file)
}

fn read_directory_registry(tool_root: &Path) -> InstallRegistryLoadState {
    let dir = get_install_registry_dir(tool_root);
    let tx_path = get_install_state_dir(tool_root).join(REGISTRY_TX_NAME);
    if tx_path.is_file() {
        return InstallRegistryLoadState {
            state: RegistryStateKind::Corrupt,
            registry: InstallRegistry::default(),
            warning: "Interrupted registry transaction journal found.".to_owned(),
            corrupt_ids: Vec::new(),
        };
    }
    if dir.join(REGISTRY_WRITING_MARKER_NAME).is_file() {
        return InstallRegistryLoadState {
            state: RegistryStateKind::Corrupt,
            registry: InstallRegistry::default(),
            warning: "Interrupted registry generation marker found.".to_owned(),
            corrupt_ids: Vec::new(),
        };
    }

    let mut version = INSTALL_REGISTRY_SCHEMA_VERSION;
    let meta_path = dir.join(REGISTRY_META_NAME);
    if meta_path.is_file() {
        if let Ok(raw) = fs::read_to_string(&meta_path)
            && let Ok(meta) =
                serde_json::from_str::<RegistryMeta>(raw.trim_start_matches('\u{feff}'))
        {
            if meta.version > INSTALL_REGISTRY_SCHEMA_VERSION {
                return InstallRegistryLoadState {
                    state: RegistryStateKind::Corrupt,
                    registry: InstallRegistry::default(),
                    warning: format!(
                        "Unsupported registry version {} (max {})",
                        meta.version, INSTALL_REGISTRY_SCHEMA_VERSION
                    ),
                    corrupt_ids: Vec::new(),
                };
            }
            version = meta.version;
        } else {
            return InstallRegistryLoadState {
                state: RegistryStateKind::Corrupt,
                registry: InstallRegistry::default(),
                warning: "Malformed _meta.json in install-registry.d.".to_owned(),
                corrupt_ids: Vec::new(),
            };
        }
    }

    let Ok(entries) = fs::read_dir(&dir) else {
        return InstallRegistryLoadState {
            state: RegistryStateKind::Missing,
            registry: InstallRegistry::default(),
            warning: String::new(),
            corrupt_ids: Vec::new(),
        };
    };

    let mut names: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                && p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    !n.eq_ignore_ascii_case(REGISTRY_META_NAME)
                        && !n.eq_ignore_ascii_case(REGISTRY_WRITING_MARKER_NAME)
                })
        })
        .collect();
    names.sort();

    let mut installs = Vec::with_capacity(names.len());
    let mut corrupt_ids = Vec::new();
    for path in names {
        let Ok(raw) = fs::read_to_string(&path) else {
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                corrupt_ids.push(stem.to_owned());
            }
            continue;
        };
        let cleaned = raw.trim_start_matches('\u{feff}');
        match serde_json::from_str::<Value>(cleaned).and_then(RegistryRecord::from_json_value) {
            Ok(rec) => installs.push(rec),
            Err(_) => {
                if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                    corrupt_ids.push(stem.to_owned());
                }
            }
        }
    }

    if !corrupt_ids.is_empty() {
        return InstallRegistryLoadState {
            state: RegistryStateKind::Corrupt,
            registry: InstallRegistry { version, installs },
            warning: format!("{} corrupt record(s) found.", corrupt_ids.len()),
            corrupt_ids,
        };
    }

    InstallRegistryLoadState {
        state: RegistryStateKind::Ok,
        registry: InstallRegistry { version, installs },
        warning: String::new(),
        corrupt_ids: Vec::new(),
    }
}

fn read_legacy_single_file(path: &Path) -> InstallRegistryLoadState {
    let Ok(raw) = fs::read_to_string(path) else {
        return InstallRegistryLoadState {
            state: RegistryStateKind::Corrupt,
            registry: InstallRegistry::default(),
            warning: "Unable to read legacy install-registry.json.".to_owned(),
            corrupt_ids: Vec::new(),
        };
    };
    let cleaned = raw.trim_start_matches('\u{feff}');
    let Ok(val) = serde_json::from_str::<Value>(cleaned) else {
        return InstallRegistryLoadState {
            state: RegistryStateKind::Corrupt,
            registry: InstallRegistry::default(),
            warning: "Malformed JSON in install-registry.json.".to_owned(),
            corrupt_ids: Vec::new(),
        };
    };
    let version = val
        .get("version")
        .and_then(|v| v.as_u64())
        .unwrap_or(u64::from(INSTALL_REGISTRY_SCHEMA_VERSION)) as u32;
    let Some(arr) = val.get("installs").and_then(|v| v.as_array()) else {
        return InstallRegistryLoadState {
            state: RegistryStateKind::Corrupt,
            registry: InstallRegistry::default(),
            warning: "Missing installs array in install-registry.json.".to_owned(),
            corrupt_ids: Vec::new(),
        };
    };
    let mut installs = Vec::with_capacity(arr.len());
    for item in arr {
        match RegistryRecord::from_json_value(item.clone()) {
            Ok(rec) => installs.push(rec),
            Err(_) => {
                return InstallRegistryLoadState {
                    state: RegistryStateKind::Corrupt,
                    registry: InstallRegistry::default(),
                    warning: "Corrupt record in legacy install-registry.json.".to_owned(),
                    corrupt_ids: Vec::new(),
                };
            }
        }
    }
    InstallRegistryLoadState {
        state: RegistryStateKind::Ok,
        registry: InstallRegistry { version, installs },
        warning: String::new(),
        corrupt_ids: Vec::new(),
    }
}

pub fn read_install_registry_state(tool_root: &Path) -> InstallRegistryLoadState {
    let dir = get_install_registry_dir(tool_root);
    if dir.is_dir() {
        return read_directory_registry(tool_root);
    }
    let single = get_install_registry_path(tool_root);
    if single.is_file() {
        return read_legacy_single_file(&single);
    }
    InstallRegistryLoadState {
        state: RegistryStateKind::Missing,
        registry: InstallRegistry::default(),
        warning: String::new(),
        corrupt_ids: Vec::new(),
    }
}

pub fn read_install_registry(tool_root: &Path) -> InstallRegistry {
    read_install_registry_state(tool_root).registry
}

pub fn get_install_record_by_id(tool_root: &Path, id: &str) -> Option<InstallRecord> {
    if let Ok(path) = record_path(tool_root, id)
        && path.is_file()
        && let Ok(raw) = fs::read_to_string(&path)
        && let Ok(val) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}'))
        && let Ok(RegistryRecord::Managed(rec)) = RegistryRecord::from_json_value(val)
    {
        return Some(rec);
    }
    read_install_registry(tool_root)
        .installs
        .into_iter()
        .find_map(|r| match r {
            RegistryRecord::Managed(m) if m.id == id => Some(m),
            _ => None,
        })
}

pub fn save_install_registry(tool_root: &Path, registry: &InstallRegistry) -> Result<(), String> {
    with_install_registry_lock(tool_root, || {
        save_install_registry_unlocked(tool_root, registry)
    })
}

pub fn save_install_registry_unlocked(
    tool_root: &Path,
    registry: &InstallRegistry,
) -> Result<(), String> {
    let dir = get_install_registry_dir(tool_root);
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    let meta = json!({ "version": INSTALL_REGISTRY_SCHEMA_VERSION });
    write_json_file_atomic(
        meta,
        dir.join(REGISTRY_META_NAME).to_string_lossy().into_owned(),
    )?;

    let mut written = std::collections::HashSet::new();
    for rec in &registry.installs {
        let id = rec.id();
        let path = record_path(tool_root, id)?;
        let val = serde_json::to_value(rec).map_err(|e| e.to_string())?;
        write_json_file_atomic(val, path.to_string_lossy().into_owned())?;
        if let Some(name) = path.file_name().and_then(|s| s.to_str()) {
            written.insert(name.to_ascii_lowercase());
        }
    }

    if let Ok(entries) = fs::read_dir(&dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
                continue;
            };
            if name.eq_ignore_ascii_case(REGISTRY_META_NAME)
                || name.eq_ignore_ascii_case(REGISTRY_WRITING_MARKER_NAME)
            {
                continue;
            }
            if path
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("json"))
                && !written.contains(&name.to_ascii_lowercase())
            {
                let _ = fs::remove_file(path);
            }
        }
    }
    Ok(())
}

/// Atomically upserts one managed record without re-serializing unrelated record files.
pub fn update_install_registry(tool_root: &Path, record: InstallRecord) -> RegistryUpdateOutcome {
    let verdict = validate_managed_record(&record);
    if !verdict.ok {
        return RegistryUpdateOutcome {
            ok: false,
            warning: verdict.reason,
            quarantine_path: String::new(),
        };
    }

    let res = with_install_registry_lock(tool_root, || {
        let dir = get_install_registry_dir(tool_root);
        let single = get_install_registry_path(tool_root);
        if !dir.is_dir() && single.is_file() {
            let mut full = read_legacy_single_file(&single).registry;
            full.upsert_managed(record);
            save_install_registry_unlocked(tool_root, &full)?;
            return Ok(RegistryUpdateOutcome {
                ok: true,
                warning: String::new(),
                quarantine_path: String::new(),
            });
        }

        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let meta_path = dir.join(REGISTRY_META_NAME);
        if !meta_path.is_file() {
            write_json_file_atomic(
                json!({ "version": INSTALL_REGISTRY_SCHEMA_VERSION }),
                meta_path.to_string_lossy().into_owned(),
            )?;
        }

        let target = record_path(tool_root, &record.id)?;
        let mut mini = InstallRegistry::default();
        if let Some(existing) = get_install_record_by_id(tool_root, &record.id) {
            mini.installs.push(RegistryRecord::Managed(existing));
        }
        mini.upsert_managed(record);
        if let Some(updated) = mini.installs.first() {
            let val = serde_json::to_value(updated).map_err(|e| e.to_string())?;
            write_json_file_atomic(val, target.to_string_lossy().into_owned())?;
        }
        Ok(RegistryUpdateOutcome {
            ok: true,
            warning: String::new(),
            quarantine_path: String::new(),
        })
    });

    match res {
        Ok(out) => out,
        Err(err) => RegistryUpdateOutcome {
            ok: false,
            warning: err,
            quarantine_path: String::new(),
        },
    }
}

pub fn move_corrupt_record(tool_root: &Path, id: &str) -> Result<String, String> {
    let path = record_path(tool_root, id)?;
    if !path.is_file() {
        return Ok(String::new());
    }
    let stamp = Utc::now().format("%Y%m%d%H%M%S").to_string();
    let dest = get_install_state_dir(tool_root).join(format!(
        "install-record.{id}.corrupt-{stamp}-{}.json",
        Uuid::new_v4().simple()
    ));
    fs::rename(&path, &dest).map_err(|e| e.to_string())?;
    Ok(dest.to_string_lossy().into_owned())
}

pub fn move_corrupt_registry(tool_root: &Path) -> Result<String, String> {
    let dir = get_install_registry_dir(tool_root);
    let stamp = Utc::now().format("%Y%m%d%H%M%S").to_string();
    if dir.is_dir() {
        let dest = get_install_state_dir(tool_root).join(format!(
            "install-registry.corrupt-{stamp}-{}",
            Uuid::new_v4().simple()
        ));
        fs::rename(&dir, &dest).map_err(|e| e.to_string())?;
        return Ok(dest.to_string_lossy().into_owned());
    }
    let single = get_install_registry_path(tool_root);
    if single.is_file() {
        let dest = get_install_state_dir(tool_root).join(format!(
            "install-registry.corrupt-{stamp}-{}.json",
            Uuid::new_v4().simple()
        ));
        fs::rename(&single, &dest).map_err(|e| e.to_string())?;
        return Ok(dest.to_string_lossy().into_owned());
    }
    Ok(String::new())
}

pub fn complete_registry_generation(tool_root: &Path) -> Result<(), String> {
    with_install_registry_lock(tool_root, || {
        let dir = get_install_registry_dir(tool_root);
        let marker = dir.join(REGISTRY_WRITING_MARKER_NAME);
        if marker.is_file() {
            fs::remove_file(marker).map_err(|e| e.to_string())?;
        }
        let tx = get_install_state_dir(tool_root).join(REGISTRY_TX_NAME);
        if tx.is_file() {
            fs::remove_file(tx).map_err(|e| e.to_string())?;
        }
        Ok(())
    })
}

pub fn restore_registry_journal(tool_root: &Path) -> Result<bool, String> {
    with_install_registry_lock(tool_root, || {
        let tx = get_install_state_dir(tool_root).join(REGISTRY_TX_NAME);
        if !tx.is_file() {
            return Ok(false);
        }
        let raw = fs::read_to_string(&tx).map_err(|e| e.to_string())?;
        let journal: RegistryTransactionJournal =
            serde_json::from_str(raw.trim_start_matches('\u{feff}')).map_err(|e| e.to_string())?;
        let dir = get_install_registry_dir(tool_root);
        let backup = get_install_state_dir(tool_root)
            .join(format!("install-registry-backup-{}.d", journal.generation));
        if dir.is_dir() {
            let failed = get_install_state_dir(tool_root).join(format!(
                "install-registry-failed-{}.d",
                Uuid::new_v4().simple()
            ));
            fs::rename(&dir, &failed).map_err(|e| e.to_string())?;
        }
        if journal.had_directory {
            fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            for entry in &journal.before_files {
                fs::copy(backup.join(&entry.name), dir.join(&entry.name))
                    .map_err(|e| e.to_string())?;
            }
        }
        fs::remove_file(&tx).map_err(|e| e.to_string())?;
        let _ = fs::remove_dir_all(&backup);
        Ok(true)
    })
}

pub fn repair_interrupted_generation(tool_root: &Path) -> Result<bool, String> {
    restore_registry_journal(tool_root)
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/registry_storage.rs"]
mod coverage_registry_storage;
