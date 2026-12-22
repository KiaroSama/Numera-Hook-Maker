//! Per-record atomic storage, cross-process locking, quarantine, and rollback journal.

use crate::path_canonical::trim_trailing_dir_sep;
use crate::registry::model::{
    INSTALL_REGISTRY_SCHEMA_VERSION, InstallRecord, InstallRegistry, InstallRegistryLoadState,
    RegistryRecord, RegistryStateKind, RegistryUpdateOutcome,
};
use crate::registry::validate::validate_managed_record;
use fs2::FileExt;
use nhm_core::clock::Utc;
use nhm_core::hash::short_hash;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::env;
use std::fs::{self, File, OpenOptions};
use std::path::{Path, PathBuf};
use uuid::Uuid;

mod journal;

pub const REGISTRY_DIR_NAME: &str = "install-registry.d";
pub const REGISTRY_META_NAME: &str = "_meta.json";
pub const REGISTRY_WRITING_MARKER_NAME: &str = "_writing.json";
pub const REGISTRY_TX_NAME: &str = "install-registry.transaction.json";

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

thread_local! {
    static HELD_REGISTRIES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
}

struct HeldRegistry;

impl Drop for HeldRegistry {
    fn drop(&mut self) {
        HELD_REGISTRIES.with(|held| {
            held.borrow_mut().pop();
        });
    }
}

/// Acquires an exclusive advisory lock file for the install registry and runs `f`.
pub fn with_install_registry_lock<T, F>(tool_root: &Path, f: F) -> Result<T, String>
where
    F: FnOnce() -> Result<T, String>,
{
    let state_dir = get_install_state_dir(tool_root);
    let key = std::path::absolute(&state_dir)
        .map_err(|e| e.to_string())?
        .to_string_lossy()
        .into_owned();
    #[cfg(windows)]
    let key = key.to_ascii_lowercase();
    if HELD_REGISTRIES.with(|held| held.borrow().contains(&key)) {
        return f();
    }
    journal::check_paths(tool_root)?;
    fs::create_dir_all(&state_dir).map_err(|e| e.to_string())?;
    let lock_path = state_dir.join("install-registry.lock");
    journal::existing(&lock_path, false)?;
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|e| e.to_string())?;
    file.lock_exclusive().map_err(|e| e.to_string())?;
    HELD_REGISTRIES.with(|held| held.borrow_mut().push(key));
    let held = HeldRegistry;
    let res = f();
    drop(held);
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
    journal::check_paths(tool_root)?;
    let dir = trim_trailing_dir_sep(&get_install_state_dir(tool_root).to_string_lossy());
    let key = short_hash(&dir.to_ascii_lowercase());
    let state_dir = get_install_state_dir(tool_root);
    fs::create_dir_all(&state_dir).map_err(|e| e.to_string())?;
    let path = state_dir.join(format!("lifecycle-{key}.lock"));
    journal::existing(&path, false)?;
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .open(&path)
        .map_err(|e| e.to_string())?;
    Ok(file)
}

fn missing_state() -> InstallRegistryLoadState {
    InstallRegistryLoadState {
        state: RegistryStateKind::Missing,
        registry: InstallRegistry::default(),
        warning: String::new(),
        corrupt_ids: Vec::new(),
    }
}

fn corrupt_state(warning: String) -> InstallRegistryLoadState {
    InstallRegistryLoadState {
        state: RegistryStateKind::Corrupt,
        warning,
        ..missing_state()
    }
}

fn read_directory_registry(tool_root: &Path) -> InstallRegistryLoadState {
    let dir = get_install_registry_dir(tool_root);
    let entries =
        match fs::read_dir(&dir).and_then(|entries| entries.collect::<Result<Vec<_>, _>>()) {
            Ok(entries) => entries,
            Err(e) => return corrupt_state(format!("Cannot read registry directory: {e}")),
        };
    let mut names: Vec<_> = entries
        .into_iter()
        .map(|e| e.path())
        .filter(|p| {
            p.extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        })
        .collect();
    names.sort();
    if names.len() > journal::MAX_FILES {
        return corrupt_state("Registry file bound exceeded.".into());
    }
    let mut bytes = 0u64;
    let mut registry = InstallRegistry::default();
    let mut seen = std::collections::HashSet::new();
    let mut corrupt_ids = Vec::new();
    for path in names {
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            return corrupt_state("Registry contains a non-UTF8 filename.".to_owned());
        };
        if !seen.insert(name.to_ascii_lowercase()) {
            return corrupt_state(format!("Duplicate registry file identity: {name}"));
        }
        let raw = journal::existing(&path, false).and_then(|exists| {
            if !exists {
                return Err("Registry file disappeared.".to_owned());
            }
            let size = fs::metadata(&path).map_err(|e| e.to_string())?.len();
            bytes = bytes.saturating_add(size);
            if bytes > journal::MAX_BYTES {
                return Err("Registry byte bound exceeded.".into());
            }
            fs::read_to_string(&path).map_err(|e| e.to_string())
        });
        if name.eq_ignore_ascii_case(REGISTRY_META_NAME) {
            match raw.and_then(|raw| journal::meta_version(&raw)) {
                Ok(version) => registry.version = version,
                Err(e) => return corrupt_state(e),
            }
        } else {
            match raw.and_then(|raw| journal::parse_record(name, &raw)) {
                Ok(record) => registry.installs.push(record),
                Err(_) => {
                    if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                        corrupt_ids.push(stem.to_owned());
                    }
                }
            }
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

fn read_legacy_single_file(path: &Path) -> InstallRegistryLoadState {
    let Ok(raw) = fs::read_to_string(path) else {
        return corrupt_state("Unable to read legacy install-registry.json.".to_owned());
    };
    let cleaned = raw.trim_start_matches('\u{feff}');
    let Ok(value) = serde_json::from_str::<Value>(cleaned) else {
        return corrupt_state("Malformed JSON in install-registry.json.".to_owned());
    };
    let version = match journal::meta_version(cleaned) {
        Ok(version) => version,
        Err(e) => return corrupt_state(e),
    };
    let Some(arr) = value.get("installs").and_then(Value::as_array) else {
        return corrupt_state("Missing installs array in install-registry.json.".to_owned());
    };
    let mut installs = Vec::with_capacity(arr.len());
    let mut seen = std::collections::HashSet::new();
    for item in arr {
        let Some(id) = item.get("id").and_then(Value::as_str) else {
            return corrupt_state("Corrupt record in legacy install-registry.json.".to_owned());
        };
        if !is_record_id_safe(id)
            || !seen.insert(id.to_ascii_lowercase())
            || item
                .get("friendlyName")
                .and_then(Value::as_str)
                .is_none_or(|name| name.trim().is_empty())
        {
            return corrupt_state(
                "Corrupt record identity in legacy install-registry.json.".to_owned(),
            );
        }
        match RegistryRecord::from_json_value(item.clone()) {
            Ok(record) => installs.push(record),
            Err(_) => {
                return corrupt_state("Corrupt record in legacy install-registry.json.".to_owned());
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

fn registry_exists(tool_root: &Path) -> Result<bool, String> {
    journal::check_paths(tool_root)?;
    Ok(
        journal::existing(&get_install_registry_dir(tool_root), true)?
            || journal::existing(&get_install_registry_path(tool_root), false)?
            || journal::interrupted(tool_root)?,
    )
}

fn read_install_registry_state_unlocked(
    tool_root: &Path,
) -> Result<InstallRegistryLoadState, String> {
    if journal::interrupted(tool_root)? {
        return journal::previous(tool_root);
    }
    if journal::existing(&get_install_registry_dir(tool_root), true)? {
        return Ok(read_directory_registry(tool_root));
    }
    let single = get_install_registry_path(tool_root);
    if journal::existing(&single, false)? {
        return Ok(read_legacy_single_file(&single));
    }
    Ok(missing_state())
}

pub fn read_install_registry_state(tool_root: &Path) -> InstallRegistryLoadState {
    let state = registry_exists(tool_root).and_then(|exists| {
        if exists {
            with_install_registry_lock(tool_root, || {
                read_install_registry_state_unlocked(tool_root)
            })
        } else {
            Ok(missing_state())
        }
    });
    state.unwrap_or_else(corrupt_state)
}

pub fn read_install_registry(tool_root: &Path) -> InstallRegistry {
    read_install_registry_state(tool_root).registry
}

pub(crate) fn find_record_file(tool_root: &Path, id: &str) -> Result<Option<PathBuf>, String> {
    let path = record_path(tool_root, id)?;
    let dir = get_install_registry_dir(tool_root);
    if !journal::existing(&dir, true)? {
        return Ok(None);
    }
    #[cfg(not(windows))]
    let selected = {
        // Keep the earlier name-only lookup for legacy mixed-case extensions.
        let mut matching = Vec::new();
        for entry in fs::read_dir(get_install_registry_dir(tool_root)).map_err(|e| e.to_string())? {
            let candidate = entry.map_err(|e| e.to_string())?.path();
            if candidate
                .file_stem()
                .and_then(|stem| stem.to_str())
                .is_some_and(|stem| stem.eq_ignore_ascii_case(id))
                && candidate
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
                && journal::existing(&candidate, false)?
            {
                matching.push(candidate);
            }
        }
        if matching.len() > 1 {
            return Err(format!("Duplicate registry files for record {id}."));
        }
        matching.pop()
    };
    #[cfg(windows)]
    let selected = journal::existing(&path, false)?.then_some(path);
    #[cfg(not(windows))]
    let _ = path;
    if let Some(ref existing) = selected {
        let filename = existing
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("Invalid registry filename")?;
        let raw = journal::read_text(existing, journal::MAX_BYTES)?;
        let record = journal::parse_record(filename, &raw)?;
        if record.id() != id {
            return Err(format!("Registry record identity does not match {id}."));
        }
    }
    Ok(selected)
}

fn read_managed_file(path: &Path, id: &str) -> Result<InstallRecord, String> {
    let raw = journal::read_text(path, journal::MAX_BYTES)?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or("Invalid registry filename.")?;
    match journal::parse_record(name, &raw)? {
        RegistryRecord::Managed(record) if record.id == id => Ok(record),
        _ => Err(format!("Registry record identity does not match {id}.")),
    }
}

pub fn get_install_record_by_id(tool_root: &Path, id: &str) -> Option<InstallRecord> {
    if !is_record_id_safe(id) || !registry_exists(tool_root).ok()? {
        return None;
    }
    with_install_registry_lock(tool_root, || {
        if !journal::interrupted(tool_root)?
            && journal::existing(&get_install_registry_dir(tool_root), true)?
        {
            journal::assert_live_meta(tool_root)?;
            return find_record_file(tool_root, id)?
                .map(|p| read_managed_file(&p, id))
                .transpose();
        }
        // Only legacy registries and interrupted transactions require a full snapshot lookup.
        let state = read_install_registry_state_unlocked(tool_root)?;
        if state.state == RegistryStateKind::Corrupt {
            return Err(state.warning);
        }
        Ok(state.registry.installs.into_iter().find_map(|r| match r {
            RegistryRecord::Managed(m) if m.id == id => Some(m),
            _ => None,
        }))
    })
    .ok()
    .flatten()
}

pub fn save_install_registry(tool_root: &Path, registry: &InstallRegistry) -> Result<(), String> {
    with_install_registry_lock(tool_root, || {
        save_install_registry_unlocked(tool_root, registry)
    })
}

fn write_registry_json_if_changed(path: &Path, value: Value) -> Result<(), String> {
    let expected = serde_json::to_string_pretty(&value).map_err(|e| e.to_string())?;
    if journal::existing(path, false)?
        && fs::metadata(path).is_ok_and(|m| m.len() == expected.len() as u64)
        && fs::read(path).is_ok_and(|existing| existing == expected.as_bytes())
    {
        return Ok(());
    }
    journal::atomic_text(path, &expected)
}

fn verify_incremental_growth(
    dir: &Path,
    target: &Path,
    record_bytes: u64,
    meta_bytes: u64,
) -> Result<(), String> {
    verify_growth_with_limits(
        dir,
        target,
        record_bytes,
        meta_bytes,
        journal::MAX_FILES,
        journal::MAX_BYTES,
    )
}

fn verify_growth_with_limits(
    dir: &Path,
    target: &Path,
    record_bytes: u64,
    meta_bytes: u64,
    max_files: usize,
    max_bytes: u64,
) -> Result<(), String> {
    let existing = journal::existing(target, false)?;
    if existing
        && meta_bytes == 0
        && fs::metadata(target).map_err(|e| e.to_string())?.len() >= record_bytes
    {
        // Replacements that cannot grow the committed snapshot need no census.
        return Ok(());
    }
    let mut count = 1 + usize::from(meta_bytes > 0);
    let mut bytes = record_bytes.saturating_add(meta_bytes);
    // The directory is authoritative after external changes and journal recovery.
    // Windows directory enumeration already carries the length and reparse bits.
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let entry = entry.map_err(|e| e.to_string())?;
        let path = entry.path();
        if !path
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json"))
        {
            continue;
        }
        let metadata = entry.metadata().map_err(|e| e.to_string())?;
        journal::validate_kind(&path, &metadata, false)?;
        if path == target
            || (cfg!(windows) && path.as_os_str().eq_ignore_ascii_case(target.as_os_str()))
        {
            continue;
        }
        count += 1;
        bytes = bytes.saturating_add(metadata.len());
    }
    if count > max_files || bytes > max_bytes {
        return Err("Registry growth budget exceeded; review the retained registry records".into());
    }
    Ok(())
}

pub fn save_install_registry_unlocked(
    tool_root: &Path,
    registry: &InstallRegistry,
) -> Result<(), String> {
    journal::save(tool_root, registry)
}

pub(crate) fn replace_legacy_binding(
    root: &Path,
    prior: &InstallRecord,
    mut replacement: InstallRecord,
) -> RegistryUpdateOutcome {
    let result = with_install_registry_lock(root, || {
        journal::restore(root)?;
        let mut state = read_install_registry_state_unlocked(root)?;
        if state.state != RegistryStateKind::Ok
            || !validate_managed_record(&replacement).ok
            || state
                .registry
                .installs
                .iter()
                .any(|row| row.id() == replacement.id)
            || !prior
                .installed_client_names()
                .iter()
                .all(|client| replacement.installed_client_names().contains(client))
        {
            return Err("Cannot migrate a partial or conflicting install binding.".into());
        }
        let Some(RegistryRecord::Managed(row)) = state
            .registry
            .installs
            .iter_mut()
            .find(|r| r.id() == prior.id)
        else {
            return Err("Legacy binding disappeared before publication.".into());
        };
        if row != prior {
            return Err("Legacy binding changed before publication.".into());
        }
        row.id.clone_from(&replacement.id);
        replacement.extra.clone_from(&prior.extra);
        state.registry.upsert_managed(replacement);
        if let Err(error) = save_install_registry_unlocked(root, &state.registry) {
            return match journal::restore(root) {
                Ok(_) => Err(error),
                Err(restore) => Err(format!(
                    "{error}; registry rollback requires manual recovery: {restore}"
                )),
            };
        }
        Ok(())
    });
    RegistryUpdateOutcome {
        ok: result.is_ok(),
        warning: result.err().unwrap_or_default(),
        quarantine_path: String::new(),
    }
}

#[cfg(test)]
pub(crate) fn interrupt_next_migration_commit() {
    journal::INTERRUPT.set(true);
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
        let target = record_path(tool_root, &record.id)?;
        journal::restore(tool_root)?;
        let dir = get_install_registry_dir(tool_root);
        let single = get_install_registry_path(tool_root);
        if !journal::existing(&dir, true)? && journal::existing(&single, false)? {
            let state = read_legacy_single_file(&single);
            if state.state != RegistryStateKind::Ok {
                return Err(state.warning);
            }
            let mut full = state.registry;
            for existing in &full.installs {
                journal::validate_record_version(existing)?;
            }
            full.upsert_managed(record);
            save_install_registry_unlocked(tool_root, &full)?;
            return Ok(RegistryUpdateOutcome {
                ok: true,
                warning: String::new(),
                quarantine_path: String::new(),
            });
        }

        let has_meta = journal::assert_live_meta(tool_root)?;
        fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let mut mini = InstallRegistry::default();
        let target = if let Some(existing) = find_record_file(tool_root, &record.id)? {
            let existing_record =
                RegistryRecord::Managed(read_managed_file(&existing, &record.id)?);
            journal::validate_record_version(&existing_record)?;
            mini.installs.push(existing_record);
            existing
        } else {
            target
        };
        mini.upsert_managed(record);
        let val = serde_json::to_value(mini.installs.first().ok_or("Missing updated record")?)
            .map_err(|e| e.to_string())?;
        let meta_value = json!({ "version": INSTALL_REGISTRY_SCHEMA_VERSION });
        verify_incremental_growth(
            &dir,
            &target,
            serde_json::to_string_pretty(&val)
                .map_err(|e| e.to_string())?
                .len() as u64,
            if has_meta {
                0
            } else {
                serde_json::to_string_pretty(&meta_value)
                    .map_err(|e| e.to_string())?
                    .len() as u64
            },
        )?;
        let meta_path = dir.join(REGISTRY_META_NAME);
        if !has_meta {
            write_registry_json_if_changed(&meta_path, meta_value)?;
        }
        write_registry_json_if_changed(&target, val)?;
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
    journal::check_paths(tool_root)?;
    if journal::interrupted(tool_root)? {
        return Err("Recover the registry transaction before quarantining records.".to_owned());
    }
    let path = record_path(tool_root, id)?;
    if !journal::existing(&path, false)? {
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
    journal::check_paths(tool_root)?;
    if journal::interrupted(tool_root)? {
        return Err("Recover the registry transaction before quarantining its files.".to_owned());
    }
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
        if !journal::interrupted(tool_root)? {
            return Err("Cannot activate a registry without its transaction journal.".to_owned());
        }
        journal::activate(tool_root)
    })
}

pub fn restore_registry_journal(tool_root: &Path) -> Result<bool, String> {
    if !registry_exists(tool_root)? {
        return Ok(false);
    }
    with_install_registry_lock(tool_root, || journal::restore(tool_root))
}

pub fn repair_interrupted_generation(tool_root: &Path) -> Result<bool, String> {
    restore_registry_journal(tool_root)
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/registry_storage.rs"]
mod coverage_registry_storage;
