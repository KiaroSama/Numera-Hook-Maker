//! Changed-file rollback journal. The marker is authoritative until verified activation.

use super::*;
use nhm_core::hash::sha256_hex;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

type Files = BTreeMap<String, String>;
pub(super) const MAX_FILES: usize = 10_000;
pub(super) const MAX_BYTES: u64 = 64 * 1024 * 1024;
const MAX_MARKER_BYTES: u64 = 160 * 1024 * 1024;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Delta {
    schema: u32,
    generation: String,
    had_directory: bool,
    before_files: Vec<JournalFileEntry>,
    intended_files: Vec<JournalFileEntry>,
    changes: Vec<Change>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Change {
    name: String,
    before: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Legacy {
    schema: u32,
    generation: String,
    had_directory: bool,
    before_files: Vec<JournalFileEntry>,
    expected_files: Vec<String>,
    expected_records: Vec<JournalFileEntry>,
}

enum Transaction {
    Delta(Delta),
    Legacy(Legacy),
}

#[cfg(test)]
thread_local! {
    pub(super) static READS: std::cell::Cell<usize> = const {std::cell::Cell::new(0)};
    pub(super) static CHECKS: std::cell::Cell<usize> = const {std::cell::Cell::new(0)};
    pub(super) static WRITES: std::cell::Cell<usize> = const {std::cell::Cell::new(0)};
    pub(super) static DELTAS: std::cell::Cell<usize> = const {std::cell::Cell::new(0)};
    pub(super) static INTERRUPT: std::cell::Cell<bool> = const {std::cell::Cell::new(false)};
}

fn marker_path(root: &Path) -> PathBuf {
    get_install_state_dir(root).join(REGISTRY_TX_NAME)
}

pub(super) fn validate_kind(
    path: &Path,
    meta: &fs::Metadata,
    directory: bool,
) -> Result<(), String> {
    #[cfg(windows)]
    let reparse = {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x400 != 0
    };
    #[cfg(not(windows))]
    let reparse = false;
    if reparse
        || meta.file_type().is_symlink()
        || if directory {
            !meta.is_dir()
        } else {
            !meta.is_file()
        }
    {
        return Err(format!(
            "Registry path is redirected or has the wrong type: {}",
            path.display()
        ));
    }
    Ok(())
}

pub(super) fn existing(path: &Path, directory: bool) -> Result<bool, String> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            validate_kind(path, &meta, directory)?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!(
            "Cannot inspect registry path {}: {e}",
            path.display()
        )),
    }
}

pub(super) fn check_paths(root: &Path) -> Result<(), String> {
    let state = get_install_state_dir(root);
    if crate::path_canonical::path_has_reparse_component(&state) {
        return Err("Registry state directory is redirected.".to_owned());
    }
    existing(&state, true)?;
    existing(&get_install_registry_dir(root), true)?;
    existing(&get_install_registry_path(root), false)?;
    Ok(())
}

pub(super) fn interrupted(root: &Path) -> Result<bool, String> {
    let marker = existing(&marker_path(root), false)?;
    if existing(
        &get_install_registry_dir(root).join(REGISTRY_WRITING_MARKER_NAME),
        false,
    )? {
        return Err(
            "Legacy incomplete registry generation marker has no verified committed snapshot."
                .to_owned(),
        );
    }
    Ok(marker)
}

pub(super) fn meta_version(raw: &str) -> Result<u32, String> {
    let value: Value = serde_json::from_str(raw.trim_start_matches('\u{feff}'))
        .map_err(|_| "Malformed _meta.json in install-registry.d.".to_owned())?;
    let version = value
        .get("version")
        .and_then(|v| {
            v.as_u64()
                .and_then(|n| u32::try_from(n).ok())
                .or_else(|| v.as_str()?.parse().ok())
        })
        .filter(|&v| v > 0)
        .ok_or("Malformed _meta.json version.")?;
    if version > INSTALL_REGISTRY_SCHEMA_VERSION {
        return Err(format!(
            "Unsupported registry version {version} (max {INSTALL_REGISTRY_SCHEMA_VERSION})"
        ));
    }
    Ok(version)
}

pub(super) fn assert_live_meta(root: &Path) -> Result<bool, String> {
    let dir = get_install_registry_dir(root);
    let path = dir.join(REGISTRY_META_NAME);
    if existing(&path, false)? {
        meta_version(&read_text(&path, 4_194_304)?)?;
        return Ok(true);
    }
    #[cfg(not(windows))]
    if existing(&dir, true)? {
        let mut alternate = None;
        for entry in fs::read_dir(&dir).map_err(|e| e.to_string())? {
            let path = entry.map_err(|e| e.to_string())?.path();
            if path
                .file_name()
                .is_some_and(|name| name.eq_ignore_ascii_case(REGISTRY_META_NAME))
                && alternate.replace(path).is_some()
            {
                return Err("Duplicate registry metadata files.".to_owned());
            }
        }
        if let Some(path) = alternate {
            meta_version(&read_text(&path, 4_194_304)?)?;
            return Ok(true);
        }
    }
    Ok(false)
}

fn valid_name(name: &str) -> bool {
    name.eq_ignore_ascii_case(REGISTRY_META_NAME)
        || (name.to_ascii_lowercase().ends_with(".json")
            && is_record_id_safe(&name[..name.len() - 5]))
}

fn valid_hex(s: &str, size: usize) -> bool {
    s.len() == size && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn read_text(path: &Path, limit: u64) -> Result<String, String> {
    if !existing(path, false)? {
        return Err(format!("Missing registry file: {}", path.display()));
    }
    if fs::metadata(path).map_err(|e| e.to_string())?.len() > limit {
        return Err(format!("Oversized registry file: {}", path.display()));
    }
    #[cfg(test)]
    READS.set(READS.get() + 1);
    fs::read_to_string(path).map_err(|e| e.to_string())
}

fn files(dir: &Path) -> Result<Files, String> {
    let mut files = Files::new();
    if !existing(dir, true)? {
        return Ok(files);
    }
    let mut seen = BTreeSet::new();
    let mut size = 0;
    for entry in fs::read_dir(dir).map_err(|e| e.to_string())? {
        let path = entry.map_err(|e| e.to_string())?.path();
        if !path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"))
        {
            continue;
        }
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or("Non-UTF8 registry filename.")?;
        if !valid_name(name) || !seen.insert(name.to_ascii_lowercase()) {
            return Err(format!(
                "Invalid or duplicate registry file identity: {name}"
            ));
        }
        if files.len() >= MAX_FILES {
            return Err("Registry file bound exceeded.".to_owned());
        }
        let raw = read_text(&path, MAX_BYTES - size)?;
        size += raw.len() as u64;
        files.insert(name.to_owned(), raw);
    }
    Ok(files)
}

pub(super) fn parse_record(name: &str, raw: &str) -> Result<RegistryRecord, String> {
    let value: Value =
        serde_json::from_str(raw.trim_start_matches('\u{feff}')).map_err(|e| e.to_string())?;
    let id = value
        .get("id")
        .and_then(Value::as_str)
        .ok_or("Record has no id.")?;
    if !is_record_id_safe(id)
        || !name.eq_ignore_ascii_case(&format!("{id}.json"))
        || value
            .get("friendlyName")
            .and_then(Value::as_str)
            .is_none_or(|s| s.trim().is_empty())
    {
        return Err(format!("Record has an invalid identity: {name}"));
    }
    RegistryRecord::from_json_value(value).map_err(|e| e.to_string())
}

pub(super) fn validate_record_version(record: &RegistryRecord) -> Result<(), String> {
    use crate::registry::model::{DISCOVERED_RECORD_SCHEMA_VERSION, MANAGED_RECORD_SCHEMA_VERSION};
    let (schema, maximum) = match record {
        RegistryRecord::Managed(record) => (record.schema, MANAGED_RECORD_SCHEMA_VERSION),
        RegistryRecord::Discovered(record) => (record.schema, DISCOVERED_RECORD_SCHEMA_VERSION),
    };
    if schema > maximum {
        return Err(format!(
            "Unsupported record schema {schema} for {}",
            record.id()
        ));
    }
    Ok(())
}

fn load(files: &Files) -> Result<InstallRegistry, String> {
    let mut registry = InstallRegistry::default();
    for (name, raw) in files {
        if name.eq_ignore_ascii_case(REGISTRY_META_NAME) {
            registry.version = meta_version(raw)?;
        } else {
            let record = parse_record(name, raw)?;
            validate_record_version(&record)?;
            registry.installs.push(record);
        }
    }
    Ok(registry)
}

fn digest(raw: &str, legacy: bool) -> String {
    sha256_hex(
        (if legacy {
            raw.trim_start_matches('\u{feff}')
        } else {
            raw
        })
        .as_bytes(),
    )
}

fn manifest(files: &Files) -> Vec<JournalFileEntry> {
    files
        .iter()
        .map(|(name, raw)| JournalFileEntry {
            name: name.clone(),
            sha256: digest(raw, false),
        })
        .collect()
}

fn verify_manifest(entries: &[JournalFileEntry]) -> Result<BTreeMap<String, String>, String> {
    if entries.len() > MAX_FILES {
        return Err("Invalid registry transaction collection.".to_owned());
    }
    let mut seen = BTreeSet::new();
    let mut result = BTreeMap::new();
    for entry in entries {
        if !valid_name(&entry.name)
            || !seen.insert(entry.name.to_ascii_lowercase())
            || !valid_hex(&entry.sha256, 64)
        {
            return Err(format!(
                "Invalid registry snapshot file identity: {}",
                entry.name
            ));
        }
        result.insert(entry.name.clone(), entry.sha256.clone());
    }
    Ok(result)
}

fn compare(files: &Files, expected: &[JournalFileEntry], legacy: bool) -> Result<(), String> {
    let expected = verify_manifest(expected)?;
    if files.len() != expected.len()
        || files.iter().any(|(name, raw)| {
            expected
                .get(name)
                .is_none_or(|sha| *sha != digest(raw, legacy))
        })
    {
        return Err("Registry snapshot failed its recorded file set or digest.".to_owned());
    }
    Ok(())
}

fn verify_delta(delta: &Delta) -> Result<(), String> {
    let before = verify_manifest(&delta.before_files)?;
    let after = verify_manifest(&delta.intended_files)?;
    let mut spelling = BTreeMap::new();
    for name in before.keys().chain(after.keys()) {
        if spelling
            .insert(name.to_ascii_lowercase(), name)
            .is_some_and(|prior| prior != name)
        {
            return Err("Conflicting registry transaction filename casing.".to_owned());
        }
    }
    if !delta.had_directory && !before.is_empty() {
        return Err("Invalid registry transaction origin.".to_owned());
    }
    let changed: BTreeSet<_> = before
        .keys()
        .chain(after.keys())
        .filter(|name| before.get(*name) != after.get(*name))
        .collect();
    let mut seen = BTreeSet::new();
    for change in &delta.changes {
        if !changed.contains(&change.name)
            || !seen.insert(&change.name)
            || change
                .before
                .as_ref()
                .map(|raw| digest(raw, false))
                .as_ref()
                != before.get(&change.name)
        {
            return Err("Invalid registry transaction preimage.".to_owned());
        }
    }
    if seen != changed || seen.is_empty() {
        return Err("Incomplete registry transaction preimages.".to_owned());
    }
    Ok(())
}

fn read_transaction(root: &Path) -> Result<Transaction, String> {
    let raw = read_text(&marker_path(root), MAX_MARKER_BYTES)?;
    let value: Value = serde_json::from_str(raw.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("Malformed registry transaction journal: {e}"))?;
    let generation = value
        .get("generation")
        .and_then(Value::as_str)
        .ok_or("Registry journal has no generation.")?;
    if !valid_hex(generation, 32) {
        return Err("Unsupported or corrupt registry transaction journal.".to_owned());
    }
    match value.get("schema").and_then(Value::as_u64) {
        Some(2) => {
            let delta: Delta = serde_json::from_str(raw.trim_start_matches('\u{feff}'))
                .map_err(|e| e.to_string())?;
            if delta.schema != 2 {
                return Err("Unsupported registry transaction journal schema.".to_owned());
            }
            verify_delta(&delta)?;
            Ok(Transaction::Delta(delta))
        }
        Some(1) => {
            if raw.len() > 4_194_304 {
                return Err("Oversized legacy registry journal.".to_owned());
            }
            let journal: Legacy = serde_json::from_str(raw.trim_start_matches('\u{feff}'))
                .map_err(|e| e.to_string())?;
            if journal.schema != 1 {
                return Err("Unsupported registry transaction journal schema.".to_owned());
            }
            verify_manifest(&journal.before_files)?;
            let expected = verify_manifest(&journal.expected_records)?;
            let names: BTreeSet<_> = journal.expected_files.iter().collect();
            if !journal.had_directory && !journal.before_files.is_empty()
                || names.len() != journal.expected_files.len()
                || names != expected.keys().collect()
                || expected
                    .keys()
                    .any(|n| n.eq_ignore_ascii_case(REGISTRY_META_NAME))
            {
                return Err("Invalid legacy registry transaction manifest.".to_owned());
            }
            Ok(Transaction::Legacy(journal))
        }
        _ => Err("Unsupported registry transaction journal schema.".to_owned()),
    }
}

fn backup_path(root: &Path, journal: &Legacy) -> PathBuf {
    get_install_state_dir(root).join(format!("install-registry-backup-{}.d", journal.generation))
}

fn live_files(root: &Path) -> Result<Files, String> {
    let live = files(&get_install_registry_dir(root))?;
    for (name, raw) in &live {
        if name.eq_ignore_ascii_case(REGISTRY_META_NAME) {
            meta_version(raw)?;
        }
    }
    Ok(live)
}

fn previous_files(root: &Path, tx: &Transaction) -> Result<Option<Files>, String> {
    match tx {
        Transaction::Delta(delta) => {
            let mut live = live_files(root)?;
            let before = verify_manifest(&delta.before_files)?;
            let after = verify_manifest(&delta.intended_files)?;
            if live
                .keys()
                .any(|name| !before.contains_key(name) && !after.contains_key(name))
            {
                return Err("Unexpected registry file during interrupted transaction.".to_owned());
            }
            for change in &delta.changes {
                if let Some(raw) = &change.before {
                    live.insert(change.name.clone(), raw.clone());
                } else {
                    live.remove(&change.name);
                }
            }
            compare(&live, &delta.before_files, false)?;
            if !delta.had_directory {
                return Ok(None);
            }
            load(&live)?;
            Ok(Some(live))
        }
        Transaction::Legacy(journal) => {
            live_files(root)?;
            if !journal.had_directory {
                return Ok(None);
            }
            let backup = backup_path(root, journal);
            if !existing(&backup, true)? {
                return Err("Registry rollback snapshot is missing.".to_owned());
            }
            let before = files(&backup)?;
            compare(&before, &journal.before_files, true)?;
            load(&before)?;
            Ok(Some(before))
        }
    }
}

pub(super) fn previous(root: &Path) -> Result<InstallRegistryLoadState, String> {
    let tx = read_transaction(root)?;
    if let Some(before) = previous_files(root, &tx)? {
        return Ok(InstallRegistryLoadState {
            state: RegistryStateKind::Ok,
            registry: load(&before)?,
            warning: "Previous committed snapshot during an incomplete registry transaction."
                .to_owned(),
            corrupt_ids: Vec::new(),
        });
    }
    let single = get_install_registry_path(root);
    let loaded = if existing(&single, false)? {
        read_legacy_single_file(&single)
    } else {
        missing_state()
    };
    if loaded.state == RegistryStateKind::Corrupt {
        return Err(loaded.warning);
    }
    Ok(loaded)
}

pub(super) fn atomic_text(path: &Path, raw: &str) -> Result<(), String> {
    existing(path, false)?;
    let parent = path.parent().ok_or("Registry path has no parent.")?;
    if !existing(parent, true)? {
        return Err("Registry parent directory is missing.".to_owned());
    }
    let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    temp.write_all(raw.as_bytes()).map_err(|e| e.to_string())?;
    temp.as_file().sync_all().map_err(|e| e.to_string())?;
    temp.persist(path).map_err(|e| e.to_string())?;
    #[cfg(test)]
    WRITES.set(WRITES.get() + 1);
    Ok(())
}

fn clear_marker(root: &Path, tx: &Transaction) -> Result<(), String> {
    fs::remove_file(marker_path(root)).map_err(|e| e.to_string())?;
    if let Transaction::Legacy(journal) = tx {
        let backup = backup_path(root, journal);
        if existing(&backup, true).unwrap_or(false) {
            for entry in &journal.before_files {
                let path = backup.join(&entry.name);
                if existing(&path, false).unwrap_or(false) {
                    let _ = fs::remove_file(path);
                }
            }
            let _ = fs::remove_dir(backup);
        }
    }
    Ok(())
}

pub(super) fn activate(root: &Path) -> Result<(), String> {
    let tx = read_transaction(root)?;
    let mut live = live_files(root)?;
    if load(&live)?.version != INSTALL_REGISTRY_SCHEMA_VERSION
        || !live
            .keys()
            .any(|n| n.eq_ignore_ascii_case(REGISTRY_META_NAME))
    {
        return Err("Registry metadata was not committed.".to_owned());
    }
    match &tx {
        Transaction::Delta(delta) => compare(&live, &delta.intended_files, false)?,
        Transaction::Legacy(journal) => {
            live.retain(|name, _| !name.eq_ignore_ascii_case(REGISTRY_META_NAME));
            compare(&live, &journal.expected_records, true)?;
        }
    }
    clear_marker(root, &tx)
}

fn failed_path(root: &Path) -> PathBuf {
    get_install_state_dir(root).join(format!(
        "install-registry-failed-{}.d",
        Uuid::new_v4().simple()
    ))
}

pub(super) fn restore(root: &Path) -> Result<bool, String> {
    if !interrupted(root)? {
        return Ok(false);
    }
    let tx = read_transaction(root)?;
    let before = previous_files(root, &tx)?;
    let dir = get_install_registry_dir(root);
    if before.is_none() {
        let single = get_install_registry_path(root);
        if existing(&single, false)?
            && read_legacy_single_file(&single).state == RegistryStateKind::Corrupt
        {
            return Err("The previous legacy registry is corrupt.".to_owned());
        }
    }
    match (&tx, before) {
        (Transaction::Delta(delta), Some(before)) => {
            let failed = failed_path(root);
            let live = live_files(root)?;
            let mut saved = false;
            for change in &delta.changes {
                if let Some(raw) = live.get(&change.name)
                    && Some(raw) != change.before.as_ref()
                {
                    if !saved {
                        fs::create_dir(&failed).map_err(|e| e.to_string())?;
                        saved = true;
                    }
                    atomic_text(&failed.join(&change.name), raw)?;
                }
            }
            fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
            for change in delta.changes.iter().rev() {
                let path = dir.join(&change.name);
                if let Some(raw) = &change.before {
                    if live.get(&change.name) != Some(raw) {
                        atomic_text(&path, raw)?;
                    }
                } else if existing(&path, false)? {
                    fs::remove_file(path).map_err(|e| e.to_string())?;
                }
            }
            if files(&dir)? != before {
                return Err("Registry rollback verification failed.".to_owned());
            }
        }
        (_, before) => {
            if existing(&dir, true)? {
                fs::rename(&dir, failed_path(root)).map_err(|e| e.to_string())?;
            }
            if let Some(before) = before {
                fs::create_dir(&dir).map_err(|e| e.to_string())?;
                for (name, raw) in &before {
                    atomic_text(&dir.join(name), raw)?;
                }
                if files(&dir)? != before {
                    return Err("Registry rollback verification failed.".to_owned());
                }
            }
        }
    }
    clear_marker(root, &tx)?;
    Ok(true)
}

fn check_snapshot_bound(files: &Files, max_bytes: u64) -> Result<(), String> {
    if files.len() > MAX_FILES || files.values().map(|v| v.len() as u64).sum::<u64>() > max_bytes {
        return Err("Registry snapshot exceeds its file or byte bound.".to_owned());
    }
    Ok(())
}

fn retain_original_bytes(before: &Files, intended: Files, max_bytes: u64) -> Result<Files, String> {
    let names: BTreeMap<_, _> = before
        .keys()
        .map(|name| (name.to_ascii_lowercase(), name))
        .collect();
    let retained = intended
        .into_iter()
        .map(|(name, raw)| {
            if let Some(prior_name) = names.get(&name.to_ascii_lowercase()) {
                let old = &before[*prior_name];
                if old == &raw
                    || serde_json::from_str::<Value>(old.trim_start_matches('\u{feff}')).ok()
                        == serde_json::from_str::<Value>(&raw).ok()
                {
                    return ((*prior_name).clone(), old.clone());
                }
                return ((*prior_name).clone(), raw);
            }
            (name, raw)
        })
        .collect();
    check_snapshot_bound(&retained, max_bytes)?;
    Ok(retained)
}

pub(super) fn save(root: &Path, registry: &InstallRegistry) -> Result<(), String> {
    check_paths(root)?;
    if registry.version == 0 || registry.version > INSTALL_REGISTRY_SCHEMA_VERSION {
        return Err("Unsupported registry snapshot version.".to_owned());
    }
    let mut intended = Files::new();
    let mut seen = BTreeSet::new();
    for record in &registry.installs {
        let id = record.id();
        if !is_record_id_safe(id) || !seen.insert(id.to_ascii_lowercase()) {
            return Err(format!("Unsafe or duplicate install-record id: {id}"));
        }
        let raw = serde_json::to_string_pretty(record).map_err(|e| e.to_string())?;
        let name = format!("{id}.json");
        parse_record(&name, &raw)?;
        validate_record_version(record)?;
        intended.insert(name, raw);
    }
    intended.insert(
        REGISTRY_META_NAME.to_owned(),
        serde_json::to_string_pretty(&json!({"version": INSTALL_REGISTRY_SCHEMA_VERSION}))
            .map_err(|e| e.to_string())?,
    );
    check_snapshot_bound(&intended, MAX_BYTES)?;
    restore(root)?;
    let dir = get_install_registry_dir(root);
    let had_directory = existing(&dir, true)?;
    let before = files(&dir)?;
    load(&before)?;
    let single = get_install_registry_path(root);
    if !had_directory && existing(&single, false)? {
        let legacy = read_legacy_single_file(&single);
        if legacy.state == RegistryStateKind::Corrupt {
            return Err("The previous legacy registry is corrupt.".to_owned());
        }
        for record in &legacy.registry.installs {
            validate_record_version(record)?;
        }
    }
    let intended = retain_original_bytes(&before, intended, MAX_BYTES)?;
    let mut changes: Vec<_> = before
        .keys()
        .chain(intended.keys())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter(|name| {
            #[cfg(test)]
            CHECKS.set(CHECKS.get() + 1);
            before.get(*name) != intended.get(*name)
        })
        .map(|name| Change {
            name: name.clone(),
            before: before.get(name).cloned(),
        })
        .collect();
    #[cfg(test)]
    DELTAS.set(changes.len());
    if changes.is_empty() {
        return Ok(());
    }
    // Shrinking writes and deletions precede growth so an interrupted live generation
    // cannot exceed the bound when either committed snapshot fits.
    changes.sort_by_key(|change| {
        intended.get(&change.name).map_or(0, |raw| raw.len() as i64)
            - change.before.as_ref().map_or(0, |raw| raw.len() as i64)
    });
    let delta = Delta {
        schema: 2,
        generation: Uuid::new_v4().simple().to_string(),
        had_directory,
        before_files: manifest(&before),
        intended_files: manifest(&intended),
        changes,
    };
    verify_delta(&delta)?;
    let marker = serde_json::to_string(&delta).map_err(|e| e.to_string())?;
    if marker.len() as u64 > MAX_MARKER_BYTES {
        return Err("Registry transaction exceeds its byte bound.".to_owned());
    }
    atomic_text(&marker_path(root), &marker)?;
    fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    for change in &delta.changes {
        let path = dir.join(&change.name);
        if let Some(raw) = intended.get(&change.name) {
            atomic_text(&path, raw)?;
        } else {
            existing(&path, false)?;
            fs::remove_file(path).map_err(|e| e.to_string())?;
        }
    }
    #[cfg(test)]
    if INTERRUPT.replace(false) {
        return Err("Simulated interruption before activation".into());
    }
    activate(root)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn original_padding_cannot_push_intended_snapshot_past_bound() {
        let before = Files::from([(
            "keep.json".to_owned(),
            format!("{}{}", " ".repeat(40), r#"{"id":"keep"}"#),
        )]);
        let intended = Files::from([
            ("keep.json".to_owned(), r#"{"id":"keep"}"#.to_owned()),
            ("new.json".to_owned(), r#"{"id":"new"}"#.to_owned()),
        ]);
        let limit = 55;
        assert!(check_snapshot_bound(&before, limit).is_ok());
        assert!(check_snapshot_bound(&intended, limit).is_ok());
        assert!(retain_original_bytes(&before, intended, limit).is_err());
    }
}

#[cfg(test)]
#[path = "../../../tests/coverage_cases/journal_boundaries.rs"]
mod boundary_tests;
