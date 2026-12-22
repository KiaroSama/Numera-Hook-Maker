//! Sync path validation, eligible file discovery, and scan throttling
//! (`hooks/Cross-Project-.ai-Knowledge-Sync/_syncpaths.ps1` + `_scanthrottle.ps1`).

use std::collections::BTreeMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::LazyLock;
use std::time::UNIX_EPOCH;

use nhm_core::clock::{Duration, Utc};
use regex::{Regex, RegexBuilder};

use super::route_state::compile_wildcards;

const DOTNET_UNIX_EPOCH_TICKS: i64 = 621_355_968_000_000_000;
const TICKS_PER_SECOND: i64 = 10_000_000;

static RE_PRIVATE_DIRS: LazyLock<Option<Regex>> = LazyLock::new(|| {
    RegexBuilder::new(
        r"^(?:\..+|logs?|raw[-_ ]?logs?|archive|artifacts?|cache|graph|graphify-out|indexes|node_modules|temp|tmp|research|targets|scans?|(?:private|secrets?|credentials?|tokens?)(?:[-_. ].*)?)$",
    )
    .case_insensitive(true)
    .build()
    .ok()
});

static RE_PRIVATE_FILES: LazyLock<Option<Regex>> = LazyLock::new(|| {
    RegexBuilder::new(
        r"^(?:\..+|explain-ai\.md|(?:attack_surface|scope|security_notes|reporting)\.md|(?:logs?|raw[-_ ]?logs?|secrets?|credentials?|tokens?|private|transcripts?|scans?)(?:[-_. ].*)?\.md)$|\.(?:log|tmp|bak)\.md$",
    )
    .case_insensitive(true)
    .build()
    .ok()
});

static RE_PROTECTED_ANCESTORS: LazyLock<Option<Regex>> = LazyLock::new(|| {
    RegexBuilder::new(
        r"^(?:\.cross-project-sync|\.ignoreme|\.git|\.claude|\.codex|\.agents|\.specify|\.kiro|\.cursor|\.cline|\.codebase-memory|\.venv|logs?|raw[-_ ]?logs?|archive|artifacts?|cache|graph|graphify-out|indexes|node_modules|research|targets|scans?|(?:private|secrets?|credentials?|tokens?)(?:[-_. ].*)?)$",
    )
    .case_insensitive(true)
    .build()
    .ok()
});

#[derive(Debug, Clone)]
pub struct EligibleFile {
    pub path: String,
    pub full_path: String,
    pub source_root: String,
    pub length: i64,
    pub last_write_ticks: i64,
}

fn is_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_type().is_symlink() || (meta.file_attributes() & 0x400) != 0
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

fn lexical_abs(raw: &str) -> PathBuf {
    let p = Path::new(raw);
    let joined = if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(p)
    };
    let mut out = PathBuf::new();
    for comp in joined.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// Validates every segment from `root` to `path` against reparse points and directory/leaf types (`Test-SyncPathChain`).
pub fn test_sync_path_chain(root: &str, path: &str, leaf: bool, allow_missing: bool) -> bool {
    if root.trim().is_empty() || path.trim().is_empty() {
        return false;
    }
    let full = lexical_abs(path);
    let root_full = lexical_abs(root);
    let full_str = full.to_string_lossy().replace('/', "\\");
    let root_str = root_full.to_string_lossy().replace('/', "\\");
    let full_trimmed = full_str.trim_end_matches(['\\', '/']);
    let root_trimmed = root_str.trim_end_matches(['\\', '/']);

    if full_trimmed != root_trimmed && !full_trimmed.starts_with(&format!("{root_trimmed}\\")) {
        return false;
    }

    let mut segments = Vec::new();
    let mut acc = PathBuf::new();
    for comp in full.components() {
        acc.push(comp);
        segments.push(acc.clone());
    }
    for (idx, seg) in segments.iter().enumerate() {
        let is_last = idx + 1 == segments.len();
        let expect_dir = !(leaf && is_last);
        match fs::symlink_metadata(seg) {
            Ok(meta) => {
                if is_reparse_point(&meta)
                    || (expect_dir && !meta.is_dir())
                    || (!expect_dir && !meta.is_file())
                {
                    return false;
                }
            }
            Err(_) => {
                let seg_len = seg.to_string_lossy().trim_end_matches(['\\', '/']).len();
                if !allow_missing || seg_len <= root_trimmed.len() {
                    return false;
                }
            }
        }
    }
    true
}

/// Verifies a leaf path is a regular non-reparse file (`Test-SyncRegularLeaf`).
pub fn test_sync_regular_leaf(path: &str) -> bool {
    let p = Path::new(path);
    match fs::symlink_metadata(p) {
        Ok(meta) => {
            if !meta.is_file() || is_reparse_point(&meta) {
                return false;
            }
            nhm_core::verified_file::is_regular_single_link(p)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
        Err(_) => false,
    }
}

/// Returns the `.scan` throttle stamp path for a route state file (`Get-ScanStampPath`).
pub fn get_scan_stamp_path(state_path: &str) -> Result<String, String> {
    if state_path.is_empty() {
        return Err(
            "Cannot bind argument to parameter 'StatePath' because it is an empty string."
                .to_owned(),
        );
    }
    let last_sep = state_path.rfind(['\\', '/']);
    let last_dot = state_path.rfind('.');
    let out = match (last_dot, last_sep) {
        (Some(dot), Some(sep)) if dot > sep => format!("{}.scan", &state_path[..dot]),
        (Some(dot), None) => format!("{}.scan", &state_path[..dot]),
        _ => format!("{state_path}.scan"),
    };
    Ok(out)
}

/// Returns `true` when `event_name == "UserPromptSubmit"` and the scan stamp is younger than `rescan_minutes`.
pub fn test_route_scan_fresh(
    state_path: &str,
    event_name: &str,
    rescan_minutes: i32,
) -> Result<bool, String> {
    if state_path.is_empty() {
        return Err(
            "Cannot bind argument to parameter 'StatePath' because it is an empty string."
                .to_owned(),
        );
    }
    if event_name != "UserPromptSubmit" || rescan_minutes <= 0 {
        return Ok(false);
    }
    let stamp = get_scan_stamp_path(state_path)?;
    let Ok(meta) = fs::metadata(&stamp) else {
        return Ok(false);
    };
    let Ok(modified) = meta.modified() else {
        return Ok(false);
    };
    let mtime: Utc = Utc::from(modified);
    Ok(mtime > Utc::now() - Duration::from_mins(i64::from(rescan_minutes)))
}

/// Atomically updates the `.scan` throttle stamp file (`Set-RouteScanStamp`).
pub fn set_route_scan_stamp(state_path: &str) -> Result<(), String> {
    let stamp = get_scan_stamp_path(state_path)?;
    if !test_sync_regular_leaf(&stamp) {
        return Ok(());
    }
    let stamp_path = Path::new(&stamp);
    if let Some(parent) = stamp_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let temp = format!("{stamp}.{}.{nanos}.tmp", std::process::id());
    if fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp)
        .is_ok()
    {
        let _ = fs::rename(&temp, stamp_path);
        let _ = fs::remove_file(&temp);
    }
    Ok(())
}

/// Validates both state path and scan stamp path stay inside `destination_root` (`Test-SyncStatePath`).
pub fn test_sync_state_path(destination_root: &str, path: &str) -> Result<bool, String> {
    let stamp = get_scan_stamp_path(path)?;
    Ok(test_sync_path_chain(destination_root, path, true, true)
        && test_sync_regular_leaf(path)
        && test_sync_path_chain(destination_root, &stamp, true, true)
        && test_sync_regular_leaf(&stamp))
}

fn has_disallowed_control_chars(s: &str) -> bool {
    s.chars().any(|c| {
        c.is_control()
            || matches!(
                c,
                '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2028}' | '\u{2029}' | '`'
            )
    })
}

fn file_mtime_ticks(meta: &fs::Metadata) -> i64 {
    let Ok(modified) = meta.modified() else {
        return 0;
    };
    let Ok(dur) = modified.duration_since(UNIX_EPOCH) else {
        return 0;
    };
    DOTNET_UNIX_EPOCH_TICKS
        + (dur.as_secs() as i64) * TICKS_PER_SECOND
        + (dur.subsec_nanos() as i64) / 100
}

/// Collects eligible Markdown source files under `source_directory` (`Get-EligibleFiles`).
pub fn get_eligible_files(
    source_root: &str,
    source_directory: &str,
    include_extensions: &[String],
    exclude_patterns: &[String],
    max_file_bytes: i64,
) -> Result<Vec<EligibleFile>, String> {
    get_eligible_files_with_patterns(
        source_root,
        source_directory,
        include_extensions,
        &compile_wildcards(exclude_patterns),
        max_file_bytes,
    )
}

pub(super) fn get_eligible_files_with_patterns(
    source_root: &str,
    source_directory: &str,
    include_extensions: &[String],
    excludes: &[Regex],
    max_file_bytes: i64,
) -> Result<Vec<EligibleFile>, String> {
    let source = lexical_abs(source_directory)
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_owned();
    if !test_sync_path_chain(source_root, &source, false, false) {
        return Err("Unsafe sync source directory.".to_owned());
    }
    if source.split(['\\', '/']).any(|p| {
        RE_PROTECTED_ANCESTORS
            .as_ref()
            .is_some_and(|r| r.is_match(p))
    }) {
        return Err("Unsafe sync source directory.".to_owned());
    }
    let root = lexical_abs(source_root)
        .to_string_lossy()
        .trim_end_matches(['\\', '/'])
        .to_owned();
    let tail = source
        .get(root.len()..)
        .unwrap_or("")
        .trim_start_matches(['\\', '/']);
    if tail.split(['\\', '/']).any(|p| {
        !p.eq_ignore_ascii_case(".ai") && RE_PRIVATE_DIRS.as_ref().is_some_and(|r| r.is_match(p))
    }) {
        return Err("Unsafe sync source directory.".to_owned());
    }

    let mut by_path: BTreeMap<String, EligibleFile> = BTreeMap::new();
    let mut stack = vec![PathBuf::from(&source)];
    while let Some(dir) = stack.pop() {
        let dir_str = dir.to_string_lossy().into_owned();
        if !test_sync_path_chain(source_root, &dir_str, false, false) {
            return Err("Unsafe sync source directory.".to_owned());
        }
        let entries = fs::read_dir(&dir).map_err(|e| e.to_string())?;
        for entry in entries {
            let entry = entry.map_err(|e| e.to_string())?;
            let full = entry.path();
            let full_str = full.to_string_lossy().into_owned();
            let meta = fs::symlink_metadata(&full).map_err(|e| e.to_string())?;
            if is_reparse_point(&meta) || has_disallowed_control_chars(&full_str) {
                continue;
            }
            let rel = full_str
                .get(source.len() + 1..)
                .unwrap_or(&full_str)
                .replace('\\', "/");
            if meta.is_dir() {
                let name = entry.file_name().to_string_lossy().into_owned();
                let is_priv = RE_PRIVATE_DIRS.as_ref().is_some_and(|r| r.is_match(&name));
                if !is_priv && !excludes.iter().any(|re| re.is_match(&format!("{rel}/"))) {
                    stack.push(full);
                }
                continue;
            }
            let is_md = full
                .extension()
                .is_some_and(|e| e.to_string_lossy().eq_ignore_ascii_case("md"));
            let ext_allowed = include_extensions.is_empty()
                || include_extensions
                    .iter()
                    .any(|e| e.eq_ignore_ascii_case(".md"));
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_priv_file = RE_PRIVATE_FILES.as_ref().is_some_and(|r| r.is_match(&name));
            let len = meta.len() as i64;
            if !is_md || !ext_allowed || is_priv_file || excludes.iter().any(|re| re.is_match(&rel))
            {
                continue;
            }
            if len > max_file_bytes {
                return Err("Sync file exceeds configured size limit".into());
            }
            if !meta.is_file() || !nhm_core::verified_file::is_regular_single_link(&full) {
                return Err("Unable to verify a sync source file".into());
            }
            by_path.insert(
                rel.clone(),
                EligibleFile {
                    path: rel,
                    full_path: full_str,
                    source_root: source_root.to_owned(),
                    length: len,
                    last_write_ticks: file_mtime_ticks(&meta),
                },
            );
        }
    }
    Ok(by_path.into_values().collect())
}
