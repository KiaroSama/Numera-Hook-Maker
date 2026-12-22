//! Port of `hooks/Cross-Project-.ai-Knowledge-Sync/`
//! (`Cross-Project-.ai-Knowledge-Sync.ps1` + `_routelifecycle.ps1` + `_scanthrottle.ps1` + `_syncpaths.ps1`).

pub mod route_state;
pub mod sync_paths;

use std::collections::{HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::Instant;

use nhm_core::clock::Utc;
use nhm_core::json_io::FileLockGuard;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use serde_json::Value;

use route_state::{
    PendingReview, convert_file_records_to_map, convert_to_normalized_state,
    enter_route_state_lock, get_content_snapshot, get_matching_routes, get_property_value,
    get_quick_snapshot, get_review_fingerprint, get_scan_setting, get_state_paths,
    set_applied_snapshot, test_sync_route_current,
};
use sync_paths::{
    get_eligible_files, get_eligible_files_with_patterns, get_scan_stamp_path,
    set_route_scan_stamp, test_route_scan_fresh, test_sync_path_chain, test_sync_state_path,
};

fn resolve_sync_config() -> PathBuf {
    if let Ok(root) = std::env::var("HOOKMAKER_ROOT")
        && !root.trim().is_empty()
    {
        return PathBuf::from(root.trim()).join("sync-hooks.json");
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let cfg_here = dir.join("sync-hooks.json");
        if cfg_here.is_file() {
            return cfg_here;
        }
        if let Some(parent) = dir.parent() {
            return parent.join("sync-hooks.json");
        }
    }
    PathBuf::from("sync-hooks.json")
}

fn read_json_opt(path: &str) -> Option<Value> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.trim_start_matches('\u{FEFF}').trim();
    if trimmed.is_empty() {
        return None;
    }
    serde_json::from_str(trimmed).ok()
}

fn read_config(path: &Path) -> Option<Value> {
    const LIMIT: u64 = 4 * 1024 * 1024;
    let mut bytes = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    if bytes.len() as u64 > LIMIT {
        return None;
    }
    serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes)).ok()
}

fn write_state_atomic(state: &route_state::SyncState, lock: &FileLockGuard) -> Result<(), String> {
    let val = serde_json::to_value(state).map_err(|e| e.to_string())?;
    lock.write_json_atomic(val)?;
    Ok(())
}

/// CLI `-Acknowledge` handler (`Cross-Project-.ai-Knowledge-Sync.ps1:394`).
pub fn acknowledge_review(
    project_root: &str,
    profile: &str,
    route: &str,
    config_path: Option<&Path>,
    content_fingerprint: &str,
) -> Result<String, String> {
    if profile.trim().is_empty() || route.trim().is_empty() {
        return Err("-Profile/-Route needed.".to_owned());
    }
    let default_cfg = resolve_sync_config();
    let cfg_path = config_path.unwrap_or(&default_cfg);
    if !cfg_path.is_file() {
        return Ok(String::new());
    }
    let Some(cfg) = read_config(cfg_path) else {
        return Ok(String::new());
    };
    let work_dir = if project_root.trim().is_empty() {
        std::env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    } else {
        project_root.to_owned()
    };
    let resolved = get_matching_routes(&cfg, &work_dir, "", profile, route);
    if resolved.len() != 1 {
        return Err("Unable to resolve a single sync route for acknowledgement.".to_owned());
    }
    let ctx = &resolved[0];
    let (state_path, legacy_path) = get_state_paths(
        &ctx.destination_directory,
        &ctx.profile_id,
        &ctx.route_id,
        &ctx.source_root,
    );
    if !test_sync_state_path(&ctx.destination_root, &state_path)? {
        return Err("Unsafe sync state path.".to_owned());
    }
    let lock = enter_route_state_lock(&state_path)?;
    if !test_sync_route_current(cfg_path, ctx) {
        return Err(
            "The sync route configuration changed. Start a new event to review.".to_owned(),
        );
    }
    if !test_sync_state_path(&ctx.destination_root, &state_path)? {
        return Err("Unsafe sync state path.".to_owned());
    }
    let raw_state = read_json_opt(&state_path);
    let mut state = convert_to_normalized_state(
        raw_state.as_ref(),
        &ctx.profile_id,
        &ctx.route_id,
        &ctx.source_root,
    );
    let Some(pending) = state.pending.clone() else {
        if raw_state.is_none()
            && test_sync_path_chain(&ctx.destination_root, &legacy_path, true, true)
            && read_json_opt(&legacy_path)
                .and_then(|v| v.get("pending").cloned())
                .is_some_and(|p| !p.is_null())
        {
            return Err(
                "Legacy review: start a fresh sync event and review the source paths.".to_owned(),
            );
        }
        return Ok("No pending review exists for this profile and route.".to_owned());
    };

    if content_fingerprint.len() != 64
        || !content_fingerprint.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("-ContentFingerprint needed.".to_owned());
    }
    if content_fingerprint != pending.review_fingerprint {
        return Err("Review changed. Use the current source notice.".to_owned());
    }
    let include_exts = extract_string_list(get_property_value(
        Some(&ctx.route),
        Some(&ctx.profile),
        Some(&ctx.defaults),
        "includeExtensions",
        Value::Array(Vec::new()),
    ));
    let exclude_pats = extract_string_list(get_property_value(
        Some(&ctx.route),
        Some(&ctx.profile),
        Some(&ctx.defaults),
        "excludePatterns",
        Value::Array(Vec::new()),
    ));
    let max_bytes = get_property_value(
        Some(&ctx.route),
        Some(&ctx.profile),
        Some(&ctx.defaults),
        "maxFileBytes",
        Value::Number(serde_json::Number::from(2_097_152i64)),
    )
    .as_i64()
    .unwrap_or(2_097_152);

    let eligible = get_eligible_files(
        &ctx.source_root,
        &ctx.source_directory,
        &include_exts,
        &exclude_pats,
        max_bytes,
    )?;
    let snapshot = get_content_snapshot(&eligible);
    if !snapshot.complete || !test_sync_route_current(cfg_path, ctx) {
        return Err("Source evidence is incomplete or route configuration changed".into());
    }
    if pending.source_content_fingerprint != snapshot.fingerprint {
        return Err(
            "Source changed. Review the next source notice before acknowledging.".to_owned(),
        );
    }
    if pending.page_paths.is_empty()
        || pending.page_paths.len() > 24
        || get_review_fingerprint(&snapshot.fingerprint, &pending.page_paths) != content_fingerprint
    {
        return Err("Invalid source review batch.".to_owned());
    }
    let page_set: HashSet<&str> = pending.page_paths.iter().map(String::as_str).collect();
    let applied_map = convert_file_records_to_map(&state.last_applied_files);
    let accepted: Vec<Value> = snapshot
        .files
        .iter()
        .filter(|f| {
            page_set.contains(f.path.as_str())
                || applied_map
                    .get(&f.path)
                    .and_then(|v| v.get("sha256"))
                    .and_then(Value::as_str)
                    == Some(f.sha256.as_str())
        })
        .filter_map(|f| serde_json::to_value(f).ok())
        .collect();
    let applied_fp = if accepted.len() == snapshot.files.len() {
        snapshot.fingerprint.clone()
    } else {
        content_fingerprint.to_owned()
    };
    let quick_fp = get_quick_snapshot(&eligible);
    let accepted_count = accepted.len();
    set_applied_snapshot(&mut state, &quick_fp, &applied_fp, accepted);
    write_state_atomic(&state, &lock)?;
    if accepted_count < snapshot.files.len()
        && let Ok(stamp) = get_scan_stamp_path(&state_path)
    {
        let _ = fs::remove_file(stamp);
    }
    Ok("Review acknowledged.".to_owned())
}

fn extract_string_list(val: Value) -> Vec<String> {
    match val {
        Value::Array(arr) => arr
            .into_iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect(),
        _ => Vec::new(),
    }
}

fn silent_out(event_name: &str, client: Option<ClientId>) -> HookOutput {
    let mut out = HookOutput::new(event_name, HookResultKind::Silent);
    if let Some(c) = client {
        out = out.with_client(c);
    }
    out
}

/// Executes `Cross-Project-.ai-Knowledge-Sync` for the given `HookInput`.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    execute_binding(input, client, None, "", "")
}

/// Use only the installation arguments supplied by the launcher, never stdin fields.
pub fn execute_binding(
    input: &HookInput,
    client: Option<ClientId>,
    config: Option<&Path>,
    profile: &str,
    route: &str,
) -> HookOutput {
    let event_name = input.event_name_str();
    if event_name.trim().is_empty() {
        return silent_out(event_name, client);
    }
    let cfg_path = config
        .map(Path::to_path_buf)
        .unwrap_or_else(resolve_sync_config);
    let Ok(binary_path) = std::env::current_exe() else {
        return silent_out(event_name, client);
    };
    if !cfg_path.is_file() {
        return silent_out(event_name, client);
    }
    let Some(cfg) = read_config(&cfg_path) else {
        return silent_out(event_name, client);
    };
    if cfg.get("profiles").is_none() {
        return silent_out(event_name, client);
    }

    let work_dir = if input.cwd_str().trim().is_empty() {
        std::env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    } else {
        input.cwd_str().to_owned()
    };
    let mut contexts = get_matching_routes(&cfg, &work_dir, event_name, profile, route);
    if contexts.is_empty() {
        return silent_out(event_name, client);
    }

    let binary_str = binary_path.to_string_lossy();
    let cfg_path = std::path::absolute(&cfg_path).unwrap_or(cfg_path);
    let cfg_str = cfg_path.to_string_lossy();
    let session_id = input.session_id_str();

    let mut messages = Vec::new();
    let mut remaining_chars = 8000usize;
    let mut remaining_paths = 24usize;
    let run_clock = Instant::now();
    let mut compiled_exclusions = HashMap::new();

    // Visit unstamped and oldest routes first so a notice budget cannot repeatedly defer the same route.
    contexts.sort_by_cached_key(|ctx| {
        let (state, _) = get_state_paths(
            &ctx.destination_directory,
            &ctx.profile_id,
            &ctx.route_id,
            &ctx.source_root,
        );
        get_scan_stamp_path(&state)
            .ok()
            .and_then(|path| fs::symlink_metadata(path).ok())
            .and_then(|meta| meta.modified().ok())
    });

    for ctx in &contexts {
        if remaining_paths == 0 || remaining_chars < 256 {
            break;
        }
        let budget = get_scan_setting(ctx, "runBudgetSeconds", 40) as f64;
        if run_clock.elapsed().as_secs_f64() >= budget {
            break;
        }
        if !Path::new(&ctx.source_directory).is_dir()
            || !Path::new(&ctx.destination_directory).is_dir()
        {
            continue;
        }
        let (state_path, legacy_path) = get_state_paths(
            &ctx.destination_directory,
            &ctx.profile_id,
            &ctx.route_id,
            &ctx.source_root,
        );
        if !test_sync_state_path(&ctx.destination_root, &state_path).unwrap_or(false) {
            continue;
        }
        let Ok(lock) = enter_route_state_lock(&state_path) else {
            continue;
        };
        if !test_sync_route_current(&cfg_path, ctx)
            || !test_sync_state_path(&ctx.destination_root, &state_path).unwrap_or(false)
        {
            continue;
        }
        let rescan_mins = get_scan_setting(ctx, "rescanMinutes", 10);
        if test_route_scan_fresh(&state_path, event_name, rescan_mins).unwrap_or(false) {
            continue;
        }

        let raw_state = read_json_opt(&state_path);
        let legacy = if raw_state.is_none()
            && test_sync_path_chain(&ctx.destination_root, &legacy_path, true, true)
        {
            read_json_opt(&legacy_path)
        } else {
            None
        };
        let seed = raw_state.as_ref().or(legacy.as_ref());
        let mut state =
            convert_to_normalized_state(seed, &ctx.profile_id, &ctx.route_id, &ctx.source_root);
        if legacy.is_some() {
            state.pending = None;
        }

        let include_exts = extract_string_list(get_property_value(
            Some(&ctx.route),
            Some(&ctx.profile),
            Some(&ctx.defaults),
            "includeExtensions",
            Value::Array(Vec::new()),
        ));
        let exclude_pats = extract_string_list(get_property_value(
            Some(&ctx.route),
            Some(&ctx.profile),
            Some(&ctx.defaults),
            "excludePatterns",
            Value::Array(Vec::new()),
        ));
        let max_bytes = get_property_value(
            Some(&ctx.route),
            Some(&ctx.profile),
            Some(&ctx.defaults),
            "maxFileBytes",
            Value::Number(serde_json::Number::from(2_097_152i64)),
        )
        .as_i64()
        .unwrap_or(2_097_152);

        let exclusions = compiled_exclusions
            .entry(exclude_pats.clone())
            .or_insert_with(|| route_state::compile_wildcards(&exclude_pats));
        let Ok(eligible) = get_eligible_files_with_patterns(
            &ctx.source_root,
            &ctx.source_directory,
            &include_exts,
            exclusions,
            max_bytes,
        ) else {
            continue;
        };
        let snapshot = get_content_snapshot(&eligible);
        if !snapshot.complete || !test_sync_route_current(&cfg_path, ctx) {
            continue;
        }
        let has_stored_pending = seed
            .and_then(|s| s.get("pending"))
            .is_some_and(|p| !p.is_null());
        let quick_fp = get_quick_snapshot(&eligible);
        let same_session = !session_id.is_empty() && state.last_notified_session_id == session_id;
        let applied = convert_file_records_to_map(&state.last_applied_files);
        let candidates: Vec<String> = snapshot
            .files
            .iter()
            .filter(|f| {
                applied
                    .get(&f.path)
                    .and_then(|v| v.get("sha256"))
                    .and_then(Value::as_str)
                    != Some(f.sha256.as_str())
            })
            .map(|f| f.path.clone())
            .collect();

        let initial_mode = get_property_value(
            Some(&ctx.route),
            Some(&ctx.profile),
            Some(&ctx.defaults),
            "initialSyncMode",
            Value::String("review".to_owned()),
        );
        let baseline_mode = initial_mode.as_str() == Some("baseline");

        if candidates.is_empty()
            || (!has_stored_pending
                && state.last_applied_content_fingerprint.is_empty()
                && baseline_mode)
        {
            if has_stored_pending
                || state.last_applied_content_fingerprint != snapshot.fingerprint
                || raw_state.is_none()
            {
                let snap_files: Vec<Value> = snapshot
                    .files
                    .iter()
                    .filter_map(|f| serde_json::to_value(f).ok())
                    .collect();
                set_applied_snapshot(&mut state, &quick_fp, &snapshot.fingerprint, snap_files);
                if write_state_atomic(&state, &lock).is_err() {
                    continue;
                }
            }
        } else {
            if same_session
                && let Some(ref pend) = state.pending
                && pend.source_content_fingerprint == snapshot.fingerprint
                && !pend.review_fingerprint.is_empty()
                && pend.source_quick_fingerprint == quick_fp
            {
                let _ = set_route_scan_stamp(&state_path);
                continue;
            }
            let Some(page) = route_state::new_review_page(
                &binary_str,
                &cfg_str,
                ctx,
                &snapshot,
                &candidates,
                remaining_chars,
                remaining_paths,
            ) else {
                continue;
            };
            if same_session
                && let Some(ref mut pend) = state.pending
                && pend.review_fingerprint == page.fingerprint
            {
                pend.source_quick_fingerprint = quick_fp;
                if write_state_atomic(&state, &lock).is_err() {
                    continue;
                }
                let _ = set_route_scan_stamp(&state_path);
                continue;
            }
            let snap_files: Vec<Value> = snapshot
                .files
                .iter()
                .filter_map(|f| serde_json::to_value(f).ok())
                .collect();
            state.pending = Some(PendingReview {
                kind: "source-review-v1".to_owned(),
                source_quick_fingerprint: quick_fp,
                source_content_fingerprint: snapshot.fingerprint.clone(),
                review_fingerprint: page.fingerprint.clone(),
                page_paths: page.paths.clone(),
                source_files: snap_files,
            });
            state.last_notified_session_id = session_id.to_owned();
            state.last_notified_at_utc = Utc::now().to_rfc3339();
            if write_state_atomic(&state, &lock).is_err() {
                continue;
            }
            remaining_chars =
                remaining_chars.saturating_sub(page.message.encode_utf16().count() + 4);
            remaining_paths = remaining_paths.saturating_sub(page.paths.len());
            messages.push(page.message);
        }
        let _ = set_route_scan_stamp(&state_path);
    }

    if messages.is_empty() {
        return silent_out(event_name, client);
    }
    let mut out =
        HookOutput::new(event_name, HookResultKind::Context).with_message(messages.join("\n\n"));
    if let Some(c) = client {
        out = out.with_client(c);
    }
    out
}
