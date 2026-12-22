//! Port of `_audit.ps1`, `_deepdebug.ps1`, `_survivors.ps1`, and `_output.ps1` marker retention.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;

use nhm_core::clock::Utc;
use nhm_core::git_meta::RepositoryStateEvidence;
use nhm_core::hash::{sha256_hex, short_hash};
use nhm_core::json_io::write_json_file_atomic;
use nhm_core::paths::normalize_path;
use nhm_core::process_tree::ProcessSnapshotEntry;
use nhm_protocol::scope::is_reparse_or_symlink;
use regex::Regex;
use serde_json::{Value, json};

use super::ci_evidence::get_observation_matching_field;
use super::evidence::{
    StateEntry, convert_to_utc_time, get_active_marker_state, get_observed_fingerprint,
    get_observed_result_assignment, load_process_snapshot_cached, test_observation_superseded,
    val_str,
};
use super::ledger::CompletionLedger;

pub const SURVIVOR_DEFAULT_PATTERNS: &[&str] = &[
    "node*",
    "python*",
    "pytest*",
    "jest*",
    "vitest*",
    "mocha*",
    "pwsh*",
    "powershell*",
    "dotnet*",
    "java*",
    "ruby*",
    "php*",
    "deno*",
    "bun*",
    "cargo*",
    "chrome*",
    "chromium*",
    "msedge*",
    "firefox*",
    "chromedriver*",
    "geckodriver*",
    "playwright*",
    "uvicorn*",
    "gunicorn*",
    "vite*",
    "webpack*",
];
const SURVIVOR_MAX_PATTERNS: usize = 64;
const SURVIVOR_MAX_ROWS: usize = 10;
const SURVIVOR_CMD_CHARS: usize = 120;
const SURVIVOR_MAX_HOPS: usize = 32;

fn audit_paths(
    state_dir: &Path,
    project_key: &str,
    project_root: Option<&str>,
) -> Result<Vec<String>, String> {
    let mut paths = Vec::new();
    for kind in ["result", "observed", "active"] {
        paths.extend(
            nhm_core::guarded_identity::candidate_paths(
                state_dir,
                kind,
                project_key,
                project_root,
            )?
            .into_iter()
            .map(|path| path.to_string_lossy().into_owned()),
        );
    }
    paths.sort();
    paths.dedup();
    Ok(paths)
}

pub fn export_completion_evidence_audit(
    audit_path: &Path,
    state_dir: &Path,
    project_key: &str,
    active_marker_max_hours: i64,
    repo_state: &RepositoryStateEvidence,
) -> Result<(), String> {
    if audit_path.exists() {
        return Err("Audit path exists; choose new local file. Original untouched.".to_owned());
    }
    if !audit_path.parent().is_some_and(Path::is_dir) {
        return Err("Audit destination directory must already exist.".to_owned());
    }
    let project_root =
        (!repo_state.repository_root.is_empty()).then_some(repo_state.repository_root.as_str());
    let paths = audit_paths(state_dir, project_key, project_root)?;

    let mut results: Vec<StateEntry> = Vec::new();
    let mut observations: Vec<StateEntry> = Vec::new();
    let mut snapshots: Vec<Value> = Vec::new();
    let mut rows: Vec<Value> = Vec::new();
    let mut results_by_run: HashMap<String, StateEntry> = HashMap::new();
    let mut active_run_ids: HashSet<String> = HashSet::new();
    let mut hashes: HashMap<String, String> = HashMap::new();
    let mut malformed_active = false;

    for full in &paths {
        let p = Path::new(full);
        let meta = fs::symlink_metadata(p).map_err(|e| e.to_string())?;
        if is_reparse_or_symlink(p) || meta.len() > 1_048_576 {
            return Err("Audit: regular files <=1 MiB required; partial != complete.".to_owned());
        }
        let bytes = fs::read(p).map_err(|e| e.to_string())?;
        let hash = sha256_hex(&bytes);
        let leaf = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let kind = if leaf.starts_with("TestRunGuard-result-")
            || leaf.starts_with("TestCompletion-Result-")
        {
            "result"
        } else if leaf.starts_with("TestRunGuard-active-")
            || leaf.starts_with("RunTestsGuarded-Active-")
        {
            "active"
        } else {
            "observed"
        };
        let parsed: Option<Value> = std::str::from_utf8(&bytes)
            .ok()
            .and_then(|s| serde_json::from_str(s.trim_start_matches('\u{feff}')).ok())
            .filter(Value::is_object)
            .filter(|doc| {
                nhm_core::guarded_identity::document_matches(
                    p,
                    state_dir,
                    kind,
                    project_key,
                    project_root,
                    doc,
                )
            });
        snapshots.push(json!({
            "path": full,
            "sha256": hash,
            "verdict": "UNKNOWN",
            "parseState": if parsed.is_some() { "parsed" } else { "malformed" },
        }));
        hashes.insert(full.clone(), hash);
        let Some(doc) = parsed else {
            if kind == "active" {
                malformed_active = true;
            }
            rows.push(json!({
                "runId": leaf.trim_end_matches(".json"),
                "commandFingerprint": "",
                "observedUtc": "",
                "verdict": "UNKNOWN",
                "failedField": "evidenceDocument:malformed",
                "candidateOverall": "",
                "gateWaived": false,
            }));
            continue;
        };
        let entry = StateEntry {
            doc: doc.clone(),
            path: full.clone(),
            mtime_utc: meta.modified().ok().map(Utc::from),
        };
        let run_id = val_str(&doc, "runId");
        if kind == "result" {
            results.push(entry.clone());
            results_by_run.entry(run_id.clone()).or_insert(entry);
        } else if kind == "observed" {
            observations.push(entry);
        } else if kind == "active" {
            active_run_ids.insert(run_id);
        }
    }

    let assign = get_observed_result_assignment(&observations, &results, "");
    let mut pairs_by_cmd: HashMap<String, Vec<(Value, Option<StateEntry>)>> = HashMap::new();
    let mut assigned_results: HashMap<String, StateEntry> = HashMap::new();
    for (oi, oe) in assign.sorted_observed.iter().enumerate() {
        if let Some(re) = assign.map.get(&oi) {
            assigned_results.insert(oe.path.clone(), re.clone());
            let cmd = val_str(&re.doc, "commandFingerprint").to_ascii_lowercase();
            pairs_by_cmd
                .entry(cmd)
                .or_default()
                .push((oe.doc.clone(), Some(re.clone())));
        }
    }
    let _ = active_marker_max_hours;
    for oe in &observations {
        let run_id = val_str(&oe.doc, "runId");
        let cmd = val_str(&oe.doc, "commandFingerprint");
        let paired_entry = assigned_results.get(&oe.path);
        let fallback_entry = results_by_run.get(&run_id);
        let doc = paired_entry.or(fallback_entry).map(|e| &e.doc);
        let superseded = if !malformed_active
            && !active_run_ids.contains(&run_id)
            && paired_entry.is_none()
            && let Some(pairs) = pairs_by_cmd.get(&cmd.to_ascii_lowercase())
        {
            test_observation_superseded(&oe.doc, pairs, &get_observed_fingerprint(&oe.doc))
        } else {
            false
        };
        let obs_iso = convert_to_utc_time(oe.doc.get("observedUtc"))
            .map(|t| t.to_rfc3339())
            .unwrap_or_default();
        rows.push(json!({
            "runId": run_id,
            "commandFingerprint": cmd,
            "observedUtc": obs_iso,
            "verdict": if superseded { "SUPERSEDED" } else { "UNKNOWN" },
            "pairStatus": if paired_entry.is_some() { "PAIRED" } else { "UNPAIRED" },
            "pairedResultPath": paired_entry.map(|e| e.path.as_str()).unwrap_or(""),
            "pairedResultHash": paired_entry.and_then(|e| hashes.get(&e.path)).map(String::as_str).unwrap_or(""),
            "failedField": if paired_entry.is_some() { String::new() } else { get_observation_matching_field(Some(&oe.doc), doc, &get_observed_fingerprint(&oe.doc)) },
            "candidateOverall": doc.map(|d| val_str(d, "overall")).unwrap_or_default(),
            "gateWaived": false,
        }));
    }

    let report = json!({
        "schema": 1,
        "auditedUtc": Utc::now().to_rfc3339(),
        "projectKey": repo_state.project_key,
        "repositoryState": repo_state.state,
        "repositoryStateFingerprint": repo_state.repository_state_fingerprint,
        "gateWaived": false,
        "originals": snapshots,
        "observations": rows,
    });
    let json_bytes = serde_json::to_vec_pretty(&report).map_err(|e| e.to_string())?;
    let mut f =
        tempfile::NamedTempFile::new_in(audit_path.parent().unwrap()).map_err(|e| e.to_string())?;
    f.write_all(&json_bytes).map_err(|e| e.to_string())?;
    f.as_file().sync_all().map_err(|e| e.to_string())?;
    if audit_paths(state_dir, project_key, project_root)? != paths {
        return Err("Evidence membership changed; audit aborted.".to_owned());
    }
    for (path, hash) in &hashes {
        let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
        if is_reparse_or_symlink(Path::new(path))
            || !meta.is_file()
            || meta.len() > 1_048_576
            || sha256_hex(&fs::read(path).map_err(|e| e.to_string())?) != *hash
        {
            return Err("Evidence changed; audit aborted, originals untouched.".to_owned());
        }
    }
    f.persist_noclobber(audit_path).map_err(|e| e.to_string())?;
    println!("Audit exported; originals kept/hashed, UNKNOWN advisory, no PASS.");
    Ok(())
}

pub fn initialize_deep_debug_activation(
    transcript_path: &str,
    session_id: &str,
    dd_marker_path: &Path,
) -> bool {
    let prev_marker =
        nhm_core::json_io::read_json_file(dd_marker_path.to_string_lossy().into_owned()).ok();
    if test_deep_debug_transcript_command(transcript_path) {
        if !session_id.is_empty() {
            let mut doc = json!({
                "schema": 2,
                "sessionId": session_id,
                "activationSource": "explicit-user-command",
                "detectedUtc": Utc::now().to_rfc3339(),
            });
            if let Some(ref m) = prev_marker {
                if m.get("schema").and_then(Value::as_i64) == Some(1) {
                    doc["legacyMarker"] = m.clone();
                } else if let Some(lm) = m.get("legacyMarker") {
                    doc["legacyMarker"] = lm.clone();
                }
            }
            let _ = write_json_file_atomic(doc, dd_marker_path.to_string_lossy().into_owned());
        }
        return true;
    }
    prev_marker.is_some_and(|m| {
        m.get("schema").and_then(Value::as_i64) == Some(2)
            && val_str(&m, "activationSource") == "explicit-user-command"
            && !session_id.is_empty()
            && val_str(&m, "sessionId") == session_id
    })
}

fn test_deep_debug_transcript_command(path: &str) -> bool {
    if path.trim().is_empty() {
        return false;
    }
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let Ok(len) = f.metadata().map(|m| m.len()) else {
        return false;
    };
    let offset = len.saturating_sub(65_536);
    if f.seek(SeekFrom::Start(offset)).is_err() {
        return false;
    }
    let mut buf = Vec::new();
    if f.read_to_end(&mut buf).is_err() {
        return false;
    }
    let txt = String::from_utf8_lossy(&buf);
    let body = if offset > 0 {
        txt.split_once('\n').map(|(_, r)| r).unwrap_or("")
    } else {
        &txt
    };
    let Ok(re_dd) = Regex::new(r"\A(?:[ \t]*\r?\n)* {0,3}::deep-debug(?:[ \t\r\n]|\z)") else {
        return false;
    };
    for line in body.lines() {
        let Ok(rec) = serde_json::from_str::<Value>(line.trim_start_matches('\u{feff}')) else {
            continue;
        };
        if rec.get("isMeta").and_then(Value::as_bool) == Some(true)
            || rec
                .get("sourceToolAssistantUUID")
                .is_some_and(|v| !v.is_null())
        {
            continue;
        }
        let content = match val_str(&rec, "type").as_str() {
            "user" => {
                let msg = rec.get("message");
                if msg.and_then(|m| m.get("role")).and_then(Value::as_str) != Some("user")
                    || msg.and_then(|m| m.get("isMeta")).and_then(Value::as_bool) == Some(true)
                {
                    continue;
                }
                msg.and_then(|m| m.get("content"))
            }
            "event_msg" => {
                let payload = rec.get("payload");
                if payload.and_then(|p| p.get("type")).and_then(Value::as_str)
                    != Some("user_message")
                {
                    continue;
                }
                payload.and_then(|p| p.get("message"))
            }
            "response_item" => {
                let payload = rec.get("payload");
                if payload.and_then(|p| p.get("type")).and_then(Value::as_str) != Some("message")
                    || payload.and_then(|p| p.get("role")).and_then(Value::as_str) != Some("user")
                {
                    continue;
                }
                payload.and_then(|p| p.get("content"))
            }
            _ => continue,
        };
        if let Some(s) = content.and_then(Value::as_str) {
            if re_dd.is_match(s) {
                return true;
            }
        } else if let Some(arr) = content.and_then(Value::as_array) {
            let mut texts = Vec::new();
            let mut ok = true;
            for part in arr {
                let pt = val_str(part, "type");
                if matches!(pt.as_str(), "image" | "input_image") {
                    continue;
                }
                if !matches!(pt.as_str(), "text" | "input_text")
                    || part
                        .get("annotations")
                        .and_then(Value::as_array)
                        .is_some_and(|a| !a.is_empty())
                {
                    ok = false;
                    break;
                }
                let Some(t) = part.get("text").and_then(Value::as_str) else {
                    ok = false;
                    break;
                };
                texts.push(t);
            }
            if ok && re_dd.is_match(&texts.join("\n")) {
                return true;
            }
        }
    }
    false
}

pub fn build_survivor_advisory_lines(
    state_dir: &Path,
    project_key: &str,
    session_id: &str,
    cwd: &str,
    cfg: &HashMap<String, String>,
    warnings: &mut Vec<String>,
) -> Option<Vec<String>> {
    build_survivor_advisory_from_snapshot(
        state_dir,
        project_key,
        session_id,
        cwd,
        cfg,
        warnings,
        load_process_snapshot_cached,
    )
}

fn build_survivor_advisory_from_snapshot(
    state_dir: &Path,
    project_key: &str,
    session_id: &str,
    cwd: &str,
    cfg: &HashMap<String, String>,
    warnings: &mut Vec<String>,
    snapshot: impl FnOnce() -> Option<Vec<ProcessSnapshotEntry>>,
) -> Option<Vec<String>> {
    if session_id.trim().is_empty() {
        return None;
    }
    let patterns = get_survivor_patterns(cfg, warnings);
    if patterns.is_empty() {
        return None;
    }
    let sk = short_hash(session_id);
    let scoped = state_dir.join(format!("TestTempCleanup-baseline-{project_key}-{sk}.json"));
    let legacy = state_dir.join(format!("TestTempCleanup-baseline-{project_key}.json"));
    let base_path = if scoped.exists() { scoped } else { legacy };
    let base_doc =
        nhm_core::json_io::read_json_file(base_path.to_string_lossy().into_owned()).ok()?;
    if val_str(&base_doc, "sessionId") != session_id {
        return None;
    }
    let since = convert_to_utc_time(base_doc.get("timestampUtc"))?;
    let Some(procs) = snapshot() else {
        if test_survivor_should_report(
            state_dir,
            project_key,
            session_id,
            "enumeration-unavailable",
        ) {
            return Some(vec![
                "process query failed; PARTIAL.".to_owned(),
                "global-test-rules.md No Orphaned Test Processes: sweep/reap.".to_owned(),
            ]);
        }
        return None;
    };

    let (rows, foreign_runner) = collect_survivor_rows(&procs, since, &patterns, cwd);
    if rows.is_empty() {
        return None;
    }
    let mut pids: Vec<String> = rows.iter().map(|(pid, _, _)| pid.to_string()).collect();
    pids.sort();
    let token = format!("survivors|{}", pids.join(","));
    if !test_survivor_should_report(state_dir, project_key, session_id, &token) {
        return None;
    }

    let mut lines =
        vec!["Possible session test orphans (advisory, owner UNPROVEN; kills nothing):".to_owned()];
    let shown = rows.len().min(SURVIVOR_MAX_ROWS);
    for (pid, started, txt) in rows.iter().take(shown) {
        lines.push(format!(
            "  pid {}  started {}Z  {}",
            pid,
            started.format("%Y-%m-%d %H:%M:%S"),
            txt
        ));
    }
    if rows.len() > shown {
        lines.push(format!(
            "  +{} matches omitted; cap={SURVIVOR_MAX_ROWS}; shown coverage PARTIAL.",
            rows.len() - shown
        ));
    }
    if foreign_runner > 0 {
        lines.push(format!(
            "  ({foreign_runner} foreign CI runner(s) omitted; never terminate.)"
        ));
    }
    lines.push(
        "global-test-rules.md FULL: PID+start sweep/reap/verify/report; owned alive=incomplete."
            .to_owned(),
    );
    Some(lines)
}

fn get_survivor_patterns(cfg: &HashMap<String, String>, warnings: &mut Vec<String>) -> Vec<String> {
    let Some(raw) = cfg.get("TEST_COMPLETION_SURVIVOR_PATTERNS") else {
        return SURVIVOR_DEFAULT_PATTERNS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
    };
    if raw.trim().is_empty() {
        return Vec::new();
    }
    let mut pats: Vec<String> = raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if pats.len() > SURVIVOR_MAX_PATTERNS {
        warnings.push(format!(
            "TEST_COMPLETION_SURVIVOR_PATTERNS has {} patterns (max {}); using first {}.",
            pats.len(),
            SURVIVOR_MAX_PATTERNS,
            SURVIVOR_MAX_PATTERNS
        ));
        pats.truncate(SURVIVOR_MAX_PATTERNS);
    }
    pats
}

fn collect_survivor_rows(
    procs: &[ProcessSnapshotEntry],
    since: Utc,
    patterns: &[String],
    cwd: &str,
) -> (Vec<(i64, Utc, String)>, usize) {
    let mut parents: HashMap<i64, i64> = HashMap::new();
    let mut by_id: HashMap<i64, &ProcessSnapshotEntry> = HashMap::new();
    for p in procs {
        parents.insert(i64::from(p.process_id), i64::from(p.parent_process_id));
        by_id.insert(i64::from(p.process_id), p);
    }
    let mut excluded: HashSet<i64> = HashSet::new();
    let mut cur = i64::from(std::process::id());
    for _ in 0..SURVIVOR_MAX_HOPS {
        if cur <= 0 || !excluded.insert(cur) {
            break;
        }
        let Some(&par) = parents.get(&cur) else {
            break;
        };
        cur = par;
    }
    let mut cohort = excluded.clone();
    for p in procs {
        let pid = i64::from(p.process_id);
        let ppid = i64::from(p.parent_process_id);
        if pid > 0 && excluded.contains(&ppid) {
            cohort.insert(pid);
        }
    }

    let matchers: Vec<globset::GlobMatcher> = patterns
        .iter()
        .filter_map(|pat| {
            globset::GlobBuilder::new(&pat.to_ascii_lowercase())
                .build()
                .ok()
                .map(|g| g.compile_matcher())
        })
        .collect();
    let norm_root = format!(
        "{}/",
        normalize_path(cwd).replace('\\', "/").trim_end_matches('/')
    );

    let mut rows = Vec::new();
    let mut foreign = 0usize;
    for p in procs {
        let pid = i64::from(p.process_id);
        if pid <= 0 || cohort.contains(&pid) || p.name.is_empty() {
            continue;
        }
        let lower_name = p.name.to_ascii_lowercase();
        if !matchers.iter().any(|m| m.is_match(&lower_name)) {
            continue;
        }
        let Some(started) = p.creation_date else {
            continue;
        };
        if started <= since {
            continue;
        }
        if is_foreign_runner_descendant(pid, &parents, &by_id, &norm_root) {
            foreign += 1;
            continue;
        }
        let text = format_survivor_cmd(&p.name, &p.command_line);
        rows.push((pid, started, text));
    }
    rows.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(&b.0)));
    (rows, foreign)
}

fn is_foreign_runner_descendant(
    pid: i64,
    parents: &HashMap<i64, i64>,
    by_id: &HashMap<i64, &ProcessSnapshotEntry>,
    norm_root_slash: &str,
) -> bool {
    let mut cur = pid;
    for _ in 0..SURVIVOR_MAX_HOPS {
        let Some(p) = by_id.get(&cur) else {
            return false;
        };
        let lower = p.name.to_ascii_lowercase();
        if lower.starts_with("runner.listener") || lower.starts_with("runner.worker") {
            if p.executable_path.is_empty() {
                return false;
            }
            let exe_norm = normalize_path(&p.executable_path).replace('\\', "/");
            return !exe_norm
                .to_ascii_lowercase()
                .starts_with(&norm_root_slash.to_ascii_lowercase());
        }
        let Some(&par) = parents.get(&cur) else {
            return false;
        };
        cur = par;
    }
    false
}

fn format_survivor_cmd(name: &str, cmd: &str) -> String {
    if cmd.trim().is_empty() {
        return format!("{name}  (command line unavailable)");
    }
    let clean: String = cmd
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect::<String>()
        .trim()
        .to_owned();
    if clean.chars().count() > SURVIVOR_CMD_CHARS {
        let trunc: String = clean.chars().take(SURVIVOR_CMD_CHARS).collect();
        format!("{trunc} ...")
    } else {
        clean
    }
}

fn test_survivor_should_report(
    state_dir: &Path,
    project_key: &str,
    session_id: &str,
    token: &str,
) -> bool {
    let fp = short_hash(&format!("{token}|{session_id}"));
    let path = state_dir.join(format!("TestCompletionCheck-survivors-{project_key}.txt"));
    if fs::read_to_string(&path).is_ok_and(|s| s.trim() == fp) {
        return false;
    }
    let _ = fs::create_dir_all(state_dir);
    let _ = fs::write(path, fp);
    true
}

pub fn mask_completed_failure_blocked_word(text: &str) -> String {
    let Ok(re) = Regex::new(r"(?i)\bblocked\b") else {
        return text.to_owned();
    };
    let mut out = String::with_capacity(text.len());
    let mut last = 0usize;
    for m in re.find_iter(text) {
        let prefix = &text[..m.start()];
        let keep_marker = prefix.ends_with("DEEP DEBUG: ") || prefix.ends_with("FINAL CLOSURE: ");
        if !keep_marker {
            out.push_str(&text[last..m.start()]);
            out.push_str("unverified");
            last = m.end();
        }
    }
    out.push_str(&text[last..]);
    out
}

pub(super) type GuardedActiveSummary = (
    i64,
    Vec<(String, String, String, String)>,
    Vec<String>,
    Vec<String>,
);

pub fn expire_markers_and_retain(
    actives: &[StateEntry],
    results: &[StateEntry],
    max_age_hours: i64,
    preserve_originals: bool,
    ledger: &mut CompletionLedger,
) -> GuardedActiveSummary {
    let snap = load_process_snapshot_cached();
    let mut active_pid = 0i64;
    let mut abandoned = Vec::new();
    let mut expired_now = Vec::new();
    let mut unknown = Vec::new();
    for ae in actives {
        let ms =
            get_active_marker_state(&ae.doc, &ae.path, max_age_hours, results, snap.as_deref());
        if ms.state == "live" {
            if active_pid == 0 {
                active_pid = ms.owner_pid;
            }
            continue;
        }
        if ms.state == "unknown" {
            unknown.push(format!("{}: {}", ae.path, ms.detail));
            continue;
        }
        if ms.state == "died" {
            let ak = super::ledger::get_abandoned_incident_key(&ae.doc);
            if ledger.test_pending_note_satisfied(&ak) {
                ledger.add_resolved_incident(&ak);
            }
            if !ledger.test_incident_resolved(&ak) {
                abandoned.push((ak, ms.run_id, ms.detail, ae.path.clone()));
                continue;
            }
        }
        if ms.state == "expired" {
            ledger.add_expired_marker(&ms.run_id, &ms.detail);
            let label = if ms.run_id.is_empty() {
                "a record with no run id".to_owned()
            } else {
                format!("runId={}", ms.run_id)
            };
            expired_now.push(format!("{label} ({})", ms.detail));
        }
        if !preserve_originals
            && let Ok(_lock) = nhm_core::json_io::acquire_file_lock(Path::new(&ae.path), 100)
            && nhm_core::json_io::read_json_file(ae.path.clone())
                .is_ok_and(|current| current == ae.doc)
        {
            let _ = fs::remove_file(&ae.path);
        }
    }
    (active_pid, abandoned, expired_now, unknown)
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/completion_audit_unit.rs"]
mod coverage_completion_audit_unit;
