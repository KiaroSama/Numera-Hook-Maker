//! Port of `hooks/Test-Completion-Check/_identity.ps1` + `_evidence.ps1` + `_candidates.ps1` + `_pruning.ps1`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use chrono::{DateTime, Duration, Utc};
use nhm_core::hash::{sha256_hex, short_hash};
use nhm_core::json_io::read_json_file;
use nhm_core::process_tree::{get_process_snapshot, test_process_creation_match};
use nhm_protocol::scope::is_reparse_or_symlink;
use serde_json::{Value, json};

#[derive(Clone)]
pub struct StateEntry {
    pub doc: Value,
    pub path: String,
    pub mtime_utc: Option<DateTime<Utc>>,
}

pub struct ObservedAssignment {
    pub sorted_observed: Vec<StateEntry>,
    pub map: HashMap<usize, StateEntry>,
    pub assigned_paths: HashSet<String>,
}

pub struct ActiveMarkerState {
    pub state: &'static str,
    pub owner_pid: i64,
    pub run_id: String,
    pub detail: String,
}

#[derive(Debug)]
pub struct RecoveryReceipt {
    pub doc: Value,
    pub path: String,
    pub sha256: String,
}

pub struct RunEntry {
    pub observed: Option<Value>,
    pub result_entry: Option<StateEntry>,
    pub same_cmd_entry: Option<StateEntry>,
    pub has_observed: bool,
    pub matches: bool,
}

pub fn convert_to_utc_time(val: Option<&Value>) -> Option<DateTime<Utc>> {
    let s = val.and_then(Value::as_str)?.trim();
    if s.is_empty() {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(s) {
        return Some(dt.with_timezone(&Utc));
    }
    if let Ok(naive) = chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S%.f")
        .or_else(|_| chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%dT%H:%M:%S"))
        .or_else(|_| chrono::NaiveDateTime::parse_from_str(s, "%Y-%m-%d %H:%M:%S"))
    {
        return Some(naive.and_utc());
    }
    None
}

pub fn val_str(doc: &Value, key: &str) -> String {
    match doc.get(key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => {
            if *b {
                "true".to_owned()
            } else {
                "false".to_owned()
            }
        }
        _ => String::new(),
    }
}

pub fn non_empty_leaks(doc: &Value) -> Vec<String> {
    doc.get("leakedProcessIds")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| match v {
                    Value::Null => None,
                    Value::String(s) if s.is_empty() => None,
                    Value::String(s) => Some(s.clone()),
                    other => Some(other.to_string()),
                })
                .collect()
        })
        .unwrap_or_default()
}

pub fn get_completion_state_entries(
    state_dir: &Path,
    project_key: &str,
    kind: &str,
    malformed: &mut Vec<String>,
) -> Vec<StateEntry> {
    if !state_dir.is_dir() {
        return Vec::new();
    }
    let prefix = format!("TestRunGuard-{kind}-{project_key}-");
    let legacy_name = format!("TestRunGuard-{kind}-{project_key}.json");
    let mut paths: Vec<String> = Vec::new();
    if let Ok(rd) = fs::read_dir(state_dir) {
        for entry in rd.filter_map(Result::ok) {
            let name = entry.file_name().to_string_lossy().into_owned();
            if name.ends_with(".json") && (name.starts_with(&prefix) || name == legacy_name) {
                paths.push(entry.path().to_string_lossy().into_owned());
            }
        }
    }
    paths.sort();

    let mut entries = Vec::new();
    for full in paths {
        let Ok(doc) = read_json_file(full.clone()) else {
            malformed.push(full);
            continue;
        };
        if !doc.is_object() {
            malformed.push(full);
            continue;
        }
        let mtime_utc = fs::metadata(&full)
            .ok()
            .and_then(|m| m.modified().ok())
            .map(DateTime::<Utc>::from);
        entries.push(StateEntry {
            doc,
            path: full,
            mtime_utc,
        });
    }
    entries
}

pub fn get_result_recorded_time(doc: &Value, path: &str) -> Option<DateTime<Utc>> {
    convert_to_utc_time(doc.get("recordedUtc"))
        .or_else(|| convert_to_utc_time(doc.get("endedUtc")))
        .or_else(|| {
            if path.trim().is_empty() {
                None
            } else {
                fs::metadata(path)
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .map(DateTime::<Utc>::from)
            }
        })
}

pub fn get_observed_fingerprint(doc: &Value) -> String {
    let fp = val_str(doc, "projectFingerprint");
    if fp.trim().is_empty() {
        val_str(doc, "fingerprint")
    } else {
        fp
    }
}

pub fn get_result_incident_key(doc: &Value, path: &str) -> String {
    let ov = val_str(doc, "overall").to_ascii_lowercase();
    let tr = val_str(doc, "terminateReason");
    let lk = non_empty_leaks(doc);
    if ov == "ok" && lk.is_empty() && doc.get("terminated").and_then(Value::as_bool) != Some(true) {
        return String::new();
    }
    let mut cf = val_str(doc, "commandFingerprint");
    if cf.is_empty() {
        let ticks = get_result_recorded_time(doc, path)
            .map(|t| t.timestamp_millis() * 10_000 + 621_355_968_000_000_000)
            .unwrap_or(0);
        cf = format!("ticks:{ticks}");
    }
    short_hash(&format!("{cf}|{ov}|{tr}|{}", lk.join(",")))
}

pub fn get_result_incident_key_legacy(doc: &Value, path: &str) -> String {
    let ov = val_str(doc, "overall").to_ascii_lowercase();
    let tr = val_str(doc, "terminateReason");
    let lk = non_empty_leaks(doc);
    if ov == "ok" && lk.is_empty() && doc.get("terminated").and_then(Value::as_bool) != Some(true) {
        return String::new();
    }
    let ticks = get_result_recorded_time(doc, path)
        .map(|t| t.timestamp_millis() * 10_000 + 621_355_968_000_000_000)
        .unwrap_or(0);
    short_hash(&format!("{ticks}|{ov}|{tr}|{}", lk.join(",")))
}

pub fn get_incident_reason_from_doc(doc: &Value) -> String {
    let ov = val_str(doc, "overall").to_ascii_lowercase();
    let tr = val_str(doc, "terminateReason");
    let td = val_str(doc, "terminateDetail");
    let lk = non_empty_leaks(doc);
    if ov == "terminated" || doc.get("terminated").and_then(Value::as_bool) == Some(true) {
        let why = if tr.is_empty() { "unknown" } else { &tr };
        let tail = if td.is_empty() {
            String::new()
        } else {
            format!(": {td}")
        };
        return format!("guarded run TERMINATED ({why}){tail}");
    }
    if !lk.is_empty() {
        return format!("guarded run LEAKED process(es) {}", lk.join(", "));
    }
    String::new()
}

pub fn test_result_matches_observed(
    result: &Value,
    observed: &Value,
    current_state_fp: &str,
) -> bool {
    let r_cmd = val_str(result, "commandFingerprint");
    let r_proj = val_str(result, "projectFingerprint");
    let r_run = val_str(result, "runId");
    let Some(r_start) = convert_to_utc_time(result.get("startedUtc")) else {
        return false;
    };
    let Some(r_end) = convert_to_utc_time(result.get("endedUtc")) else {
        return false;
    };
    if r_cmd.trim().is_empty() || r_proj.trim().is_empty() {
        return false;
    }
    let o_cmd = val_str(observed, "commandFingerprint");
    let o_proj = get_observed_fingerprint(observed);
    let o_run = val_str(observed, "runId");
    let o_controlled = observed.get("runIdControlled").and_then(Value::as_bool) == Some(true);
    let o_obs = convert_to_utc_time(observed.get("observedUtc"));
    if r_cmd != o_cmd || r_proj != o_proj {
        return false;
    }
    if !current_state_fp.trim().is_empty() && r_proj != current_state_fp {
        return false;
    }
    if let Some(obs_t) = o_obs
        && r_start < obs_t - Duration::seconds(2)
    {
        return false;
    }
    if r_end < r_start - Duration::seconds(2) {
        return false;
    }
    if o_controlled && r_run != o_run {
        return false;
    }
    true
}

pub fn get_observed_result_assignment(
    current_observed: &[StateEntry],
    result_entries: &[StateEntry],
    state_fp: &str,
) -> ObservedAssignment {
    let mut sorted_observed = current_observed.to_vec();
    sorted_observed.sort_by(|a, b| {
        val_str(&a.doc, "observedUtc")
            .cmp(&val_str(&b.doc, "observedUtc"))
            .then_with(|| val_str(&a.doc, "runId").cmp(&val_str(&b.doc, "runId")))
    });
    let mut sorted_results = result_entries.to_vec();
    sorted_results.sort_by(|a, b| {
        let ta = get_result_recorded_time(&a.doc, &a.path);
        let tb = get_result_recorded_time(&b.doc, &b.path);
        ta.cmp(&tb).then_with(|| a.path.cmp(&b.path))
    });

    let mut by_cmd: HashMap<String, Vec<usize>> = HashMap::new();
    let mut by_run: HashMap<String, Vec<usize>> = HashMap::new();
    for (idx, re) in sorted_results.iter().enumerate() {
        let cmd = val_str(&re.doc, "commandFingerprint").to_ascii_lowercase();
        let rid = val_str(&re.doc, "runId").to_ascii_lowercase();
        by_cmd.entry(cmd).or_default().push(idx);
        by_run.entry(rid).or_default().push(idx);
    }

    let mut assigned = HashSet::new();
    let mut map = HashMap::new();
    for controlled_pass in [true, false] {
        for (oi, oe) in sorted_observed.iter().enumerate() {
            if map.contains_key(&oi) {
                continue;
            }
            let controlled = oe.doc.get("runIdControlled").and_then(Value::as_bool) == Some(true);
            if controlled != controlled_pass {
                continue;
            }
            let key = if controlled {
                val_str(&oe.doc, "runId")
            } else {
                val_str(&oe.doc, "commandFingerprint")
            }
            .to_ascii_lowercase();
            let buckets = if controlled { &by_run } else { &by_cmd };
            let Some(idxs) = buckets.get(&key) else {
                continue;
            };
            for &ri in idxs {
                let re = &sorted_results[ri];
                if assigned.contains(&re.path) {
                    continue;
                }
                if test_result_matches_observed(&re.doc, &oe.doc, state_fp) {
                    assigned.insert(re.path.clone());
                    map.insert(oi, re.clone());
                    break;
                }
            }
        }
    }
    ObservedAssignment {
        sorted_observed,
        map,
        assigned_paths: assigned,
    }
}

pub fn get_latest_clean_result_entries(entries: &[StateEntry]) -> Vec<StateEntry> {
    let mut best: HashMap<String, (DateTime<Utc>, StateEntry)> = HashMap::new();
    for re in entries {
        let cmd = val_str(&re.doc, "commandFingerprint").to_ascii_lowercase();
        if cmd.is_empty()
            || !val_str(&re.doc, "overall").eq_ignore_ascii_case("ok")
            || re.doc.get("terminated").and_then(Value::as_bool) == Some(true)
            || !non_empty_leaks(&re.doc).is_empty()
        {
            continue;
        }
        let Some(t) = get_result_recorded_time(&re.doc, &re.path) else {
            continue;
        };
        let replace = best.get(&cmd).is_none_or(|(bt, _)| t > *bt);
        if replace {
            best.insert(cmd, (t, re.clone()));
        }
    }
    best.into_values().map(|(_, e)| e).collect()
}

pub fn test_result_superseded(
    neg_doc: &Value,
    neg_time: Option<DateTime<Utc>>,
    clean_entries: &[StateEntry],
) -> bool {
    let Some(nt) = neg_time else {
        return false;
    };
    let cmd = val_str(neg_doc, "commandFingerprint");
    if cmd.is_empty() {
        return false;
    }
    for re in clean_entries {
        if val_str(&re.doc, "commandFingerprint") != cmd
            || !val_str(&re.doc, "overall").eq_ignore_ascii_case("ok")
            || re.doc.get("terminated").and_then(Value::as_bool) == Some(true)
            || !non_empty_leaks(&re.doc).is_empty()
        {
            continue;
        }
        if let Some(t) = get_result_recorded_time(&re.doc, &re.path)
            && t > nt
        {
            return true;
        }
    }
    false
}

pub fn test_observation_superseded(
    observed: &Value,
    pairs: &[(Value, Option<StateEntry>)],
    state_fp: &str,
) -> bool {
    if state_fp.trim().is_empty() {
        return false;
    }
    let cmd = val_str(observed, "commandFingerprint");
    let Some(obs_at) = convert_to_utc_time(observed.get("observedUtc")) else {
        return false;
    };
    if cmd.is_empty() {
        return false;
    }
    for (p_obs, p_res) in pairs {
        let Some(re) = p_res else {
            continue;
        };
        let Some(p_at) = convert_to_utc_time(p_obs.get("observedUtc")) else {
            continue;
        };
        if p_at <= obs_at {
            continue;
        }
        if !val_str(&re.doc, "overall").eq_ignore_ascii_case("ok")
            || re.doc.get("terminated").and_then(Value::as_bool) == Some(true)
            || val_str(&re.doc, "exitCode") != "0"
            || !non_empty_leaks(&re.doc).is_empty()
            || val_str(&re.doc, "commandFingerprint") != cmd
            || val_str(&re.doc, "projectFingerprint") != state_fp
        {
            continue;
        }
        if let Some(started) = convert_to_utc_time(re.doc.get("startedUtc"))
            && started > obs_at
        {
            return true;
        }
    }
    false
}

pub fn get_active_marker_state(
    doc: &Value,
    path: &str,
    max_age_hours: i64,
    result_entries: &[StateEntry],
    snapshot: Option<&[nhm_core::process_tree::ProcessSnapshotEntry]>,
) -> ActiveMarkerState {
    let run_id = val_str(doc, "runId");
    let candidate = doc
        .get("ownerPid")
        .or_else(|| doc.get("pid"))
        .and_then(|v| {
            v.as_i64()
                .or_else(|| v.as_str().and_then(|s| s.parse::<i64>().ok()))
        })
        .unwrap_or(0);

    let mut detail = String::new();
    let mut is_live = false;
    if candidate <= 0 {
        detail = "no usable owner PID".to_owned();
    } else if let Some(marker_start) = convert_to_utc_time(doc.get("ownerProcessStartUtc")) {
        let live_proc =
            snapshot.and_then(|s| s.iter().find(|p| i64::from(p.process_id) == candidate));
        let Some(lp) = live_proc else {
            detail = format!("owner process {candidate} is gone");
            return classify_inactive_marker(
                doc,
                path,
                max_age_hours,
                result_entries,
                run_id,
                candidate,
                detail,
            );
        };
        let Some(live_start) = lp.creation_date else {
            detail = format!("PID {candidate} alive, start unreadable.");
            return classify_inactive_marker(
                doc,
                path,
                max_age_hours,
                result_entries,
                run_id,
                candidate,
                detail,
            );
        };
        let expected_json = json!(marker_start.to_rfc3339());
        let actual_json = json!(live_start.to_rfc3339());
        if !test_process_creation_match(Some(&actual_json), Some(&expected_json)) {
            detail = format!(
                "PID {candidate} started {} != {}; reused PID.",
                live_start.to_rfc3339(),
                marker_start.to_rfc3339()
            );
        } else {
            let marker_exe = val_str(doc, "ownerExecutablePath");
            if !marker_exe.is_empty()
                && !lp.executable_path.is_empty()
                && !lp.executable_path.eq_ignore_ascii_case(&marker_exe)
            {
                detail = format!("PID {candidate} exe={}; owner differs.", lp.executable_path);
            } else {
                is_live = true;
            }
        }
    } else {
        detail = format!("Owner start missing/invalid; PID {candidate} unverified.");
    }

    if is_live {
        return ActiveMarkerState {
            state: "live",
            owner_pid: candidate,
            run_id,
            detail: String::new(),
        };
    }
    classify_inactive_marker(
        doc,
        path,
        max_age_hours,
        result_entries,
        run_id,
        candidate,
        detail,
    )
}

fn classify_inactive_marker(
    doc: &Value,
    path: &str,
    max_age_hours: i64,
    result_entries: &[StateEntry],
    run_id: String,
    candidate: i64,
    detail: String,
) -> ActiveMarkerState {
    if !run_id.is_empty()
        && result_entries
            .iter()
            .any(|re| val_str(&re.doc, "runId") == run_id)
    {
        return ActiveMarkerState {
            state: "finished",
            owner_pid: 0,
            run_id,
            detail,
        };
    }
    let created = convert_to_utc_time(doc.get("markerCreatedUtc")).or_else(|| {
        fs::metadata(path)
            .ok()
            .and_then(|m| m.modified().ok())
            .map(DateTime::<Utc>::from)
    });
    if let Some(c) = created {
        let cutoff = Utc::now() - Duration::hours(max_age_hours.abs());
        if c < cutoff {
            let age = (Utc::now() - c).num_hours();
            return ActiveMarkerState {
                state: "expired",
                owner_pid: 0,
                run_id,
                detail: format!(
                    "{detail}, {age}h old (past {}h abandoned-record horizon)",
                    max_age_hours.abs()
                ),
            };
        }
    }
    ActiveMarkerState {
        state: "died",
        owner_pid: candidate,
        run_id,
        detail,
    }
}

pub fn read_recovery_receipt(path: &Path) -> Result<RecoveryReceipt, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if is_reparse_or_symlink(path) || meta.len() > 1_048_576 {
        return Err("Recovery: regular bounded receipt required.".to_owned());
    }
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let raw = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
    let doc: Value =
        serde_json::from_str(raw.trim_start_matches('\u{feff}')).map_err(|e| e.to_string())?;
    let abs = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    Ok(RecoveryReceipt {
        doc,
        path: abs.to_string_lossy().into_owned(),
        sha256: sha256_hex(&bytes),
    })
}

pub fn load_process_snapshot_cached() -> Option<Vec<nhm_core::process_tree::ProcessSnapshotEntry>> {
    get_process_snapshot(5)
}
