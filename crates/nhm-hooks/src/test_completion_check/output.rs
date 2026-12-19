//! Output formatting, run classification, and pruning for `Test-Completion-Check`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use chrono::{Duration, Utc};
use nhm_core::git_meta::RepositoryStateEvidence;
use nhm_core::hash::short_hash;
use nhm_core::json_io::{get_comparable_ok_seconds, median_f64, read_json_file};
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use regex::Regex;
use serde_json::Value;

use crate::common::{StopTarget, message_output, silent_output, stop_block_output};

use super::audit::{build_survivor_advisory_lines, mask_completed_failure_blocked_word};
use super::evidence::{
    RunEntry, StateEntry, get_incident_reason_from_doc, get_latest_clean_result_entries,
    get_observed_fingerprint, get_observed_result_assignment, get_result_incident_key,
    get_result_recorded_time, non_empty_leaks, test_observation_superseded,
    test_result_matches_observed, test_result_superseded, val_str,
};
use super::ledger::CompletionLedger;
use super::recovery::{test_historical_disposition, test_recovery_receipt_retained};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RunClass {
    Incident,
    Failed,
    UnknownNegative,
    Clean,
    HistoricalSuccess,
    Unproven,
    NoResult,
}

pub(super) struct OutputEnv<'a> {
    pub input: &'a HookInput,
    pub event_name: &'a str,
    pub client: Option<ClientId>,
    pub deep_debug_active: bool,
    pub advisory_only: bool,
    pub expired_now: &'a [String],
    pub config: &'a HashMap<String, String>,
}

pub(super) struct FindingMeta<'a> {
    pub blocking: bool,
    pub completed_failure: bool,
    pub active_pid: i64,
    pub config_warnings: &'a [String],
    pub ledger_write_failed: &'a str,
}

pub(super) fn compute_timing_regression_lines(
    result_doc: Option<&Value>,
    state_dir: &Path,
    elapsed_secs: f64,
) -> Vec<String> {
    let mut lines = Vec::new();
    if let Some(rd) = result_doc
        && elapsed_secs > 0.0
    {
        let t_key = val_str(rd, "projectKey");
        let t_cmd = val_str(rd, "commandFingerprint");
        let t_run = val_str(rd, "runId");
        let t_wc = rd.get("workerBudget").and_then(Value::as_i64).unwrap_or(-1);
        if !t_key.is_empty() && !t_cmd.is_empty() {
            let t_path = state_dir.join(format!("TestTiming-{t_key}-{t_cmd}.json"));
            if let Ok(thist) = read_json_file(t_path.to_string_lossy().into_owned())
                && let Ok(Value::Array(ok_vals)) =
                    get_comparable_ok_seconds(Some(thist), t_wc, t_run)
            {
                let secs: Vec<f64> = ok_vals.iter().filter_map(Value::as_f64).collect();
                let med = median_f64(&secs);
                if secs.len() >= 2
                    && med > 0.0
                    && elapsed_secs >= med * 2.0
                    && (elapsed_secs - med) >= 5.0
                {
                    lines.push(format!(
                        "TEST COMPLETION CHECK: run {:.1}s vs median {:.1}s/{} (workers={}). Investigate slowdown; non-blocking.",
                        elapsed_secs,
                        med,
                        secs.len(),
                        t_wc
                    ));
                }
            }
        }
    }
    lines
}

pub(super) fn silent_tail(
    env: &OutputEnv<'_>,
    ledger: &mut CompletionLedger,
    warnings: &mut Vec<String>,
    timing_lines: &[String],
    cwd: &str,
    session_id: &str,
    project_key: &str,
) -> HookOutput {
    if !timing_lines.is_empty() {
        return write_finding(
            env,
            FindingMeta {
                blocking: false,
                completed_failure: false,
                active_pid: 0,
                config_warnings: warnings,
                ledger_write_failed: &ledger.write_failed,
            },
            &[],
            timing_lines,
        );
    }
    let unk = ledger.get_unknown_note_diagnostic();
    if !unk.is_empty() {
        let _ = ledger.save_with_lock(false, |_| Ok(()));
        return write_finding(
            env,
            FindingMeta {
                blocking: false,
                completed_failure: false,
                active_pid: 0,
                config_warnings: warnings,
                ledger_write_failed: &ledger.write_failed,
            },
            &[],
            &unk,
        );
    }
    if env.input.stop_hook_active != Some(true)
        && let Some(surv) = build_survivor_advisory_lines(
            &ledger.state_dir,
            project_key,
            session_id,
            cwd,
            env.config,
            warnings,
        )
    {
        return write_finding(
            env,
            FindingMeta {
                blocking: false,
                completed_failure: false,
                active_pid: 0,
                config_warnings: warnings,
                ledger_write_failed: &ledger.write_failed,
            },
            &[],
            &surv,
        );
    }
    if let Some(dup_lines) = check_duplicate_bin_binaries(&ledger.state_dir, cwd) {
        return write_finding(
            env,
            FindingMeta {
                blocking: false,
                completed_failure: false,
                active_pid: 0,
                config_warnings: warnings,
                ledger_write_failed: &ledger.write_failed,
            },
            &[],
            &dup_lines,
        );
    }
    silent_output(env.event_name, env.client)
}

fn check_duplicate_bin_binaries(state_dir: &Path, cwd: &str) -> Option<Vec<String>> {
    let bin_dir = Path::new(cwd).join("bin");
    if !bin_dir.is_dir() {
        return None;
    }
    let rd = fs::read_dir(&bin_dir).ok()?;
    let mut dupes = Vec::new();
    for entry in rd.filter_map(Result::ok).take(20) {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let leaf = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        #[cfg(windows)]
        if !leaf.to_ascii_lowercase().ends_with(".exe") {
            continue;
        }
        for rel in ["target/release", "target/debug", "dist", "build", ""] {
            let cand = if rel.is_empty() {
                Path::new(cwd).join(leaf)
            } else {
                Path::new(cwd).join(rel).join(leaf)
            };
            if cand.is_file() {
                let shown = if rel.is_empty() {
                    leaf.to_owned()
                } else {
                    format!("{rel}/{leaf}")
                };
                dupes.push(shown);
            }
        }
    }
    if dupes.is_empty() {
        return None;
    }
    let stamp = state_dir.join(format!(
        "TestCompletionCheck-bindup-{}.txt",
        short_hash(&format!("{}|{}", cwd.to_lowercase(), dupes.join("|")))
    ));
    if stamp.exists() {
        return None;
    }
    let _ = fs::create_dir_all(state_dir);
    let _ = fs::write(stamp, "1");
    let preview: Vec<String> = dupes.into_iter().take(5).collect();
    Some(vec![
        format!(
            "TEST COMPLETION CHECK: duplicate compiled binary: {}.",
            preview.join(", ")
        ),
        "Keep ONE canonical copy ONLY in <project>/bin/; wire all paths/launchers/tests to bin/."
            .to_owned(),
    ])
}

pub(super) fn write_finding(
    env: &OutputEnv<'_>,
    meta: FindingMeta<'_>,
    leaked: &[String],
    lines: &[String],
) -> HookOutput {
    let mut all: Vec<String> = lines.to_vec();
    let has_verdict = lines.iter().any(|l| test_workflow_verdict_line(l));
    if env.deep_debug_active && !has_verdict {
        let mut dd = lines
            .first()
            .map(|s| s.strip_prefix("TEST COMPLETION CHECK:").unwrap_or(s).trim())
            .unwrap_or("unresolved test evidence")
            .to_owned();
        if let Some(dot) = dd.find(". ") {
            dd.truncate(dot);
        }
        if dd.len() > 160 {
            dd = dd.chars().take(160).collect();
        }
        if dd.is_empty() {
            dd = "unresolved test evidence".to_owned();
        }
        all.push(format!("\n\n# **DEEP DEBUG: BLOCKED**\n\n\n{dd}"));
    }
    if !env.expired_now.is_empty() {
        all.push(String::new());
        all.push(format!(
            "Earlier-session reconciliation (not this task/block): {} abandoned guarded markers expired/dropped: {}.",
            env.expired_now.len(),
            env.expired_now.join("; ")
        ));
    }
    if !meta.config_warnings.is_empty() {
        all.push(String::new());
        for w in meta.config_warnings {
            all.push(format!("Test-Completion-Check .env: {w}"));
        }
    }
    if !meta.ledger_write_failed.is_empty() {
        all.push(format!(
            "ledger write failed ({}); note requests may recur.",
            meta.ledger_write_failed
        ));
    }
    let mut msg = all.join("\n");
    if meta.completed_failure {
        msg = mask_completed_failure_blocked_word(&msg);
    }
    let safety =
        meta.active_pid > 0 || leaked.iter().any(|l| l.parse::<i64>().is_ok_and(|p| p > 0));
    if meta.blocking && safety && !env.advisory_only && env.event_name != "SubagentStop" {
        stop_block_output(
            env.input,
            StopTarget {
                hook_name: "Test-Completion-Check",
                event_name: env.event_name,
                finding_fingerprint: "",
                condition: "live-or-leaked-test-process",
            },
            msg,
            env.config,
            env.client,
        )
    } else {
        message_output(
            env.event_name,
            HookResultKind::Advisory,
            "Test-Completion-Check",
            msg,
            env.client,
        )
    }
}

fn test_workflow_verdict_line(line: &str) -> bool {
    if line
        .chars()
        .any(|c| !(c == '\t' || (' '..='~').contains(&c)))
    {
        return false;
    }
    let trimmed = line.trim().trim_start_matches('#').trim();
    let stripped = trimmed
        .strip_prefix("**")
        .and_then(|s| s.strip_suffix("**"))
        .unwrap_or(trimmed);
    Regex::new(r"^(?:DEEP DEBUG|FINAL CLOSURE):[ \t]*(?:COMPLETE|BLOCKED)$")
        .is_ok_and(|r| r.is_match(stripped))
}

pub(super) fn dd_gate_should_report(
    dd_gate_path: &Path,
    state_token: &str,
    session_id: &str,
) -> bool {
    let fp = short_hash(&format!("{state_token}|{session_id}"));
    if fs::read_to_string(dd_gate_path).is_ok_and(|s| s.trim() == fp) {
        return false;
    }
    if let Some(p) = dd_gate_path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let _ = fs::write(dd_gate_path, fp);
    true
}

pub(super) fn read_cfg_int(
    cfg: &HashMap<String, String>,
    key: &str,
    default: i64,
    min: i64,
    max: i64,
    err_range: &str,
    warnings: &mut Vec<String>,
) -> i64 {
    let Some(raw) = cfg.get(key) else {
        return default;
    };
    if let Ok(v) = raw.trim().parse::<i64>()
        && (min..=max).contains(&v)
    {
        return v;
    }
    if !raw.trim().is_empty() {
        warnings.push(format!("{key}: {err_range}."));
    }
    default
}

pub(super) fn classify_run(
    run: &RunEntry,
    repo_state: &str,
    project_key: &str,
    state_fp: &str,
    evidence_minutes: i64,
) -> RunClass {
    let Some(ref re) = run.result_entry else {
        return RunClass::NoResult;
    };
    let ov = val_str(&re.doc, "overall").to_ascii_lowercase();
    let lk = non_empty_leaks(&re.doc);
    if !get_incident_reason_from_doc(&re.doc).is_empty() {
        return RunClass::Incident;
    }
    let fp = val_str(&re.doc, "projectFingerprint");
    let degraded = repo_state == "unavailable" || fp.trim().is_empty() || fp == project_key;
    let fresh = get_result_recorded_time(&re.doc, &re.path)
        .is_some_and(|t| (Utc::now() - t).num_minutes() < evidence_minutes);
    if ov == "failed" && (degraded || fresh) {
        return RunClass::Failed;
    }
    if degraded && !matches!(ov.as_str(), "ok" | "failed") {
        return RunClass::UnknownNegative;
    }
    if ov == "ok" && lk.is_empty() {
        if fresh {
            return RunClass::Clean;
        }
        if run.has_observed
            && run.matches
            && let Some(ref obs) = run.observed
            && test_result_matches_observed(&re.doc, obs, state_fp)
            && get_result_recorded_time(&re.doc, &re.path).is_some()
        {
            return RunClass::HistoricalSuccess;
        }
    }
    RunClass::Unproven
}

pub(super) fn test_run_negative_accounted(
    run: &RunEntry,
    runs: &[RunEntry],
    clean_hist: &[StateEntry],
    ledger: &CompletionLedger,
    repo_state: &RepositoryStateEvidence,
) -> bool {
    let Some(ref re) = run.result_entry else {
        let Some(ref obs) = run.observed else {
            return false;
        };
        if let Some(ref same) = run.same_cmd_entry
            && obs.get("runIdControlled").and_then(Value::as_bool) == Some(true)
            && !val_str(obs, "runId").is_empty()
            && val_str(obs, "runId") == val_str(&same.doc, "runId")
            && !val_str(obs, "commandFingerprint").is_empty()
            && val_str(obs, "commandFingerprint") == val_str(&same.doc, "commandFingerprint")
        {
            let ik = get_result_incident_key(&same.doc, &same.path);
            if ledger.recovery_associations.contains_key(&ik)
                && ledger.test_result_incident_resolved(&same.doc, &same.path)
            {
                return true;
            }
        }
        let pairs: Vec<(Value, Option<StateEntry>)> = runs
            .iter()
            .filter_map(|r| r.observed.clone().map(|o| (o, r.result_entry.clone())))
            .collect();
        return test_observation_superseded(obs, &pairs, &repo_state.binding_fingerprint);
    };
    test_historical_disposition(ledger, &re.doc, &re.path, repo_state)
        || ledger.test_result_incident_resolved(&re.doc, &re.path)
        || test_result_superseded(
            &re.doc,
            get_result_recorded_time(&re.doc, &re.path),
            clean_hist,
        )
}

pub(super) fn select_rep<'a>(
    classified: &'a [(RunClass, &'a RunEntry)],
    runs: &[RunEntry],
    clean_hist: &[StateEntry],
    ledger: &CompletionLedger,
    repo_state: &RepositoryStateEvidence,
) -> Option<&'a (RunClass, &'a RunEntry)> {
    for target in [
        RunClass::Incident,
        RunClass::Failed,
        RunClass::UnknownNegative,
    ] {
        if let Some(found) = classified.iter().find(|(c, r)| {
            *c == target && !test_run_negative_accounted(r, runs, clean_hist, ledger, repo_state)
        }) {
            return Some(found);
        }
    }
    if let Some(found) = classified.iter().find(|(c, r)| {
        r.has_observed
            && !matches!(c, RunClass::Clean | RunClass::HistoricalSuccess)
            && !test_run_negative_accounted(r, runs, clean_hist, ledger, repo_state)
    }) {
        return Some(found);
    }
    classified
        .iter()
        .find(|(c, _)| *c == RunClass::Clean)
        .or_else(|| classified.first())
}

pub(super) fn prune_in_memory(
    result_entries: &mut Vec<StateEntry>,
    observed_entries: &mut Vec<StateEntry>,
    state_fp: &str,
    project_key: &str,
    ledger: &mut CompletionLedger,
) {
    let clean_entries = get_latest_clean_result_entries(result_entries);
    for re in result_entries.iter() {
        let cause = get_incident_reason_from_doc(&re.doc);
        if cause.trim().is_empty() {
            continue;
        }
        let ik = get_result_incident_key(&re.doc, &re.path);
        if ik.is_empty()
            || ledger.test_result_incident_resolved(&re.doc, &re.path)
            || ledger.pending_notes.contains_key(&ik)
        {
            continue;
        }
        let rfp = val_str(&re.doc, "projectFingerprint");
        if (rfp.is_empty() || rfp == state_fp)
            && test_result_superseded(
                &re.doc,
                get_result_recorded_time(&re.doc, &re.path),
                &clean_entries,
            )
        {
            let org = ledger.new_note_origin("result", &re.path);
            ledger.register_pending_note(&ik, &cause, org);
        }
    }
    if !ledger.pending_notes.is_empty() {
        let _ = ledger.save_with_lock(false, |_| Ok(()));
    }

    let prune_cutoff = Utc::now() - Duration::hours(24);
    let old_cutoff = Utc::now() - Duration::days(7);
    let mut pruned_res = HashSet::new();
    for re in result_entries.iter() {
        let Some(mt) = re.mtime_utc else {
            continue;
        };
        if mt >= prune_cutoff {
            continue;
        }
        let rid = val_str(&re.doc, "runId");
        if test_recovery_receipt_retained(ledger, &rid) {
            continue;
        }
        let rfp = val_str(&re.doc, "projectFingerprint");
        if rfp == project_key || rfp.trim().is_empty() {
            continue;
        }
        let ov = val_str(&re.doc, "overall").to_ascii_lowercase();
        let is_neg = matches!(ov.as_str(), "terminated" | "failed" | "error" | "unknown")
            || !non_empty_leaks(&re.doc).is_empty()
            || re.doc.get("terminated").and_then(Value::as_bool) == Some(true);
        if !is_neg {
            pruned_res.insert(re.path.clone());
            continue;
        }
        let resolved = ledger.test_result_incident_resolved(&re.doc, &re.path);
        let superseded = test_result_superseded(
            &re.doc,
            get_result_recorded_time(&re.doc, &re.path),
            &clean_entries,
        );
        if resolved || superseded || (!rfp.is_empty() && rfp != state_fp && mt < old_cutoff) {
            pruned_res.insert(re.path.clone());
        }
    }

    let cur_obs: Vec<StateEntry> = observed_entries
        .iter()
        .filter(|o| get_observed_fingerprint(&o.doc) == state_fp)
        .cloned()
        .collect();
    let assign = get_observed_result_assignment(&cur_obs, result_entries, state_fp);
    let mut obs_to_res: HashMap<String, String> = HashMap::new();
    for (oi, oe) in assign.sorted_observed.iter().enumerate() {
        if let Some(re) = assign.map.get(&oi) {
            obs_to_res.insert(oe.path.clone(), re.path.clone());
        }
    }
    let mut pruned_obs = HashSet::new();
    for oe in observed_entries.iter() {
        let Some(mt) = oe.mtime_utc else {
            continue;
        };
        if mt >= prune_cutoff {
            continue;
        }
        let ofp = get_observed_fingerprint(&oe.doc);
        if ofp == project_key || ofp.trim().is_empty() {
            continue;
        }
        if ofp != state_fp {
            pruned_obs.insert(oe.path.clone());
        } else if let Some(rp) = obs_to_res.get(&oe.path)
            && pruned_res.contains(rp)
        {
            pruned_obs.insert(oe.path.clone());
        }
    }
    result_entries.retain(|e| !pruned_res.contains(&e.path));
    observed_entries.retain(|e| !pruned_obs.contains(&e.path));
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/completion_output_unit.rs"]
mod coverage_completion_output_unit;
