//! Port of `hooks/Test-Completion-Check/Test-Completion-Check.ps1` + `_config.ps1` + `_output.ps1` + `_runclassify.ps1`.

pub mod audit;
pub mod ci_evidence;
pub mod cli;
pub mod evidence;
pub mod ledger;
pub mod ledger_notes;
pub mod output;
pub mod recovery;
pub mod tail;

pub use cli::{apply_disposition_cli, audit_evidence_cli, resolve_incident_cli};

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::time::{Duration as StdDuration, Instant};

use chrono::Utc;
use nhm_core::git_meta::get_repository_state_evidence;
use nhm_core::hash::short_hash;
use nhm_core::json_io::read_json_file;
use nhm_core::paths::normalize_path;
use nhm_protocol::client::{ClientId, HookInput, HookOutput};
use serde_json::Value;

use crate::common::{GateReceiptGuard, hookmaker_state_dir, read_hook_env_for, silent_output};

use audit::{expire_markers_and_retain, initialize_deep_debug_activation};
use ci_evidence::resolve_failed_run_verdict;
use evidence::{
    RunEntry, StateEntry, get_completion_state_entries, get_incident_reason_from_doc,
    get_latest_clean_result_entries, get_observed_fingerprint, get_observed_result_assignment,
    get_result_incident_key, get_result_recorded_time, non_empty_leaks, val_str,
};
use ledger::CompletionLedger;
use output::{
    FindingMeta, OutputEnv, RunClass, classify_run, compute_timing_regression_lines,
    dd_gate_should_report, prune_in_memory, read_cfg_int, select_rep, silent_tail,
    test_run_negative_accounted, write_finding,
};
use recovery::test_historical_disposition;
use tail::{TailGateCtx, UnresolvedTailCtx, check_unresolved_tail, finish_note_dd_and_tail};

pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let receipt = GateReceiptGuard::start(input, "Test-Completion-Check");
    let event_name = input
        .hook_event_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Stop");
    if !matches!(event_name, "Stop" | "SubagentStop") {
        return receipt.finish(silent_output(event_name, client));
    }
    let cwd = input.cwd.as_deref().unwrap_or("").trim();
    if cwd.is_empty() || !Path::new(cwd).is_dir() {
        return receipt.finish(silent_output(event_name, client));
    }

    let cfg = read_hook_env_for("Test-Completion-Check");
    let mut warnings: Vec<String> = Vec::new();
    let evidence_minutes = read_cfg_int(
        &cfg,
        "TEST_COMPLETION_EVIDENCE_MINUTES",
        180,
        1,
        10080,
        "1..10080 (def 180)",
        &mut warnings,
    );
    let mut advisory_only = false;
    if let Some(raw) = cfg.get("TEST_COMPLETION_ADVISORY_ONLY") {
        if raw == "1" {
            advisory_only = true;
        } else if raw != "0" && !raw.trim().is_empty() {
            advisory_only = true;
            warnings.push("TEST_COMPLETION_ADVISORY_ONLY: 0/1 (bad->1).".to_owned());
        }
    }
    let mut always_require_note = false;
    if let Some(raw) = cfg.get("TEST_COMPLETION_ALWAYS_REQUIRE_NOTE") {
        if raw == "1" {
            always_require_note = true;
        } else if raw != "0" && !raw.trim().is_empty() {
            warnings.push("TEST_COMPLETION_ALWAYS_REQUIRE_NOTE: 0/1 (def 0).".to_owned());
        }
    }
    let active_marker_max_hours = read_cfg_int(
        &cfg,
        "TEST_COMPLETION_ACTIVE_MARKER_MAX_HOURS",
        12,
        1,
        168,
        "integer1..168 required; default12",
        &mut warnings,
    );
    let coordination_wait_secs = read_cfg_int(
        &cfg,
        "TEST_COMPLETION_COORDINATION_WAIT_SECONDS",
        2,
        0,
        30,
        "0..30 (def 2)",
        &mut warnings,
    );

    let Some(state_dir) = hookmaker_state_dir() else {
        return receipt.finish(silent_output(event_name, client));
    };
    let project_key = short_hash(&normalize_path(cwd).to_lowercase());
    let cleanup_path = state_dir.join(format!("TestTempCleanup-result-{project_key}.json"));
    let dd_marker_path =
        state_dir.join(format!("TestCompletionCheck-deepdebug-{project_key}.json"));
    let dd_gate_path = state_dir.join(format!("TestCompletionCheck-ddgate-{project_key}.txt"));
    let session_id = input.session_id.as_deref().unwrap_or("");
    let deep_debug_active = initialize_deep_debug_activation(
        input.transcript_path.as_deref().unwrap_or(""),
        session_id,
        &dd_marker_path,
    );

    let repo_state = get_repository_state_evidence(cwd);
    let state_fp = &repo_state.binding_fingerprint;
    let preserve_originals = repo_state.state == "unavailable";
    let mut ledger = CompletionLedger::load(&state_dir, cwd, &project_key, active_marker_max_hours);

    let mut malformed_evidence: Vec<String> = Vec::new();
    let mut result_entries =
        get_completion_state_entries(&state_dir, &project_key, "result", &mut malformed_evidence);
    let historical_results = result_entries.clone();
    let mut observed_entries = get_completion_state_entries(
        &state_dir,
        &project_key,
        "observed",
        &mut malformed_evidence,
    );
    let active_entries =
        get_completion_state_entries(&state_dir, &project_key, "active", &mut malformed_evidence);

    if !ledger.historical_dispositions.is_empty()
        && (repo_state.state != "available"
            || repo_state.repository_state_fingerprint.trim().is_empty())
    {
        let early_env = OutputEnv {
            input,
            event_name,
            client,
            deep_debug_active,
            advisory_only,
            expired_now: &[],
            config: &cfg,
        };
        return receipt.finish(write_finding(
            &early_env,
            FindingMeta {
                blocking: true,
                completed_failure: false,
                active_pid: 0,
                config_warnings: &warnings,
                ledger_write_failed: &ledger.write_failed,
            },
            &[],
            &[format!(
                "Disposition UNKNOWN: {}; verify access, then receipts.",
                repo_state.diagnosis
            )],
        ));
    }
    let disp_ids: Vec<String> = ledger.historical_dispositions.keys().cloned().collect();
    for id in disp_ids {
        let matches: Vec<&StateEntry> = result_entries
            .iter()
            .filter(|e| val_str(&e.doc, "runId") == id)
            .collect();
        if matches.len() != 1
            || !test_historical_disposition(&ledger, &matches[0].doc, &matches[0].path, &repo_state)
        {
            let early_env = OutputEnv {
                input,
                event_name,
                client,
                deep_debug_active,
                advisory_only,
                expired_now: &[],
                config: &cfg,
            };
            return receipt.finish(write_finding(
                &early_env,
                FindingMeta {
                    blocking: true,
                    completed_failure: false,
                    active_pid: 0,
                    config_warnings: &warnings,
                    ledger_write_failed: &ledger.write_failed,
                },
                &[],
                &[format!(
                    "historical disposition no longer validates for runId={id}. Failure unresolved; verify receipt/resources/repo identity."
                )],
            ));
        }
    }

    if !ledger.pending_notes.is_empty() {
        let _ = ledger.save_with_lock(false, |_| Ok(()));
    }

    if !preserve_originals {
        prune_in_memory(
            &mut result_entries,
            &mut observed_entries,
            state_fp,
            &project_key,
            &mut ledger,
        );
    }

    let (active_pid, abandoned_runs, expired_now) = expire_markers_and_retain(
        &active_entries,
        &result_entries,
        active_marker_max_hours,
        preserve_originals,
        &mut ledger,
    );
    if !expired_now.is_empty() {
        let _ = ledger.save_with_lock(false, |_| Ok(()));
    }

    let current_observed: Vec<StateEntry> = observed_entries
        .iter()
        .filter(|oe| {
            let fp = get_observed_fingerprint(&oe.doc);
            repo_state.state == "unavailable"
                || fp == *state_fp
                || fp == project_key
                || fp.trim().is_empty()
        })
        .cloned()
        .collect();
    let observed_current = !current_observed.is_empty();
    let observed_cmd_fps: HashSet<String> = current_observed
        .iter()
        .map(|o| val_str(&o.doc, "commandFingerprint").to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect();

    let pairable = if repo_state.state == "unavailable" {
        &[][..]
    } else {
        &result_entries[..]
    };
    let main_assign = get_observed_result_assignment(&current_observed, pairable, state_fp);
    let mut results_by_cmd: HashMap<String, Vec<StateEntry>> = HashMap::new();
    for re in &result_entries {
        let cmd = val_str(&re.doc, "commandFingerprint").to_ascii_lowercase();
        if !cmd.is_empty() {
            results_by_cmd.entry(cmd).or_default().push(re.clone());
        }
    }

    let mut runs: Vec<RunEntry> = Vec::new();
    for (oi, oe) in main_assign.sorted_observed.iter().enumerate() {
        let res_entry = main_assign.map.get(&oi).cloned();
        let same_cmd_entry = if res_entry.is_none() {
            let ocmd = val_str(&oe.doc, "commandFingerprint").to_ascii_lowercase();
            let orid = val_str(&oe.doc, "runId");
            results_by_cmd.get(&ocmd).and_then(|list| {
                let mut candidates: Vec<&StateEntry> = list
                    .iter()
                    .filter(|e| !main_assign.assigned_paths.contains(&e.path))
                    .collect();
                candidates.sort_by(|a, b| {
                    (val_str(&a.doc, "runId") != orid)
                        .cmp(&(val_str(&b.doc, "runId") != orid))
                        .then_with(|| a.path.cmp(&b.path))
                });
                candidates.into_iter().next().cloned()
            })
        } else {
            None
        };
        runs.push(RunEntry {
            observed: Some(oe.doc.clone()),
            matches: res_entry.is_some(),
            result_entry: res_entry,
            same_cmd_entry,
            has_observed: true,
        });
    }
    for re in &result_entries {
        let rfp = val_str(&re.doc, "projectFingerprint");
        let neg = val_str(&re.doc, "overall") != "ok"
            || !get_incident_reason_from_doc(&re.doc).is_empty();
        let legacy_neg = (rfp == project_key || rfp.trim().is_empty()) && neg;
        let is_current = if repo_state.state == "unavailable" {
            neg
        } else if !rfp.is_empty() {
            rfp == *state_fp || legacy_neg
        } else {
            get_result_recorded_time(&re.doc, &re.path)
                .is_some_and(|t| (Utc::now() - t).num_hours() <= 24)
                || legacy_neg
        };
        if !is_current {
            continue;
        }
        let rcmd = val_str(&re.doc, "commandFingerprint").to_ascii_lowercase();
        if !rcmd.is_empty()
            && observed_cmd_fps.contains(&rcmd)
            && !(legacy_neg || (repo_state.state == "unavailable" && neg))
        {
            continue;
        }
        runs.push(RunEntry {
            observed: None,
            result_entry: Some(re.clone()),
            same_cmd_entry: None,
            has_observed: false,
            matches: true,
        });
    }

    let clean_hist = get_latest_clean_result_entries(&historical_results);
    let mut classified: Vec<(RunClass, &RunEntry)> = Vec::new();
    for run in &runs {
        let rc = classify_run(
            run,
            &repo_state.state,
            &project_key,
            state_fp,
            evidence_minutes,
        );
        if rc == RunClass::Incident
            && let Some(ref re) = run.result_entry
        {
            let ik = get_result_incident_key(&re.doc, &re.path);
            if !ik.is_empty()
                && !ledger.test_result_incident_resolved(&re.doc, &re.path)
                && !ledger.pending_notes.contains_key(&ik)
                && test_run_negative_accounted(run, &runs, &clean_hist, &ledger, &repo_state)
            {
                let reason = get_incident_reason_from_doc(&re.doc);
                let org = ledger.new_note_origin("result", &re.path);
                ledger.register_pending_note(&ik, &reason, org);
            }
        }
        classified.push((rc, run));
    }

    let rep = select_rep(&classified, &runs, &clean_hist, &ledger, &repo_state);
    let (result_entry, observed, result_run_matches) = match rep {
        Some((_, r)) => {
            let re = r.result_entry.clone().or_else(|| r.same_cmd_entry.clone());
            (
                re,
                r.observed.clone(),
                r.result_entry.is_some() && r.matches,
            )
        }
        None => (None, None, false),
    };
    let result_doc = result_entry.as_ref().map(|e| &e.doc);
    let result_path = result_entry.as_ref().map(|e| e.path.as_str()).unwrap_or("");
    let result_time = result_doc.and_then(|d| get_result_recorded_time(d, result_path));
    let result_is_current =
        result_time.is_some_and(|t| (Utc::now() - t).num_minutes() < evidence_minutes);
    let result_is_current_evidence = result_run_matches && result_is_current;
    let overall = result_doc
        .map(|d| val_str(d, "overall").to_ascii_lowercase())
        .unwrap_or_default();
    let terminate_reason = result_doc
        .map(|d| val_str(d, "terminateReason"))
        .unwrap_or_default();
    let leaked = result_doc.map(non_empty_leaks).unwrap_or_default();
    let elapsed_secs = result_doc
        .and_then(|d| d.get("elapsedSeconds").and_then(Value::as_f64))
        .unwrap_or(0.0);
    let last_progress = result_doc
        .map(|d| val_str(d, "lastProgress"))
        .unwrap_or_default();

    let timing_regression_lines =
        compute_timing_regression_lines(result_doc, &state_dir, elapsed_secs);
    let incident_reason = result_doc
        .map(get_incident_reason_from_doc)
        .unwrap_or_default();
    let incident_key = if !incident_reason.is_empty()
        && let Some(rd) = result_doc
    {
        get_result_incident_key(rd, result_path)
    } else {
        String::new()
    };
    let rep_accounted = rep.is_some_and(|(_, r)| {
        test_run_negative_accounted(r, &runs, &clean_hist, &ledger, &repo_state)
    });

    if result_doc.is_none()
        && !observed_current
        && active_pid == 0
        && abandoned_runs.is_empty()
        && ledger.pending_notes.is_empty()
        && malformed_evidence.is_empty()
    {
        let env = OutputEnv {
            input,
            event_name,
            client,
            deep_debug_active,
            advisory_only,
            expired_now: &expired_now,
            config: &cfg,
        };
        if deep_debug_active
            && dd_gate_should_report(&dd_gate_path, &format!("noevidence|{state_fp}"), session_id)
        {
            return receipt.finish(write_finding(
                &env,
                FindingMeta {
                    blocking: true,
                    completed_failure: false,
                    active_pid,
                    config_warnings: &warnings,
                    ledger_write_failed: &ledger.write_failed,
                },
                &leaked,
                &[
                    "::deep-debug: no current guarded run/result.".to_owned(),
                    "Run \"Numera Hook Maker\" run-tests-guarded; bounded argv, fresh scope proof."
                        .to_owned(),
                ],
            ));
        }
        return receipt.finish(silent_tail(
            &env,
            &mut ledger,
            &mut warnings,
            &[],
            cwd,
            session_id,
            &project_key,
        ));
    }

    let cleanup_installed = [
        Path::new(cwd).join(".claude/hooks/Hook-Maker/Test-Temp-Cleanup"),
        Path::new(cwd).join(".claude/hooks/Numera Hook Maker/Test-Temp-Cleanup"),
        Path::new(cwd).join(".codex/hooks/Hook-Maker/Test-Temp-Cleanup"),
        Path::new(cwd).join(".codex/hooks/Numera Hook Maker/Test-Temp-Cleanup"),
    ]
    .iter()
    .any(|p| p.is_dir());
    if cleanup_installed && coordination_wait_secs > 0 {
        let deadline = Instant::now() + StdDuration::from_secs(coordination_wait_secs as u64);
        let mut current = false;
        loop {
            if let Ok(cdoc) = read_json_file(cleanup_path.to_string_lossy().into_owned())
                && val_str(&cdoc, "fingerprint") == *state_fp
            {
                current = true;
                break;
            }
            if Instant::now() >= deadline {
                break;
            }
            std::thread::sleep(StdDuration::from_millis(100));
        }
        if !current && ledger.deferred_fingerprint != *state_fp {
            ledger.deferred_fingerprint = state_fp.clone();
            let _ = ledger.save_with_lock(false, |_| Ok(()));
            return receipt.finish(silent_output(event_name, client));
        }
    }

    let env = OutputEnv {
        input,
        event_name,
        client,
        deep_debug_active,
        advisory_only,
        expired_now: &expired_now,
        config: &cfg,
    };

    if active_pid > 0 {
        let _ = ledger.save_with_lock(false, |_| Ok(()));
        return receipt.finish(write_finding(
            &env,
            FindingMeta {
                blocking: true,
                completed_failure: false,
                active_pid,
                config_warnings: &warnings,
                ledger_write_failed: &ledger.write_failed,
            },
            &leaked,
            &[
                format!("STILL ACTIVE owner {active_pid}; UNKNOWN."),
                "Wait until ALL checks finish. Keep an authorized local run owned and wait silently; no mid-run edits/piecemeal fixes, then batch-fix all failures once. Hosted CI uses a separate jq/gh --jq waiter. No pre-exit result.".to_owned(),
            ],
        ));
    }

    if let Some((ak, run_id, detail, ab_path)) = abandoned_runs.first() {
        let rsn = format!(
            "a guarded test run ({}) died without recording how it ended",
            if run_id.is_empty() {
                "no recorded run id".to_owned()
            } else {
                format!("runId={run_id}")
            }
        );
        let org = ledger.new_note_origin("ownerless", ab_path);
        ledger.register_pending_note(ak, &rsn, org);
        let _ = ledger.save_with_lock(false, |_| Ok(()));
        let multi = if abandoned_runs.len() > 1 {
            format!("{} runs; first shown. ", abandoned_runs.len())
        } else {
            String::new()
        };
        let what = if run_id.is_empty() {
            "marker".to_owned()
        } else {
            format!("runId={run_id}")
        };
        return receipt.finish(write_finding(
            &env,
            FindingMeta { blocking: true, completed_failure: false, active_pid, config_warnings: &warnings, ledger_write_failed: &ledger.write_failed },
            &leaked,
            &[
                format!("OWNERLESS/DIED. {multi}{detail}; no result for {what}."),
                "UNKNOWN AND UNRECOVERABLE; later run!=original pass.".to_owned(),
                "Rerun \"Numera Hook Maker\" run-tests-guarded; note cause: .ai/{BUGS,TESTING_NOTES,COMMANDS,LESSON}.md.".to_owned(),
                format!("Tag `Test incident: {ak}`."),
                format!("Review {ab_path}"),
            ],
        ));
    }

    if !incident_key.is_empty()
        && let Some(rd) = result_doc
        && !ledger.test_result_incident_resolved(rd, result_path)
        && result_run_matches
        && !rep_accounted
    {
        let org = ledger.new_note_origin("result", result_path);
        ledger.register_pending_note(&incident_key, &incident_reason, org);
        let _ = ledger.save_with_lock(false, |_| Ok(()));
        let mut lines = vec![format!("{incident_reason}.")];
        if elapsed_secs > 0.0 {
            lines.push(format!("Elapsed: {elapsed_secs}s."));
        }
        if !last_progress.is_empty() {
            lines.push(format!("Last progress: {last_progress}"));
        }
        if !leaked.is_empty() {
            lines.push(format!(
                "Verify/reap PIDs {} (Get-Process -Id <id>); rerun overall=ok, leakedProcessIds=[].",
                leaked.join(", ")
            ));
        } else {
            let tr = if terminate_reason.is_empty() {
                "termination"
            } else {
                &terminate_reason
            };
            lines.push(format!(
                "Fix {tr} cause, not ceilings. Rerun \"Numera Hook Maker\" run-tests-guarded."
            ));
        }
        lines.push(
            ".ai/{BUGS,TESTING_NOTES,COMMANDS,LESSON}.md: cause/prevention/recovery, not ack."
                .to_owned(),
        );
        lines.push(format!(
            "Tag `Test incident: {incident_key}`; untagged != clear."
        ));
        lines.push(format!(
            "\"Numera Hook Maker\" hook Test-Completion-Check --resolve-incident {incident_key} --recovery-run-id \"<id>\" --project-root \"{cwd}\" --reason \"<>=80B verified repair>\". Prove note+cleanup."
        ));
        lines.push("Proof: one project guarded run only, not broader test success.".to_owned());
        return receipt.finish(write_finding(
            &env,
            FindingMeta {
                blocking: true,
                completed_failure: false,
                active_pid,
                config_warnings: &warnings,
                ledger_write_failed: &ledger.write_failed,
            },
            &leaked,
            &lines,
        ));
    }

    let r_fp = result_doc
        .map(|d| val_str(d, "projectFingerprint"))
        .unwrap_or_default();
    let failed_identity_degraded =
        repo_state.state == "unavailable" || r_fp.trim().is_empty() || r_fp == project_key;
    if let Some(rd) = result_doc
        && overall == "failed"
        && (result_is_current_evidence || failed_identity_degraded)
        && !rep_accounted
    {
        let no_ci_reason = if r_fp.trim().is_empty() || r_fp == project_key {
            "projectFingerprint:unavailableOrLegacy"
        } else if repo_state.state == "unavailable" {
            "repositoryState:unavailable"
        } else {
            "projectFingerprint:currentStateMismatch"
        };
        let allow_ci = repo_state.state == "available" && r_fp == *state_fp;
        let verdict = resolve_failed_run_verdict(
            rd,
            result_path,
            &last_progress,
            cwd,
            allow_ci,
            no_ci_reason,
            &mut ledger,
        );
        let _ = ledger.save_with_lock(false, |_| Ok(()));
        return receipt.finish(write_finding(
            &env,
            FindingMeta {
                blocking: verdict.blocking,
                completed_failure: true,
                active_pid,
                config_warnings: &warnings,
                ledger_write_failed: &ledger.write_failed,
            },
            &leaked,
            &verdict.lines,
        ));
    }

    if let Some(early) = check_unresolved_tail(
        &env,
        &UnresolvedTailCtx {
            active_pid,
            leaked: &leaked,
            malformed_evidence: &malformed_evidence,
            rep,
            rep_accounted,
            result_doc,
            observed_current,
            observed: observed.as_ref(),
            repo_state: &repo_state,
            result_is_current,
            result_is_current_evidence,
            overall: &overall,
            cwd,
            evidence_minutes,
        },
        &mut ledger,
        &warnings,
    ) {
        return receipt.finish(early);
    }

    if result_is_current_evidence && overall == "ok" {
        if !incident_key.is_empty() {
            ledger.add_resolved_incident(&incident_key);
        }
        if always_require_note
            && !ledger
                .pending_notes
                .values()
                .any(|e| ledger.test_note_obligation_actionable(e))
        {
            let ticks = result_time
                .map(|t| t.timestamp_millis() * 10_000 + 621_355_968_000_000_000)
                .unwrap_or(0);
            let run_key = short_hash(&format!("run|{ticks}|{project_key}"));
            let org = ledger.new_note_origin("always", result_path);
            ledger.register_pending_note(&run_key, "always-require-note run completed", org);
        }
    }

    let mut tail_lines = timing_regression_lines;
    if let Some(cov_line) = get_coverage_threshold_advisory(result_doc, cwd) {
        tail_lines.push(cov_line);
    }

    receipt.finish(finish_note_dd_and_tail(
        &env,
        &TailGateCtx {
            cwd,
            session_id,
            project_key: &project_key,
            state_fp,
            overall: &overall,
            result_is_current_evidence,
            active_pid,
            leaked: &leaked,
            timing_regression_lines: &tail_lines,
            dd_gate_path: &dd_gate_path,
        },
        &mut ledger,
        &mut warnings,
    ))
}

/// Returns a concise non-blocking `CI coverage: >85%` advisory when coverage
/// evidence or a workflow threshold is explicitly missing/skipped or `< 85%`.
pub(crate) fn get_coverage_threshold_advisory(
    result_doc: Option<&Value>,
    cwd: &str,
) -> Option<String> {
    if let Some(doc) = result_doc {
        for key in ["coverage", "coveragePercent", "coveragePct", "lineCoverage"] {
            if let Some(v) = doc.get(key) {
                if v.is_null() {
                    return Some(format!(
                        "CI coverage: >85% required on code repos ({key} missing in test result)."
                    ));
                }
                if let Some(pct) = v.as_f64()
                    && pct < 85.0
                {
                    return Some(format!(
                        "CI coverage: {pct:.1}% < 85% ({key}); raise real test coverage above 85%."
                    ));
                }
            }
        }
        if let Some(status) = doc.get("coverageStatus").and_then(Value::as_str)
            && matches!(
                status.trim().to_ascii_lowercase().as_str(),
                "missing" | "skipped" | "unavailable"
            )
        {
            return Some(format!(
                "CI coverage: >85% required on code repos (coverageStatus={status})."
            ));
        }
    }
    let wf_dir = Path::new(cwd).join(".github").join("workflows");
    let re = regex::Regex::new(
        r"(?i)(?:--fail-under(?:-lines)?|--cov-fail-under|fail-under|cov-threshold|coverage[_-]threshold)\s*[=:]\s*(\d{1,3}(?:\.\d+)?)",
    )
    .ok()?;
    for entry in std::fs::read_dir(&wf_dir).ok()?.flatten().take(20) {
        let p = entry.path();
        if !p.is_file()
            || !p
                .extension()
                .and_then(|x| x.to_str())
                .is_some_and(|x| x.eq_ignore_ascii_case("yml") || x.eq_ignore_ascii_case("yaml"))
            || std::fs::metadata(&p).ok().is_none_or(|m| m.len() > 65_536)
        {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        if let Some(pct) = re
            .captures_iter(&text)
            .filter_map(|c| c.get(1).and_then(|m| m.as_str().parse::<f64>().ok()))
            .find(|&n| n < 85.0)
        {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy())
                .unwrap_or_default();
            return Some(format!(
                "CI coverage: {name} threshold {pct}% < 85% (raise to >85%)."
            ));
        }
    }
    None
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/completion_output.rs"]
mod coverage_completion_output;

#[cfg(test)]
#[path = "../../tests/coverage_cases/completion_recovery.rs"]
mod coverage_completion_recovery;

#[cfg(test)]
#[path = "../../tests/coverage_cases/completion_mod.rs"]
mod coverage_completion_mod;
