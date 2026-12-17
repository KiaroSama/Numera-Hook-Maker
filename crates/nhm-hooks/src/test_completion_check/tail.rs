//! Trailing note, deep-debug, and silent tail gates for `Test-Completion-Check`.

use std::path::Path;

use nhm_core::git_meta::RepositoryStateEvidence;
use nhm_protocol::client::HookOutput;
use serde_json::Value;

use super::ci_evidence::get_unresolved_observation_lines;
use super::evidence::{RunEntry, val_str};
use super::ledger::{CompletionLedger, MAX_PENDING_NOTES};
use super::output::{
    FindingMeta, OutputEnv, RunClass, dd_gate_should_report, silent_tail, write_finding,
};

pub(super) struct UnresolvedTailCtx<'a> {
    pub active_pid: i64,
    pub leaked: &'a [String],
    pub malformed_evidence: &'a [String],
    pub rep: Option<&'a (RunClass, &'a RunEntry)>,
    pub rep_accounted: bool,
    pub result_doc: Option<&'a Value>,
    pub observed_current: bool,
    pub observed: Option<&'a Value>,
    pub repo_state: &'a RepositoryStateEvidence,
    pub result_is_current: bool,
    pub result_is_current_evidence: bool,
    pub overall: &'a str,
    pub cwd: &'a str,
    pub evidence_minutes: i64,
}

pub(super) fn check_unresolved_tail(
    env: &OutputEnv<'_>,
    ctx: &UnresolvedTailCtx<'_>,
    ledger: &mut CompletionLedger,
    warnings: &[String],
) -> Option<HookOutput> {
    if let Some(first_bad) = ctx.malformed_evidence.first() {
        return Some(write_finding(
            env,
            FindingMeta {
                blocking: true,
                completed_failure: false,
                active_pid: ctx.active_pid,
                config_warnings: warnings,
                ledger_write_failed: &ledger.write_failed,
            },
            ctx.leaked,
            &[
                format!(
                    "Test-Completion-Check: malformed runId/commandFingerprint/observedUtc UNKNOWN; original={first_bad}."
                ),
                "Retain original; --audit-evidence --audit-path <new>; UNKNOWN, no fake SUCCESS."
                    .to_owned(),
            ],
        ));
    }
    if ctx
        .rep
        .is_some_and(|(c, _)| *c == RunClass::UnknownNegative)
        && !ctx.rep_accounted
    {
        return Some(write_finding(
            env,
            FindingMeta {
                blocking: true,
                completed_failure: false,
                active_pid: ctx.active_pid,
                config_warnings: warnings,
                ledger_write_failed: &ledger.write_failed,
            },
            ctx.leaked,
            &[
                format!(
                    "unresolved runId={}; commandFingerprint={}; observedUtc=<no observation>; failedField=overall:unknownOrMalformed.",
                    ctx.result_doc
                        .map(|d| val_str(d, "runId"))
                        .unwrap_or_default(),
                    ctx.result_doc
                        .map(|d| val_str(d, "commandFingerprint"))
                        .unwrap_or_default()
                ),
                "Retain receipt; --audit-evidence --audit-path <new>; UNKNOWN, no fake SUCCESS."
                    .to_owned(),
            ],
        ));
    }
    if ctx.observed_current
        && !(ctx.result_is_current_evidence && ctx.overall == "ok")
        && !ctx.rep_accounted
    {
        let _ = ledger.save_with_lock(false, |_| Ok(()));
        let lines = get_unresolved_observation_lines(
            ctx.observed,
            ctx.result_doc,
            ctx.repo_state,
            ctx.result_is_current,
            ctx.cwd,
            ctx.evidence_minutes,
        );
        return Some(write_finding(
            env,
            FindingMeta {
                blocking: true,
                completed_failure: false,
                active_pid: ctx.active_pid,
                config_warnings: warnings,
                ledger_write_failed: &ledger.write_failed,
            },
            ctx.leaked,
            &lines,
        ));
    }
    None
}

pub(super) struct TailGateCtx<'a> {
    pub cwd: &'a str,
    pub session_id: &'a str,
    pub project_key: &'a str,
    pub state_fp: &'a str,
    pub overall: &'a str,
    pub result_is_current_evidence: bool,
    pub active_pid: i64,
    pub leaked: &'a [String],
    pub timing_regression_lines: &'a [String],
    pub dd_gate_path: &'a Path,
}

pub(super) fn finish_note_dd_and_tail(
    env: &OutputEnv<'_>,
    tg: &TailGateCtx<'_>,
    ledger: &mut CompletionLedger,
    warnings: &mut Vec<String>,
) -> HookOutput {
    let active_pid = tg.active_pid;
    let leaked = tg.leaked;
    if !ledger.pending_notes.is_empty() || ledger.pending_overflow {
        let mut owed: Vec<(String, String, Value)> = Vec::new();
        let keys: Vec<String> = ledger.pending_notes.keys().cloned().collect();
        for k in keys {
            let entry = ledger.pending_notes[&k].clone();
            if !ledger.test_note_obligation_actionable(&entry) {
                continue;
            }
            if ledger.test_pending_note_satisfied(&k) {
                ledger.add_resolved_incident(&k);
            } else {
                owed.push((
                    k,
                    val_str(&entry, "reason"),
                    entry.get("origin").cloned().unwrap_or(Value::Null),
                ));
            }
        }
        if ledger.pending_overflow {
            let _ = ledger.save_with_lock(false, |_| Ok(()));
            return write_finding(
                env,
                FindingMeta {
                    blocking: true,
                    completed_failure: false,
                    active_pid,
                    config_warnings: warnings,
                    ledger_write_failed: &ledger.write_failed,
                },
                leaked,
                &[
                    format!("note ledger FULL ({MAX_PENDING_NOTES} unresolved)."),
                    "Retain receipt; correlate/resolve notes first, no invented lesson.".to_owned(),
                ],
            );
        }
        if !owed.is_empty() {
            let _ = ledger.save_with_lock(false, |_| Ok(()));
            let mut lines = vec![
                format!(
                    ".ai/ note owed: {} ({}, max 5 shown).",
                    owed[0].1,
                    owed.len()
                ),
                ".ai/{BUGS,TESTING_NOTES,COMMANDS,LESSON}.md: cause/prevention/recovery."
                    .to_owned(),
                format!("Tag `Test incident: {}` + substantive note.", owed[0].0),
                "done/n/a/fixed or tag alone != added lesson.".to_owned(),
            ];
            for (ok_key, ok_rsn, org) in owed.iter().take(5) {
                lines.push(format!(
                    "Incident {ok_key}: {ok_rsn}. Origin: run={}, command={}, outcome={}, receipt={}, SHA256={}",
                    val_str(org, "runId"),
                    val_str(org, "commandFingerprint"),
                    val_str(org, "overall"),
                    val_str(org, "receiptPath"),
                    val_str(org, "receiptSha256")
                ));
            }
            return write_finding(
                env,
                FindingMeta {
                    blocking: true,
                    completed_failure: false,
                    active_pid,
                    config_warnings: warnings,
                    ledger_write_failed: &ledger.write_failed,
                },
                leaked,
                &lines,
            );
        }
    }

    let _ = ledger.save_with_lock(false, |_| Ok(()));
    if env.deep_debug_active {
        if tg.result_is_current_evidence && tg.overall == "ok" {
            if dd_gate_should_report(
                tg.dd_gate_path,
                &format!("complete|{}", tg.state_fp),
                tg.session_id,
            ) {
                let mut dd = vec![
                    "Scope: fresh clean current observations; no active/leak/owed note/unresolved timeout/kill.".to_owned(),
                    String::new(),
                    String::new(),
                    "# **DEEP DEBUG: COMPLETE**".to_owned(),
                    String::new(),
                    String::new(),
                    "Before full closure: WORKFLOWS.md Deep Debug FULL; other gates unverified here, done!=proof.".to_owned(),
                ];
                if !tg.timing_regression_lines.is_empty() {
                    dd.push(String::new());
                    dd.extend(tg.timing_regression_lines.iter().cloned());
                }
                return write_finding(
                    env,
                    FindingMeta {
                        blocking: false,
                        completed_failure: false,
                        active_pid,
                        config_warnings: warnings,
                        ledger_write_failed: &ledger.write_failed,
                    },
                    leaked,
                    &dd,
                );
            }
        } else if dd_gate_should_report(
            tg.dd_gate_path,
            &format!("staleorunproven|{}", tg.state_fp),
            tg.session_id,
        ) {
            return write_finding(
                env,
                FindingMeta {
                    blocking: true,
                    completed_failure: false,
                    active_pid,
                    config_warnings: warnings,
                    ledger_write_failed: &ledger.write_failed,
                },
                leaked,
                &[
                    "::deep-debug STALE/nonclean/noncurrent evidence.".to_owned(),
                    "Rerun \"Numera Hook Maker\" run-tests-guarded.".to_owned(),
                ],
            );
        }
    }

    silent_tail(
        env,
        ledger,
        warnings,
        tg.timing_regression_lines,
        tg.cwd,
        tg.session_id,
        tg.project_key,
    )
}
