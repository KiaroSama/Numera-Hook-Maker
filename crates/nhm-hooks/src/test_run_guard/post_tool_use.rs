//! `PostToolUse` guarded-result correlation, live async owner deferral, and outcome detector
//! (`Test-Run-Guard.ps1` lines 504-656).

use nhm_core::hash::short_hash;
use nhm_core::json_io::field;
use nhm_core::process_tree::get_process_snapshot;
use nhm_protocol::client::{HookOutput, HookResultKind};
use serde_json::Value;

use crate::common::{message_output, silent_output};

use super::GuardRunContext;
use super::HOOK_NAME;
use super::command_analysis::{
    CommandVerdictKind, get_command_fingerprint, test_result_matches_observed,
};
use super::guards::{StateEntry, get_deferring_active_run};
use super::invocation_identity::{get_guarded_binding_finding, get_guarded_invocation_identity};
use super::state_io::{
    get_per_run_state_entries_for_project, get_state_fingerprint_for, test_should_report, val_str,
};

pub(crate) fn handle_post_tool_use(ctx: &GuardRunContext<'_>) -> HookOutput {
    let client = ctx.client;
    let raw_command = ctx.raw_command;
    let tokens = ctx.tokens;
    let project_root = ctx.project_root;
    let project_key = ctx.project_key;
    let state_dir = ctx.state_dir;
    let report_state_path = ctx.report_state_path;
    let config_note = ctx.config_note;
    let verdict = ctx.verdict;

    if verdict.kind == CommandVerdictKind::None {
        if !config_note.is_empty() {
            return message_output(
                "PostToolUse",
                HookResultKind::Advisory,
                HOOK_NAME,
                config_note.trim().to_owned(),
                client,
            );
        }
        return silent_output("PostToolUse", client);
    }

    let state_fp = get_state_fingerprint_for(project_root);
    let mut this_run_id = String::new();
    let mut this_cmd_fp = String::new();
    let mut identity_unresolved = false;

    if verdict.kind == CommandVerdictKind::Guarded {
        let identity = get_guarded_invocation_identity(tokens, Some(raw_command));
        this_run_id = identity.run_id.clone();
        this_cmd_fp = identity.command_fingerprint.clone();
        identity_unresolved = this_cmd_fp.trim().is_empty()
            || get_guarded_binding_finding(&identity, Some(raw_command), project_root, &state_fp)
                .is_some();
    } else if verdict.kind == CommandVerdictKind::Raw
        && let Some(ref cmd) = verdict.command
    {
        this_cmd_fp = get_command_fingerprint(&cmd.file_path, &cmd.arguments);
    }

    let observed_entries = get_per_run_state_entries_for_project(
        state_dir,
        "observed",
        project_key,
        Some(project_root),
    );
    let mut result_entries =
        get_per_run_state_entries_for_project(state_dir, "result", project_key, Some(project_root));
    result_entries.sort_by(|a, b| a.age_minutes.total_cmp(&b.age_minutes));

    let mut observed: Option<Value> = None;
    if !this_run_id.is_empty()
        && let Some(entry) = observed_entries
            .iter()
            .find(|e| val_str(&e.doc, "runId") == this_run_id)
    {
        observed = Some(entry.doc.clone());
    }
    if observed.is_none() && this_run_id.is_empty() && !this_cmd_fp.is_empty() {
        let mut by_cmd: Vec<&StateEntry> = observed_entries
            .iter()
            .filter(|e| {
                if val_str(&e.doc, "commandFingerprint") != this_cmd_fp {
                    return false;
                }
                let mut o_fp = val_str(&e.doc, "projectFingerprint");
                if o_fp.trim().is_empty() {
                    o_fp = val_str(&e.doc, "fingerprint");
                }
                o_fp == state_fp
            })
            .collect();
        by_cmd.sort_by_key(|a| std::cmp::Reverse(val_str(&a.doc, "observedUtc")));
        if let Some(first) = by_cmd.first() {
            observed = Some(first.doc.clone());
        }
    }

    let mut result: Option<Value> = None;
    let mut result_age_minutes = f64::MAX;
    if let Some(ref obs_doc) = observed {
        if let Some(paired) = result_entries
            .iter()
            .find(|e| test_result_matches_observed(Some(&e.doc), Some(obs_doc), &state_fp))
        {
            result = Some(paired.doc.clone());
            result_age_minutes = paired.age_minutes;
        } else if this_run_id.is_empty()
            && !this_cmd_fp.is_empty()
            && let Some(same_cmd) = result_entries
                .iter()
                .find(|e| val_str(&e.doc, "commandFingerprint") == this_cmd_fp)
        {
            result = Some(same_cmd.doc.clone());
            result_age_minutes = same_cmd.age_minutes;
        }
    } else if let Some(newest) = result_entries.iter().find(|entry| {
        !this_run_id.is_empty()
            && val_str(&entry.doc, "runId") == this_run_id
            && !this_cmd_fp.is_empty()
            && val_str(&entry.doc, "commandFingerprint") == this_cmd_fp
            && val_str(&entry.doc, "projectFingerprint") == state_fp
    }) {
        result = Some(newest.doc.clone());
        result_age_minutes = newest.age_minutes;
    } else if let Some(stale_fp_match) = result_entries.iter().find(|entry| {
        !this_run_id.is_empty()
            && val_str(&entry.doc, "runId") == this_run_id
            && !this_cmd_fp.is_empty()
            && val_str(&entry.doc, "commandFingerprint") == this_cmd_fp
    }) {
        result = Some(stale_fp_match.doc.clone());
        result_age_minutes = stale_fp_match.age_minutes;
    }

    let identity_matches = match (&observed, &result) {
        (Some(obs_doc), Some(res_doc)) => {
            test_result_matches_observed(Some(res_doc), Some(obs_doc), &state_fp)
        }
        (Some(_), None) => false,
        (None, Some(res_doc)) => {
            !this_run_id.is_empty()
                && !this_cmd_fp.is_empty()
                && val_str(res_doc, "runId") == this_run_id
                && val_str(res_doc, "commandFingerprint") == this_cmd_fp
                && val_str(res_doc, "projectFingerprint") == state_fp
        }
        (None, None) => false,
    };
    let is_stale =
        identity_unresolved || result.is_none() || !identity_matches || result_age_minutes > 60.0;

    if is_stale && result.is_none() {
        let active_entries = get_per_run_state_entries_for_project(
            state_dir,
            "active",
            project_key,
            Some(project_root),
        );
        if !active_entries.is_empty()
            && let Some(snapshot) = get_process_snapshot(5)
            && let Some(still_running) = get_deferring_active_run(
                &active_entries,
                &this_run_id,
                &this_cmd_fp,
                &state_fp,
                observed.as_ref(),
                &snapshot,
            )
        {
            let owner_pid = val_str(&still_running, "ownerPid");
            let active_run_id = val_str(&still_running, "runId");
            let defer_msg = format!(
                "STILL EXECUTING; verified live owner PID={owner_pid}; receipt pending, no outcome evidence. Await exit/read receipt before outcome claim.{config_note}"
            );
            if test_should_report(
                report_state_path,
                &short_hash(&format!("active|{active_run_id}")),
            ) {
                return message_output(
                    "PostToolUse",
                    HookResultKind::Advisory,
                    HOOK_NAME,
                    defer_msg,
                    client,
                );
            }
            return silent_output("PostToolUse", client);
        }
    }

    if is_stale {
        let reason = if identity_unresolved {
            "argv/exe UNKNOWN".to_owned()
        } else if result.is_none() {
            "guarded receipt absent".to_owned()
        } else if !identity_matches {
            let only_state_changed = result.as_ref().is_some_and(|res_doc| {
                !this_run_id.is_empty()
                    && val_str(res_doc, "runId") == this_run_id
                    && val_str(res_doc, "commandFingerprint") == this_cmd_fp
                    && val_str(res_doc, "projectFingerprint") != state_fp
            });
            if only_state_changed {
                "files changed since test run (stale projectFingerprint)".to_owned()
            } else {
                "receipt run/command/state differs".to_owned()
            }
        } else {
            format!("stale receipt ({}m old)", result_age_minutes.round() as i64)
        };
        let verdict_kind_str = match verdict.kind {
            CommandVerdictKind::None => "none",
            CommandVerdictKind::Guarded => "guarded",
            CommandVerdictKind::Raw => "raw",
        };
        let bucket = if result_age_minutes.is_finite() {
            (result_age_minutes / 10.0).round() as i64
        } else {
            0
        };
        let fp_input =
            format!("stale|{verdict_kind_str}|{identity_unresolved}|{identity_matches}|{bucket}");
        let message = format!(
            "Test-Run-Guard: {reason}. Outcome UNPROVEN, no pass claim. Rerun \"Numera Hook Maker\" run-tests-guarded.{config_note}"
        );
        if test_should_report(report_state_path, &short_hash(&fp_input)) {
            return message_output(
                "PostToolUse",
                HookResultKind::Advisory,
                HOOK_NAME,
                message,
                client,
            );
        }
        return silent_output("PostToolUse", client);
    }

    let Some(res_doc) = result else {
        return silent_output("PostToolUse", client);
    };

    let overall = val_str(&res_doc, "overall");
    let exit_code = field(Some(&res_doc), "exitCode").and_then(Value::as_i64);
    let terminate_reason = val_str(&res_doc, "terminateReason");
    let terminate_detail = val_str(&res_doc, "terminateDetail");
    let last_progress = val_str(&res_doc, "lastProgress");
    let leaked: Vec<String> = field(Some(&res_doc), "leakedProcessIds")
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
        .unwrap_or_default();
    let elapsed = val_str(&res_doc, "elapsedSeconds");
    let peak_memory = field(Some(&res_doc), "peakMemoryMB").and_then(Value::as_f64);
    let peak_tree = field(Some(&res_doc), "peakTreeSize").and_then(Value::as_i64);
    let started_utc = val_str(&res_doc, "startedUtc");

    let mut findings = Vec::new();
    if overall == "terminated" {
        let detail = if terminate_detail.is_empty() {
            "no detail"
        } else {
            &terminate_detail
        };
        let why = if terminate_reason.is_empty() {
            "unknown"
        } else {
            &terminate_reason
        };
        findings.push(format!(
            "TERMINATED after {elapsed}s; reason: {why} ({detail}). termination != test assertion failure."
        ));
        if last_progress.is_empty() {
            findings.push("No progress.".to_owned());
        } else {
            findings.push(format!("Last progress: {last_progress}"));
        }
    } else if let Some(code) = exit_code
        && code != 0
    {
        findings.push(format!("Exit={code}; {elapsed}s; did NOT pass."));
        if !last_progress.is_empty() {
            findings.push(format!("Last output: {last_progress}"));
        }
    }

    if !leaked.is_empty() {
        findings.push(format!(
            "PROCESS LEAK: {} survived. Verify/reap.",
            leaked.join(", ")
        ));
    }

    if findings.is_empty() {
        return silent_output("PostToolUse", client);
    }

    let mut context = Vec::new();
    if let Some(pm) = peak_memory
        && pm > 0.0
    {
        context.push(format!("peak memory {pm}MB"));
    }
    if let Some(pt) = peak_tree
        && pt > 0
    {
        context.push(format!("peak process tree {pt}"));
    }
    let context_line = if context.is_empty() {
        String::new()
    } else {
        format!(" Resource use: {}.", context.join(", "))
    };

    let message = format!(
        "Guard result: {}{context_line}{config_note}",
        findings.join(" ")
    );
    let exit_str = exit_code.map(|c| c.to_string()).unwrap_or_default();
    let fp = short_hash(&format!(
        "{started_utc}|{overall}|{exit_str}|{terminate_reason}|{}",
        leaked.join(",")
    ));
    if !test_should_report(report_state_path, &fp) {
        return silent_output("PostToolUse", client);
    }

    message_output(
        "PostToolUse",
        HookResultKind::Advisory,
        HOOK_NAME,
        message,
        client,
    )
}
