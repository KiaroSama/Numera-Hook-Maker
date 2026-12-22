//! Explicit CLI actions for `Ci-Status-Check`:
//! - `--wait-for-ci --expected-sha <sha>` (`Invoke-CiWaitCommand`)
//! - `--report-external-blocker --classification <c> --reason <r>`

use std::fs;
use std::path::Path;

use nhm_core::clock::Utc;
use nhm_core::hash::short_hash;
use nhm_protocol::ci_provenance::convert_to_ci_utc_time;
use nhm_protocol::client::HookInput;

use super::api::{CiRuntimeCtx, dotnet_to_lower_invariant, get_pushed_head_info};
use super::blocker::ALLOWED_CLASSIFICATIONS;
use super::private_infra::get_ci_remote_tip;
use super::runner_alive::get_ci_runner_retirement_advice;
use super::wait_state::{
    WaitAction, format_ci_wait_report, get_ci_wait_outcome, get_ci_wait_path,
    update_ci_wait_receipt,
};
use super::workload::get_ci_run_snapshot;
use super::workload_eval::CiRunSnapshot;

/// Runs the single-owner silent CI wait loop (`--wait-for-ci --expected-sha <sha>`).
pub fn invoke_ci_wait_command(
    project_root: &str,
    expected_sha: &str,
    state_dir: &Path,
    runtime_policy_path: &Path,
) -> Result<String, (i32, String)> {
    let Some(info) = get_pushed_head_info(project_root) else {
        return Err((
            1,
            "Run the CI wait from the repo at its exact pushed SHA.".to_owned(),
        ));
    };
    if info.sha != expected_sha || expected_sha.len() != 40 {
        return Err((
            1,
            "Run the CI wait from the repo at its exact pushed SHA.".to_owned(),
        ));
    }
    let path = get_ci_wait_path(state_dir, &info.repo_slug, expected_sha);
    let pid_u32 = std::process::id();
    let pid = i64::from(pid_u32);
    let started = nhm_core::process_tree::get_process_identity(pid_u32)
        .and_then(|entry| entry.creation_date)
        .ok_or_else(|| {
            (
                1,
                "Wait owner process identity unavailable; CI unverified.".to_owned(),
            )
        })?;
    let lease = update_ci_wait_receipt(
        &path,
        expected_sha,
        WaitAction::Claim {
            owner_pid: pid,
            owner_started: started,
        },
    );
    if !lease.ok {
        return Err((1, "Wait receipt unavailable; CI unverified.".to_owned()));
    }
    if !lease.admitted {
        return Err((3, String::new()));
    }
    let mut outcome = lease
        .receipt
        .as_ref()
        .map(|r| r.outcome.clone())
        .unwrap_or_else(|| "unverified".to_owned());
    let mut last_snapshot: Option<CiRunSnapshot> = None;
    let mut terminal_claimed = outcome != "pending";
    let dummy_input = HookInput::default();
    let mut ctx = CiRuntimeCtx::new(
        40,
        &state_dir.to_string_lossy(),
        project_root,
        &info.repo_slug,
        &dummy_input,
    );

    if outcome == "pending"
        && let Some(due) = lease
            .receipt
            .as_ref()
            .and_then(|r| convert_to_ci_utc_time(&r.deadline_utc))
    {
        loop {
            let hb = update_ci_wait_receipt(
                &path,
                expected_sha,
                WaitAction::Heartbeat {
                    owner_pid: pid,
                    owner_started: started,
                },
            );
            if !hb.ok {
                return Err((1, "Wait receipt unavailable; CI unverified.".to_owned()));
            }
            if !hb.admitted {
                return Err((3, String::new()));
            }
            if let Some(ref r) = hb.receipt
                && r.outcome != "pending"
            {
                outcome = r.outcome.clone();
                terminal_claimed = true;
                break;
            }
            let secs = (due - Utc::now()).as_secs().min(40);
            if secs < 5 {
                outcome = "deadline".to_owned();
                break;
            }
            ctx = CiRuntimeCtx::new(
                secs as u64,
                &state_dir.to_string_lossy(),
                project_root,
                &info.repo_slug,
                &dummy_input,
            );
            let tip = get_ci_remote_tip(&mut ctx, &info.repo_slug, &info.remote_branch, true);
            if tip.is_empty() {
                outcome = "unverified".to_owned();
            } else if tip != expected_sha {
                outcome = "tip-moved".to_owned();
            } else {
                last_snapshot = get_ci_run_snapshot(
                    &mut ctx,
                    &info.repo_slug,
                    expected_sha,
                    project_root,
                    &info.branch,
                    &info.remote_branch,
                    runtime_policy_path,
                );
                outcome = get_ci_wait_outcome(last_snapshot.as_ref(), false).to_owned();
                if outcome == "success" {
                    let tip2 =
                        get_ci_remote_tip(&mut ctx, &info.repo_slug, &info.remote_branch, true);
                    if tip2.is_empty() {
                        outcome = "unverified".to_owned();
                    } else if tip2 != expected_sha {
                        outcome = "tip-moved".to_owned();
                    }
                }
            }
            if outcome == "pending" {
                let sleep_ms = (due - Utc::now()).as_millis().clamp(1, 30_000) as u64;
                std::thread::sleep(std::time::Duration::from_millis(sleep_ms));
            } else {
                break;
            }
        }
        if !terminal_claimed {
            let closed = update_ci_wait_receipt(
                &path,
                expected_sha,
                WaitAction::Close {
                    owner_pid: pid,
                    owner_started: Some(started),
                    outcome: &outcome,
                },
            );
            if !closed.ok {
                return Err((1, "Wait receipt unavailable; CI unverified.".to_owned()));
            }
            if !closed.admitted {
                return Err((3, String::new()));
            }
            if let Some(r) = closed.receipt {
                outcome = r.outcome;
            }
        }
    }

    let mut msg = format_ci_wait_report(
        &mut ctx,
        &outcome,
        expected_sha,
        &info.repo_slug,
        last_snapshot.as_ref(),
    );
    if outcome == "success"
        && let Some(ref snap) = last_snapshot
        && snap.private_dual_proof
    {
        msg.push_str(&get_ci_runner_retirement_advice(
            &mut ctx,
            project_root,
            &info.repo_slug,
            expected_sha,
            &info.remote_branch,
            snap.provenance.as_ref(),
            snap.all_success,
        ));
    }
    if matches!(outcome.as_str(), "success" | "failed" | "billing") {
        let runner = super::runner_alive::get_runner_left_running_text(project_root);
        if !runner.is_empty() {
            msg.push(' ');
            msg.push_str(&runner);
            return Err((1, msg));
        }
    }
    if outcome == "success" {
        Ok(msg)
    } else {
        Err((1, msg))
    }
}

/// Validates `--report-external-blocker` inputs before touching git or GitHub API.
pub fn validate_external_blocker_args(
    classification: &str,
    reason: &str,
) -> Result<String, String> {
    let cls = classification.trim();
    if cls.is_empty() || !ALLOWED_CLASSIFICATIONS.contains(&cls) {
        return Err(format!(
            "-Classification={}; code/test failure ineligible.",
            ALLOWED_CLASSIFICATIONS.join("|")
        ));
    }
    let reason_line = reason.replace("\r\n", " ").replace(['\r', '\n'], " ");
    let effective = reason_line.trim().to_owned();
    let min_len = if cls == "other-external" { 30 } else { 10 };
    if effective.len() < min_len {
        let extra = if cls == "other-external" {
            " (other-external needs stronger proof)"
        } else {
            ""
        };
        return Err(format!("reason>={min_len} evidence chars{extra}."));
    }
    Ok(effective)
}

/// Records a CI-verified external blocker for the current pushed HEAD.
pub fn report_external_blocker(
    project_root: &str,
    classification: &str,
    reason: &str,
    state_dir: &Path,
    runtime_policy_path: &Path,
) -> Result<String, String> {
    let classification = classification.trim();
    let reason_line = validate_external_blocker_args(classification, reason)?;
    let Some(info) = get_pushed_head_info(project_root) else {
        return Err(format!("pushed HEAD UNKNOWN ({project_root}); push first."));
    };
    let dummy_input = HookInput::default();
    let mut ctx = CiRuntimeCtx::new(
        40,
        &state_dir.to_string_lossy(),
        project_root,
        &info.repo_slug,
        &dummy_input,
    );
    let Some(snapshot) = get_ci_run_snapshot(
        &mut ctx,
        &info.repo_slug,
        &info.sha,
        project_root,
        &info.branch,
        &info.remote_branch,
        runtime_policy_path,
    ) else {
        return Err("gh/auth/API UNKNOWN.".to_owned());
    };
    if snapshot.all_success {
        return Err("exact SHA green, exception unnecessary.".to_owned());
    }
    if !snapshot.failed_runs.is_empty() {
        return Err(format!(
            "COMPLETED failure ({}).",
            snapshot.failed_runs.join("; ")
        ));
    }
    if snapshot.runs.is_empty() || snapshot.fingerprint.is_empty() || !snapshot.checks_complete {
        return Err("Complete exact-SHA run and check evidence required.".to_owned());
    }
    let supported = match classification {
        "account-billing" => {
            !snapshot.billing_runs.is_empty()
                && snapshot.infra_runs.is_empty()
                && snapshot.pending_runs.is_empty()
        }
        "manual-approval-required" => {
            !snapshot.approval_runs.is_empty()
                && snapshot.infra_runs.is_empty()
                && snapshot.billing_runs.is_empty()
        }
        "other-external" => {
            !snapshot.infra_runs.is_empty()
                && snapshot
                    .infra_runs
                    .iter()
                    .all(|run| run.ends_with("[cancelled]"))
                && snapshot.billing_runs.is_empty()
                && snapshot.pending_runs.is_empty()
        }
        _ => false,
    };
    if !supported {
        return Err("Exact-SHA evidence for this external classification required.".to_owned());
    }
    let state_key = short_hash(&format!(
        "{}|{}",
        dotnet_to_lower_invariant(project_root),
        dotnet_to_lower_invariant(&info.repo_slug)
    ));
    let ext_path = state_dir.join(format!("CiStatusCheck-External-{state_key}.txt"));
    let _ = fs::create_dir_all(state_dir);
    let now_iso = Utc::now().to_rfc3339();
    let body = format!(
        "{}\n{}\n{classification}\n{reason_line}\n{now_iso}\n{}\n{now_iso}\n",
        info.sha, info.repo_slug, snapshot.fingerprint
    );
    if !super::wait_state::write_ci_state_atomic(
        &ext_path,
        &body.lines().map(str::to_owned).collect::<Vec<_>>(),
    ) {
        return Err("Failed to record external blocker state.".to_owned());
    }
    let sha7 = if info.sha.len() > 7 {
        &info.sha[..7]
    } else {
        &info.sha
    };
    Ok(format!(
        "EXTERNAL CI blocker: {}@{sha7} [{classification}]: {reason_line}. NOT verified/green.",
        info.repo_slug
    ))
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/ci_cli.rs"]
mod coverage_ci_cli;
