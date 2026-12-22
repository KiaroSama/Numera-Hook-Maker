//! External blocker context emission and terminal CI block helpers.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use nhm_core::clock::Utc;
use nhm_core::hash::short_hash;
use nhm_core::manual_workflow::get_manual_workflow_state;
use nhm_protocol::ci_provenance::convert_to_ci_utc_time;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};

use crate::common::{StopTarget, message_output, silent_output, stop_block_output};

use super::api::{CiRuntimeCtx, CiSettings, dotnet_to_lower_invariant};
use super::docs_carryover::get_docs_only_carryover;
use super::paths_filter::test_no_workflow_for_changed_paths;
use super::private_infra::get_ci_cloud_recovery;
use super::wait_state::{WaitTerminalTarget, save_ci_state, try_resolve_wait_terminal};
use super::workload::get_ci_run_snapshot;
use super::workload_eval::{CiRunSnapshot, get_ci_workload_expectation};

pub const HOOK_NAME: &str = "Ci-Status-Check";

pub const ALLOWED_CLASSIFICATIONS: &[&str] = &[
    "github-outage",
    "runner-unavailable",
    "permission-failure",
    "external-service-outage",
    "external-secret-unavailable",
    "manual-approval-required",
    "account-billing",
    "other-external",
];

pub struct ExternalBlockerTarget<'a> {
    pub notice_path: &'a Path,
    pub state_dir: &'a Path,
    pub classification: &'a str,
    pub attempt: &'a str,
    pub reason: &'a str,
    pub sha7: &'a str,
    pub sha: &'a str,
    pub repo_slug: &'a str,
    pub event_name: &'a str,
    pub client: Option<ClientId>,
}

pub struct CiBlockContext<'a> {
    pub wait_path: &'a Path,
    pub state_path: &'a Path,
    pub cwd: &'a str,
    pub sha: &'a str,
    pub repo_slug: &'a str,
    pub remote_branch: &'a str,
    pub config: &'a HashMap<String, String>,
    pub event_name: &'a str,
    pub client: Option<ClientId>,
}

pub fn emit_external_blocker_context(
    input: &HookInput,
    ctx: &mut CiRuntimeCtx,
    target: &ExternalBlockerTarget<'_>,
) -> HookOutput {
    let identity = nhm_protocol::delivery::get_delivery_identity(&input.to_value());
    let stamp = short_hash(&format!(
        "{}|{}|{}|{}|{}",
        dotnet_to_lower_invariant(target.repo_slug),
        target.sha,
        target.classification,
        target.attempt,
        target.reason.trim()
    ));
    let _ = fs::create_dir_all(target.state_dir);
    if nhm_protocol::delivery::invoke_delivery_claim(
        target.notice_path,
        &format!("{identity}|{stamp}"),
        &stamp,
        -1,
        false,
    )
    .is_ok_and(|claim| claim.ok && !claim.admitted)
    {
        return silent_output(target.event_name, target.client);
    }
    let recovery = get_ci_cloud_recovery(ctx, target.repo_slug);
    let msg = format!(
        "CI UNVERIFIED; recorded external blocker for {}@{} [{}]: {}. Report blocker, never green. {recovery}",
        target.repo_slug, target.sha7, target.classification, target.reason
    );
    message_output(
        target.event_name,
        HookResultKind::Advisory,
        HOOK_NAME,
        msg,
        target.client,
    )
}

pub fn emit_ci_block(
    input: &HookInput,
    bctx: &CiBlockContext<'_>,
    outcome: &str,
    snapshot_fp: &str,
    reason: String,
) -> HookOutput {
    let mut key = format!("{}|{outcome}", bctx.sha);
    if !snapshot_fp.is_empty() {
        key.push('|');
        key.push_str(snapshot_fp);
    }
    let fp = short_hash(&key);
    stop_block_output(
        input,
        StopTarget {
            hook_name: HOOK_NAME,
            event_name: bctx.event_name,
            finding_fingerprint: &fp,
            condition: if reason.contains("Gitleaks workflow defect")
                || reason.contains("must execute green")
            {
                "required-workflow"
            } else {
                "ci-status"
            },
        },
        reason,
        bctx.config,
        bctx.client,
    )
}

pub fn block_with_terminal(
    input: &HookInput,
    ctx: &mut CiRuntimeCtx,
    bctx: &CiBlockContext<'_>,
    outcome: &str,
    reason: &str,
    snapshot: Option<&CiRunSnapshot>,
) -> HookOutput {
    let _ = save_ci_state(
        bctx.state_path,
        bctx.sha,
        bctx.repo_slug,
        outcome,
        "",
        snapshot,
    );
    let term_outcome = if outcome == "failed" {
        "failed"
    } else {
        "unverified"
    };
    let wt = WaitTerminalTarget {
        wait_path: bctx.wait_path,
        state_path: bctx.state_path,
        cwd: bctx.cwd,
        sha: bctx.sha,
        repo_slug: bctx.repo_slug,
        remote_branch: bctx.remote_branch,
        outcome: term_outcome,
        snapshot,
    };
    let output =
        try_resolve_wait_terminal(ctx, &wt, bctx.event_name, bctx.client).unwrap_or_else(|| {
            let fp = snapshot.map(|s| s.fingerprint.as_str()).unwrap_or("");
            emit_ci_block(input, bctx, outcome, fp, reason.to_owned())
        });
    if snapshot.is_some_and(|s| s.pending_runs.is_empty() && s.approval_runs.is_empty()) {
        return with_terminal_runner(input, bctx, output);
    }
    output
}

pub fn with_terminal_runner(
    input: &HookInput,
    bctx: &CiBlockContext<'_>,
    output: HookOutput,
) -> HookOutput {
    let Some(mut gate) = super::runner_alive::invoke_runner_left_running_gate(
        input,
        bctx.cwd,
        bctx.sha,
        bctx.state_path.parent().unwrap_or(Path::new(".")),
        bctx.config,
        bctx.event_name,
        bctx.client,
    ) else {
        return output;
    };
    let extra = if output.message.is_empty() {
        &output.reason
    } else {
        &output.message
    };
    if !extra.is_empty() {
        gate.message.push(' ');
        gate.message.push_str(extra);
        if gate.kind == HookResultKind::Block {
            gate.reason.clone_from(&gate.message);
        }
    }
    gate.delivery_markers.extend(output.delivery_markers);
    gate
}

pub struct ExternalRecheckTarget<'a> {
    pub external_state_path: &'a Path,
    pub notice_path: &'a Path,
    pub state_dir: &'a Path,
    pub settings: &'a CiSettings,
    pub branch: &'a str,
    pub runtime_policy_path: &'a Path,
    pub sha7: &'a str,
}

pub enum ExternalRecheckOutcome {
    Done(HookOutput),
    Prefetched(Option<CiRunSnapshot>),
}

pub fn recheck_external_blocker(
    input: &HookInput,
    ctx: &mut CiRuntimeCtx,
    bctx: &CiBlockContext<'_>,
    target: &ExternalRecheckTarget<'_>,
) -> ExternalRecheckOutcome {
    if !target.external_state_path.is_file() {
        return ExternalRecheckOutcome::Prefetched(None);
    }
    let Ok(raw) = fs::read_to_string(target.external_state_path) else {
        return ExternalRecheckOutcome::Prefetched(None);
    };
    let lines: Vec<&str> = raw.lines().collect();
    if lines.len() < 7 || lines[0].trim() != bctx.sha || lines[1].trim() != bctx.repo_slug {
        let _ = fs::remove_file(target.external_state_path);
        return ExternalRecheckOutcome::Prefetched(None);
    }
    let (Some(rec_time), Some(last_time)) = (
        convert_to_ci_utc_time(lines[4].trim()),
        convert_to_ci_utc_time(lines[6].trim()),
    ) else {
        let _ = fs::remove_file(target.external_state_path);
        return ExternalRecheckOutcome::Prefetched(None);
    };
    if (Utc::now() - rec_time).as_mins() >= target.settings.external_blocker_ttl_minutes {
        let _ = fs::remove_file(target.external_state_path);
        return ExternalRecheckOutcome::Prefetched(None);
    }
    let ext_class = lines[2].trim();
    let ext_reason = lines[3].trim();
    let ext_rec_raw = lines[4].trim();
    let ext_fp = lines[5].trim();
    let ext_target = ExternalBlockerTarget {
        notice_path: target.notice_path,
        state_dir: target.state_dir,
        classification: ext_class,
        attempt: ext_fp,
        reason: ext_reason,
        sha7: target.sha7,
        sha: bctx.sha,
        repo_slug: bctx.repo_slug,
        event_name: bctx.event_name,
        client: bctx.client,
    };
    if (Utc::now() - last_time).as_mins() < target.settings.external_blocker_recheck_minutes {
        return ExternalRecheckOutcome::Done(emit_external_blocker_context(
            input,
            ctx,
            &ext_target,
        ));
    }
    match get_ci_run_snapshot(
        ctx,
        bctx.repo_slug,
        bctx.sha,
        bctx.cwd,
        target.branch,
        bctx.remote_branch,
        target.runtime_policy_path,
    ) {
        None => {
            let _ = fs::write(
                target.external_state_path,
                format!(
                    "{}\n{}\n{ext_class}\n{ext_reason}\n{ext_rec_raw}\n{ext_fp}\n{}\n",
                    bctx.sha,
                    bctx.repo_slug,
                    Utc::now().to_rfc3339()
                ),
            );
            ExternalRecheckOutcome::Done(emit_external_blocker_context(input, ctx, &ext_target))
        }
        Some(recheck) if recheck.all_success => {
            let _ = fs::remove_file(target.external_state_path);
            ExternalRecheckOutcome::Prefetched(Some(recheck))
        }
        Some(recheck) if recheck.fingerprint == ext_fp => {
            let _ = fs::write(
                target.external_state_path,
                format!(
                    "{}\n{}\n{ext_class}\n{ext_reason}\n{ext_rec_raw}\n{ext_fp}\n{}\n",
                    bctx.sha,
                    bctx.repo_slug,
                    Utc::now().to_rfc3339()
                ),
            );
            ExternalRecheckOutcome::Done(emit_external_blocker_context(input, ctx, &ext_target))
        }
        Some(recheck) => {
            let _ = fs::remove_file(target.external_state_path);
            ExternalRecheckOutcome::Prefetched(Some(recheck))
        }
    }
}

pub struct EmptyRunsTarget<'a> {
    pub branch: &'a str,
    pub tracking_ref: &'a str,
    pub runtime_policy_path: &'a Path,
    pub snapshot: &'a CiRunSnapshot,
    pub sha7: &'a str,
}

pub fn handle_empty_runs_branch(
    input: &HookInput,
    ctx: &mut CiRuntimeCtx,
    bctx: &CiBlockContext<'_>,
    empty: &EmptyRunsTarget<'_>,
) -> Option<HookOutput> {
    let wf_dir = Path::new(bctx.cwd).join(".github").join("workflows");
    let has_workflows = wf_dir.is_dir()
        && fs::read_dir(&wf_dir).ok().is_some_and(|rd| {
            rd.flatten().any(|e| {
                e.path().is_file()
                    && e.path()
                        .extension()
                        .and_then(|x| x.to_str())
                        .is_some_and(|x| x == "yml" || x == "yaml")
            })
        });
    if !has_workflows {
        let _ = save_ci_state(
            bctx.state_path,
            bctx.sha,
            bctx.repo_slug,
            "verified",
            "no-ci",
            None,
        );
        return Some(with_terminal_runner(
            input,
            bctx,
            silent_output(bctx.event_name, bctx.client),
        ));
    }
    let (carry, carry_reason) = get_docs_only_carryover(
        ctx,
        bctx.cwd,
        bctx.sha,
        empty.branch,
        bctx.repo_slug,
        bctx.state_path,
        empty.runtime_policy_path,
    );
    if carry.is_some() {
        let parent = carry.map(|(p, _, _)| p).unwrap_or_default();
        let reason = format!(
            "ancestor-tested={parent}; final SHA={} UNTESTED. Latest-status required: manual batch or blocker; no copied green.",
            bctx.sha
        );
        return Some(emit_ci_block(
            input,
            bctx,
            "pending",
            &empty.snapshot.fingerprint,
            reason,
        ));
    }
    if !carry_reason.is_empty() {
        let reason = format!(
            "docs carryover UNVERIFIED {} ({}): {carry_reason}. No final-SHA proof; no duplicate CI.",
            empty.sha7, bctx.repo_slug
        );
        return Some(block_with_terminal(
            input,
            ctx,
            bctx,
            "pending",
            &reason,
            Some(empty.snapshot),
        ));
    }
    let manual = get_manual_workflow_state(bctx.cwd);
    if manual.security_only {
        let reason = format!(
            "CI CHECK: security-only, no runs: {}. Verify scan; NOT green/missing dispatch.",
            empty.sha7
        );
        return Some(block_with_terminal(
            input,
            ctx,
            bctx,
            "unproven",
            &reason,
            Some(empty.snapshot),
        ));
    }
    if manual.compliant {
        let (exp, w_reason) = get_ci_workload_expectation(
            ctx,
            bctx.cwd,
            bctx.repo_slug,
            bctx.sha,
            empty.branch,
            empty.runtime_policy_path,
        );
        if exp.is_none() && !w_reason.is_empty() {
            return Some(block_with_terminal(
                input,
                ctx,
                bctx,
                "unproven",
                &w_reason,
                Some(empty.snapshot),
            ));
        }
        let reason = format!(
            "final dispatch missing: {}/{} ({}). Push!=run; workflow_call needs workflow_dispatch. Run: gh workflow run <wf> --ref {}; verify SHA; skip bot branches.",
            empty.sha7, empty.branch, bctx.repo_slug, empty.branch
        );
        return Some(block_with_terminal(
            input,
            ctx,
            bctx,
            "pending",
            &reason,
            Some(empty.snapshot),
        ));
    }
    if test_no_workflow_for_changed_paths(ctx, bctx.cwd, empty.branch, empty.tracking_ref, bctx.sha)
    {
        let already_noted = fs::read_to_string(bctx.state_path).ok().is_some_and(|raw| {
            let ls: Vec<&str> = raw.lines().collect();
            ls.len() == 4 && ls[0] == bctx.sha && ls[1] == "verified" && ls[3] == "no-ci-for-ref"
        });
        let _ = save_ci_state(
            bctx.state_path,
            bctx.sha,
            bctx.repo_slug,
            "verified",
            "no-ci-for-ref",
            None,
        );
        if already_noted {
            return Some(with_terminal_runner(
                input,
                bctx,
                silent_output(bctx.event_name, bctx.client),
            ));
        }
        let msg = format!(
            "no workflow is configured to run: {} ({}); push paths exclude changes. NOT green/built/tested.",
            empty.sha7, bctx.repo_slug
        );
        return Some(with_terminal_runner(
            input,
            bctx,
            message_output(
                bctx.event_name,
                HookResultKind::Advisory,
                HOOK_NAME,
                msg,
                bctx.client,
            ),
        ));
    }
    let (exp, w_reason) = get_ci_workload_expectation(
        ctx,
        bctx.cwd,
        bctx.repo_slug,
        bctx.sha,
        empty.branch,
        empty.runtime_policy_path,
    );
    if exp.is_none() && !w_reason.is_empty() {
        return Some(block_with_terminal(
            input,
            ctx,
            bctx,
            "unproven",
            &format!("no runs are registered yet; {w_reason}"),
            Some(empty.snapshot),
        ));
    }
    None
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/ci_blocker.rs"]
mod coverage_ci_blocker;
