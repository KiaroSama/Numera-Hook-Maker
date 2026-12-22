//! Port of `hooks/Ci-Status-Check/` (`Ci-Status-Check.ps1` + 25 helper files)
//! with V106 `111.md` fixes applied.

pub mod api;
pub mod blocker;
mod capture;
pub mod cli;
pub mod closure;
pub mod docs_carryover;
pub mod gitleaks_aux;
pub mod literal;
pub mod paths_filter;
pub mod private_infra;
pub mod reviewed;
pub mod runner_alive;
pub mod wait_state;
pub mod workload;
pub mod workload_eval;

#[cfg(test)]
#[path = "../../tests/coverage_cases/ci_status.rs"]
mod coverage_tests;
#[cfg(test)]
mod tests;

use std::fs;
use std::path::{Path, PathBuf};

use nhm_core::clock::Utc;
use nhm_core::hash::short_hash;
use nhm_core::paths::normalize_path;
use nhm_protocol::ci_provenance::convert_to_ci_utc_time;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use nhm_protocol::delivery::{get_delivery_identity, invoke_delivery_claim};

use crate::common::{
    GateReceiptGuard, hookmaker_state_dir, message_output, read_hook_env_for, silent_output,
    test_stop_stand_down,
};

use api::{
    CiRuntimeCtx, CiSettings, dotnet_to_lower_invariant, get_pushed_head_info_with_deadline,
};
use blocker::{
    CiBlockContext, EmptyRunsTarget, ExternalBlockerTarget, ExternalRecheckOutcome,
    ExternalRecheckTarget, HOOK_NAME, block_with_terminal, emit_ci_block,
    emit_external_blocker_context, handle_empty_runs_branch, recheck_external_blocker,
    with_terminal_runner,
};
use gitleaks_aux::get_gitleaks_workflow_skip_defects;
use private_infra::{emit_ci_visibility_reminder, get_ci_visibility_reminder};
use runner_alive::{get_ci_runner_retirement_advice, invoke_runner_left_running_gate};
use wait_state::{
    PendingWatchTarget, WaitAction, WaitTerminalTarget, build_pending_watch_block,
    format_ci_wait_report, get_ci_wait_path, save_ci_state, try_resolve_wait_terminal,
    update_ci_wait_receipt,
};
use workload::get_ci_run_snapshot;
use workload_eval::CiRunSnapshot;

/// Resolves the runtime `_ci-policy.json` path beside the hook when present.
pub fn resolve_runtime_policy_path() -> PathBuf {
    if let Ok(root) = std::env::var("HOOKMAKER_ROOT")
        && !root.trim().is_empty()
    {
        return PathBuf::from(root)
            .join("hooks")
            .join(HOOK_NAME)
            .join("_ci-policy.json");
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(dir) = exe.parent()
    {
        let cand = dir.join("hooks").join(HOOK_NAME).join("_ci-policy.json");
        if cand.is_file() {
            return cand;
        }
        if let Some(parent) = dir.parent() {
            return parent.join("hooks").join(HOOK_NAME).join("_ci-policy.json");
        }
    }
    PathBuf::from("hooks")
        .join(HOOK_NAME)
        .join("_ci-policy.json")
}

/// Entrypoint for `Ci-Status-Check` Stop / SubagentStop gate.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    execute_with_policy(input, client, None)
}

pub fn execute_with_policy(
    input: &HookInput,
    client: Option<ClientId>,
    policy: Option<PathBuf>,
) -> HookOutput {
    let receipt = GateReceiptGuard::start(input, HOOK_NAME);
    let event_name = if input.event_name_str().trim().is_empty() {
        "Stop"
    } else {
        input.event_name_str().trim()
    };
    if !matches!(event_name, "Stop" | "SubagentStop") || test_stop_stand_down(input, HOOK_NAME) {
        return receipt.finish(silent_output(event_name, client));
    }
    let cwd_raw = input.cwd_str().trim();
    if cwd_raw.is_empty() || !Path::new(cwd_raw).is_dir() {
        return receipt.finish(silent_output(event_name, client));
    }
    let cwd = normalize_path(cwd_raw);
    let config = read_hook_env_for(HOOK_NAME);
    let settings = CiSettings::from_env(&config);
    let budget = nhm_core::budget::HookDeadline::from_timeout_seconds(
        settings.gh_budget_seconds.min(
            crate::common::runtime_timeout(HOOK_NAME)
                .unwrap_or(60)
                .saturating_sub(5),
        ),
        0,
    );
    let Some(info) = get_pushed_head_info_with_deadline(&cwd, budget) else {
        if budget.is_exhausted() {
            return receipt.finish(message_output(
                event_name,
                HookResultKind::Advisory,
                HOOK_NAME,
                "CI inspection budget exhausted; pushed SHA unverified.".to_owned(),
                client,
            ));
        }
        return receipt.finish(silent_output(event_name, client));
    };
    let repo_slug = info.repo_slug.clone();
    let branch = info.branch.clone();
    let sha = info.sha.clone();
    let sha7 = if sha.len() > 7 { &sha[..7] } else { &sha };

    let Some(state_dir) = hookmaker_state_dir() else {
        return receipt.finish(silent_output(event_name, client));
    };
    let state_key = short_hash(&format!(
        "{}|{}",
        dotnet_to_lower_invariant(&cwd),
        dotnet_to_lower_invariant(&repo_slug)
    ));
    let state_path = state_dir.join(format!("CiStatusCheck-{state_key}.txt"));
    let external_state_path = state_dir.join(format!("CiStatusCheck-External-{state_key}.txt"));
    let notice_path = state_dir.join(format!("CiStatusCheck-Notice-{state_key}.claims.json"));
    let wait_path = get_ci_wait_path(&state_dir, &repo_slug, &sha);
    let runtime_policy_path = policy.unwrap_or_else(resolve_runtime_policy_path);

    let bctx = CiBlockContext {
        wait_path: &wait_path,
        state_path: &state_path,
        cwd: &cwd,
        sha: &sha,
        repo_slug: &repo_slug,
        remote_branch: &info.remote_branch,
        config: &config,
        event_name,
        client,
    };

    let mut ctx = CiRuntimeCtx::new(
        budget.remaining_seconds(),
        &state_dir.to_string_lossy(),
        &cwd,
        &repo_slug,
        input,
    );

    let active_wait = update_ci_wait_receipt(&wait_path, &sha, WaitAction::Observe);
    if !active_wait.ok
        || active_wait
            .receipt
            .as_ref()
            .is_some_and(|r| r.outcome == "pending" && r.owner_pid > 0)
    {
        return receipt.finish(silent_output(event_name, client));
    }
    if active_wait.admitted
        && let Some(ref rec) = active_wait.receipt
    {
        let msg = format_ci_wait_report(&mut ctx, &rec.outcome, &sha, &repo_slug, None);
        return receipt.finish(message_output(
            event_name,
            HookResultKind::Advisory,
            HOOK_NAME,
            msg,
            client,
        ));
    }

    let mut prefetched_snapshot: Option<CiRunSnapshot> = match recheck_external_blocker(
        input,
        &mut ctx,
        &bctx,
        &ExternalRecheckTarget {
            external_state_path: &external_state_path,
            notice_path: &notice_path,
            state_dir: &state_dir,
            settings: &settings,
            branch: &branch,
            runtime_policy_path: &runtime_policy_path,
            sha7,
        },
    ) {
        ExternalRecheckOutcome::Done(out) => return receipt.finish(out),
        ExternalRecheckOutcome::Prefetched(snap) => snap,
    };

    if prefetched_snapshot.is_none()
        && let Ok(raw) = fs::read_to_string(&state_path)
    {
        let st_lines: Vec<&str> = raw.lines().collect();
        if st_lines.len() >= 3 && st_lines[0].trim() == sha {
            let outcome = st_lines[1].trim();
            if outcome == "pending" {
                prefetched_snapshot = get_ci_run_snapshot(
                    &mut ctx,
                    &repo_slug,
                    &sha,
                    &cwd,
                    &branch,
                    &info.remote_branch,
                    &runtime_policy_path,
                );
                if prefetched_snapshot.is_none() {
                    let wt = WaitTerminalTarget {
                        wait_path: &wait_path,
                        state_path: &state_path,
                        cwd: &cwd,
                        sha: &sha,
                        repo_slug: &repo_slug,
                        remote_branch: &info.remote_branch,
                        outcome: "unverified",
                        snapshot: None,
                    };
                    if let Some(out) = try_resolve_wait_terminal(&mut ctx, &wt, event_name, client)
                    {
                        return receipt.finish(out);
                    }
                    let msg = format!(
                        "Source UNVERIFIED: {sha7}. Pending!=running; verify access/workload, UNKNOWN!=green."
                    );
                    return receipt.finish(emit_ci_block(input, &bctx, "pending", "", msg));
                }
            } else if outcome == "failed"
                && !wait_path.exists()
                && let Some(ts) = convert_to_ci_utc_time(st_lines[2].trim())
                && (Utc::now() - ts).as_mins() < settings.failure_cooldown_minutes
            {
                let msg =
                    format!("pushed commit {sha7} failed. Repair/push or note external blocker.");
                return receipt.finish(with_terminal_runner(
                    input,
                    &bctx,
                    emit_ci_block(input, &bctx, "failed", "", msg),
                ));
            }
        }
    }

    let snapshot = match prefetched_snapshot {
        Some(s) => s,
        None => match get_ci_run_snapshot(
            &mut ctx,
            &repo_slug,
            &sha,
            &cwd,
            &branch,
            &info.remote_branch,
            &runtime_policy_path,
        ) {
            Some(s) => s,
            None => {
                let wt = WaitTerminalTarget {
                    wait_path: &wait_path,
                    state_path: &state_path,
                    cwd: &cwd,
                    sha: &sha,
                    repo_slug: &repo_slug,
                    remote_branch: &info.remote_branch,
                    outcome: "unverified",
                    snapshot: None,
                };
                if let Some(out) = try_resolve_wait_terminal(&mut ctx, &wt, event_name, client) {
                    return receipt.finish(out);
                }
                if ctx.budget_exhausted {
                    let msg = format!(
                        "UNVERIFIED {sha7} ({repo_slug}); API budget {}s exhausted, NOT green. Check: gh run list --commit {sha}",
                        settings.gh_budget_seconds
                    );
                    return receipt.finish(message_output(
                        event_name,
                        HookResultKind::Advisory,
                        HOOK_NAME,
                        msg,
                        client,
                    ));
                }
                return receipt.finish(silent_output(event_name, client));
            }
        },
    };

    if !snapshot.approval_runs.is_empty() {
        let _ = save_ci_state(
            &state_path,
            &sha,
            &repo_slug,
            "unproven",
            "",
            Some(&snapshot),
        );
        let wt = WaitTerminalTarget {
            wait_path: &wait_path,
            state_path: &state_path,
            cwd: &cwd,
            sha: &sha,
            repo_slug: &repo_slug,
            remote_branch: &info.remote_branch,
            outcome: "approval-required",
            snapshot: Some(&snapshot),
        };
        if let Some(out) = try_resolve_wait_terminal(&mut ctx, &wt, event_name, client) {
            return receipt.finish(out);
        }
        let msg = format_ci_wait_report(
            &mut ctx,
            "approval-required",
            &sha,
            &repo_slug,
            Some(&snapshot),
        );
        return receipt.finish(message_output(
            event_name,
            HookResultKind::Advisory,
            HOOK_NAME,
            msg,
            client,
        ));
    }

    let pending_target = PendingWatchTarget {
        wait_path: &wait_path,
        sha: &sha,
        repo_slug: &repo_slug,
        config: &config,
        event_name,
        client,
    };

    if !snapshot.pending_runs.is_empty() {
        let _ = save_ci_state(
            &state_path,
            &sha,
            &repo_slug,
            "pending",
            "",
            Some(&snapshot),
        );
        return receipt.finish(build_pending_watch_block(input, &mut ctx, &pending_target));
    }

    let gl_defects = get_gitleaks_workflow_skip_defects(&cwd);
    if !gl_defects.is_empty() {
        return receipt.finish(block_with_terminal(
            input,
            &mut ctx,
            &bctx,
            "failed",
            &format!("Gitleaks workflow defect: {}", gl_defects.join("; ")),
            Some(&snapshot),
        ));
    }

    if snapshot.runs.is_empty()
        && snapshot.failed_runs.is_empty()
        && snapshot.infra_runs.is_empty()
        && snapshot.pending_runs.is_empty()
        && snapshot.billing_runs.is_empty()
    {
        if let Some(out) = handle_empty_runs_branch(
            input,
            &mut ctx,
            &bctx,
            &EmptyRunsTarget {
                branch: &branch,
                tracking_ref: &info.tracking_ref,
                runtime_policy_path: &runtime_policy_path,
                snapshot: &snapshot,
                sha7,
            },
        ) {
            return receipt.finish(out);
        }
        let _ = save_ci_state(
            &state_path,
            &sha,
            &repo_slug,
            "pending",
            "",
            Some(&snapshot),
        );
        return receipt.finish(build_pending_watch_block(input, &mut ctx, &pending_target));
    }

    if !snapshot.workload_reason.is_empty()
        && snapshot.failed_runs.is_empty()
        && snapshot.infra_runs.is_empty()
        && snapshot.billing_runs.is_empty()
    {
        return receipt.finish(block_with_terminal(
            input,
            &mut ctx,
            &bctx,
            "unproven",
            &snapshot.workload_reason,
            Some(&snapshot),
        ));
    }

    if !snapshot.billing_runs.is_empty()
        && snapshot.failed_runs.is_empty()
        && snapshot.infra_runs.is_empty()
    {
        let billing_reason = "GitHub spend block: no jobs; fix settings/rerun.";
        let _ = fs::create_dir_all(&state_dir);
        let now_iso = Utc::now().to_rfc3339();
        let _ = fs::write(
            &external_state_path,
            format!(
                "{sha}\n{repo_slug}\naccount-billing\n{billing_reason}\n{now_iso}\n{}\n{now_iso}\n",
                snapshot.fingerprint
            ),
        );
        let _ = save_ci_state(
            &state_path,
            &sha,
            &repo_slug,
            "unproven",
            "",
            Some(&snapshot),
        );
        let wt = WaitTerminalTarget {
            wait_path: &wait_path,
            state_path: &state_path,
            cwd: &cwd,
            sha: &sha,
            repo_slug: &repo_slug,
            remote_branch: &info.remote_branch,
            outcome: "billing",
            snapshot: Some(&snapshot),
        };
        if let Some(out) = try_resolve_wait_terminal(&mut ctx, &wt, event_name, client) {
            return receipt.finish(with_terminal_runner(input, &bctx, out));
        }
        return receipt.finish(with_terminal_runner(
            input,
            &bctx,
            emit_external_blocker_context(
                input,
                &mut ctx,
                &ExternalBlockerTarget {
                    notice_path: &notice_path,
                    state_dir: &state_dir,
                    classification: "account-billing",
                    attempt: &snapshot.fingerprint,
                    reason: billing_reason,
                    sha7,
                    sha: &sha,
                    repo_slug: &repo_slug,
                    event_name,
                    client,
                },
            ),
        ));
    }

    if !snapshot.failed_runs.is_empty() || !snapshot.infra_runs.is_empty() {
        let mut parts = Vec::new();
        if !snapshot.failed_runs.is_empty() {
            parts.push(format!(
                "FAILED: {}. Wait until ALL jobs finish, collect every failure (gh run view <id> --log-failed), fix all in one batch (repair/validate/push, verify SHA); preserve tests/exits.",
                snapshot.failed_runs.join("; ")
            ));
        }
        if !snapshot.infra_runs.is_empty() {
            parts.push(format!(
                "Abnormal: {}. Classify infra/access/flake; gh run rerun <id> once; -ReportExternalBlocker.",
                snapshot.infra_runs.join("; ")
            ));
        }
        parts.push("Verify final pushed SHA + post-Ponytail commits.".to_owned());
        let reason = format!("Pushed {sha7}/{branch} ({repo_slug}): {}", parts.join(" "));
        return receipt.finish(block_with_terminal(
            input,
            &mut ctx,
            &bctx,
            "failed",
            &reason,
            Some(&snapshot),
        ));
    }

    if !snapshot.all_success {
        let reason = format!("{sha7} workload/jobs/steps/source UNPROVEN; no seeded/duplicate CI.");
        return receipt.finish(block_with_terminal(
            input,
            &mut ctx,
            &bctx,
            "unproven",
            &reason,
            Some(&snapshot),
        ));
    }

    let wt = WaitTerminalTarget {
        wait_path: &wait_path,
        state_path: &state_path,
        cwd: &cwd,
        sha: &sha,
        repo_slug: &repo_slug,
        remote_branch: &info.remote_branch,
        outcome: "success",
        snapshot: Some(&snapshot),
    };
    if let Some(out) = try_resolve_wait_terminal(&mut ctx, &wt, event_name, client) {
        return receipt.finish(with_terminal_runner(input, &bctx, out));
    }
    let _ = save_ci_state(
        &state_path,
        &sha,
        &repo_slug,
        "verified",
        "ci-green",
        Some(&snapshot),
    );

    // V106 fix (`Ci-Status-Check.ps1:684-691`): never skip RunnerLeftRunningGate on PrivateDualProof,
    // and gate PrivateDualProof retirement advice through atomic delivery claims.
    if let Some(runner_block) =
        invoke_runner_left_running_gate(input, &cwd, &sha, &state_dir, &config, event_name, client)
    {
        return receipt.finish(runner_block);
    }

    if snapshot.private_dual_proof {
        let advice = get_ci_runner_retirement_advice(
            &mut ctx,
            &cwd,
            &repo_slug,
            &sha,
            &info.remote_branch,
            snapshot.provenance.as_ref(),
            snapshot.all_success,
        );
        let claim_path = state_dir.join(format!("CiStatusCheck-DualProof-{state_key}.claims.json"));
        let val = input.to_value();
        let identity = get_delivery_identity(&val);
        let claim_ok = invoke_delivery_claim(&claim_path, &identity, &sha, -1, false)
            .ok()
            .is_some_and(|c| c.admitted);
        if claim_ok {
            let mut msg = format!("{}{}", get_ci_visibility_reminder(&sha), advice);
            if let Some(cov_note) = get_ci_coverage_advisory(&cwd, &snapshot) {
                msg.push('\n');
                msg.push_str(&cov_note);
            }
            return receipt.finish(message_output(
                event_name,
                HookResultKind::Advisory,
                HOOK_NAME,
                msg,
                client,
            ));
        }
        return receipt.finish(silent_output(event_name, client));
    }

    if let Some(vis_out) = emit_ci_visibility_reminder(
        input,
        &sha,
        &state_dir.to_string_lossy(),
        event_name,
        client,
    ) {
        return receipt.finish(vis_out);
    }

    if let Some(cov_note) = get_ci_coverage_advisory(&cwd, &snapshot) {
        let cov_claim = state_dir.join(format!("CiStatusCheck-Coverage-{state_key}.claims.json"));
        let val = input.to_value();
        let identity = get_delivery_identity(&val);
        let admitted = invoke_delivery_claim(&cov_claim, &identity, &sha, -1, false)
            .ok()
            .is_some_and(|c| c.admitted);
        if admitted {
            return receipt.finish(message_output(
                event_name,
                HookResultKind::Advisory,
                HOOK_NAME,
                cov_note,
                client,
            ));
        }
    }

    receipt.finish(silent_output(event_name, client))
}

pub(crate) fn below_coverage_threshold(text: &str) -> Option<f64> {
    static THRESHOLD: std::sync::LazyLock<Option<regex::Regex>> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"(?i)(?:--fail-under(?:-lines)?|--cov-fail-under|fail-under|cov-threshold|coverage[_-]threshold)(?:\s*[=:]\s*|[ \t]+)(\d{1,3}(?:\.\d+)?)(?:\b|%)",
        ).ok()
    });
    THRESHOLD
        .as_ref()?
        .captures_iter(text)
        .filter_map(|c| c.get(1)?.as_str().parse::<f64>().ok())
        .find(|&pct| pct <= 85.0)
}

/// Returns a concise non-blocking `CI coverage: >85%` advisory when CI output
/// reports `< 85%` coverage or a code repository's workflows lack/undercut `85%`.
pub(crate) fn get_ci_coverage_advisory(cwd: &str, snapshot: &CiRunSnapshot) -> Option<String> {
    let re_pct =
        regex::Regex::new(r"(?i)\b(?:cov(?:erage)?)\b[^\r\n%]{0,24}?(\d{1,3}(?:\.\d+)?)\s*%")
            .ok()?;
    for item in snapshot.runs.iter().chain(snapshot.auxiliary_runs.iter()) {
        let text = item.to_string();
        if let Some(pct) = re_pct
            .captures_iter(&text)
            .filter_map(|c| c.get(1).and_then(|m| m.as_str().parse::<f64>().ok()))
            .find(|&n| n <= 85.0)
        {
            return Some(format!(
                "CI coverage: {pct}% <= 85% detected in CI output; enforce CI coverage: >85% on code repos."
            ));
        }
    }
    let root = Path::new(cwd);
    let is_code_repo = [
        "Cargo.toml",
        "package.json",
        "pyproject.toml",
        "go.mod",
        "pom.xml",
        "build.gradle",
    ]
    .iter()
    .any(|f| root.join(f).is_file())
        || root.join("src").is_dir();
    if !is_code_repo {
        return None;
    }
    let wf_dir = root.join(".github").join("workflows");
    if !wf_dir.is_dir() {
        return None;
    }
    let re_cov = regex::Regex::new(
        r"(?i)\b(?:llvm-cov|tarpaulin|grcov|pytest-cov|cov-fail-under|coverage|c8|istanbul|jacoco|lcov|coverlet|dotcover)\b|--cov\b|-cover\b",
    )
    .ok()?;
    let mut saw_wf = false;
    let mut saw_cov = false;
    for entry in fs::read_dir(&wf_dir).ok()?.flatten().take(20) {
        let path = entry.path();
        let is_yaml = path
            .extension()
            .and_then(|x| x.to_str())
            .is_some_and(|x| x.eq_ignore_ascii_case("yml") || x.eq_ignore_ascii_case("yaml"));
        if !is_yaml || !path.is_file() || fs::metadata(&path).ok().is_none_or(|m| m.len() > 65_536)
        {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        saw_wf = true;
        if re_cov.is_match(&text) {
            saw_cov = true;
        }
        if let Some(pct) = below_coverage_threshold(&text) {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy())
                .unwrap_or_default();
            return Some(format!(
                "CI coverage: {name} threshold {pct}% <= 85%; enforce CI coverage: >85% on code repos."
            ));
        }
    }
    if saw_wf && !saw_cov {
        return Some(
            "CI coverage: >85% required on code repos; no coverage check found in .github/workflows/*.yml (non-code repos N/A)."
                .to_owned(),
        );
    }
    None
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/ci_wait_local.rs"]
mod ci_wait_local;
#[cfg(test)]
#[path = "../../tests/coverage_cases/ci_mod.rs"]
mod coverage_ci_mod;

#[cfg(test)]
mod fleet_regressions {
    use super::*;
    #[test]
    fn regression_ci165_coverage_threshold() {
        for spelling in [
            "--fail-under-lines 85",
            "--cov-fail-under=84.99",
            "coverage-threshold: 85",
        ] {
            assert!(below_coverage_threshold(spelling).is_some(), "{spelling}");
        }
        for spelling in [
            "coverage: 20%",
            "--fail-under 85.01",
            "--fail-under-lines=90.01",
            "--fail-under",
        ] {
            assert!(below_coverage_threshold(spelling).is_none(), "{spelling}");
        }
    }
}
