use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use nhm_core::clock::{Duration, Utc};
use nhm_core::hash::short_hash;
use nhm_core::json_io::acquire_file_lock;
use nhm_core::process_tree::test_process_gone;
use nhm_protocol::ci_provenance::{convert_to_ci_utc_time, read_ci_carryover, read_ci_provenance};
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

use crate::common::{
    StopTarget, message_output, resolve_hook_finding_kind, silent_output, stop_block_output,
};

use super::api::{CiRuntimeCtx, dotnet_to_lower_invariant};
use super::private_infra::{get_ci_cloud_recovery, get_ci_visibility_reminder};
use super::runner_alive::get_ci_runner_retirement_advice;
use super::workload_eval::CiRunSnapshot;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WaitReceipt {
    pub schema: i64,
    pub sha: String,
    pub first_utc: String,
    pub deadline_utc: String,
    pub outcome: String,
    pub owner_pid: i64,
    pub owner_started_utc: String,
    pub heartbeat_utc: String,
    pub continued: bool,
    pub reporter: String,
}

pub struct WaitReceiptUpdate {
    pub ok: bool,
    pub admitted: bool,
    pub receipt: Option<WaitReceipt>,
}

pub enum WaitAction<'a> {
    Observe,
    Continue {
        no_continuation: bool,
    },
    Claim {
        owner_pid: i64,
        owner_started: Utc,
    },
    Heartbeat {
        owner_pid: i64,
        owner_started: Utc,
    },
    Close {
        owner_pid: i64,
        owner_started: Option<Utc>,
        outcome: &'a str,
    },
}

pub fn get_ci_wait_path(state_dir: &Path, repo_slug: &str, sha: &str) -> PathBuf {
    let key = short_hash(&format!("{}|{sha}", dotnet_to_lower_invariant(repo_slug)));
    state_dir.join(format!("CiStatusCheck-Wait-{key}.json"))
}

pub fn test_ci_wait_owner(receipt: &WaitReceipt) -> bool {
    if receipt.owner_pid <= 0 {
        return false;
    }
    let Some(expected) = convert_to_ci_utc_time(&receipt.owner_started_utc) else {
        return false;
    };
    !test_process_gone(receipt.owner_pid, Some(expected))
}

pub fn update_ci_wait_receipt(path: &Path, sha: &str, action: WaitAction<'_>) -> WaitReceiptUpdate {
    let fail = WaitReceiptUpdate {
        ok: false,
        admitted: false,
        receipt: None,
    };
    let now_utc = Utc::now();
    let observe_only = matches!(
        action,
        WaitAction::Observe | WaitAction::Heartbeat { .. } | WaitAction::Close { .. }
    );
    if !path.exists() && observe_only {
        return WaitReceiptUpdate {
            ok: true,
            admitted: false,
            receipt: None,
        };
    }
    if let Some(parent) = path.parent()
        && fs::create_dir_all(parent).is_err()
    {
        return fail;
    }
    let Ok(_lock) = acquire_file_lock(path, 500) else {
        return fail;
    };
    let exists = path.exists();
    if !exists && observe_only {
        return WaitReceiptUpdate {
            ok: true,
            admitted: false,
            receipt: None,
        };
    }
    let mut receipt = if exists {
        let Ok(meta) = fs::metadata(path) else {
            return fail;
        };
        if meta.len() > 4096 {
            return fail;
        }
        let Ok(raw) = fs::read_to_string(path) else {
            return fail;
        };
        let Ok(r) = serde_json::from_str::<WaitReceipt>(raw.trim_start_matches('\u{feff}')) else {
            return fail;
        };
        if r.sha != sha
            || r.schema != 1
            || r.owner_pid < 0
            || !matches!(
                r.outcome.as_str(),
                "pending"
                    | "success"
                    | "failed"
                    | "approval-required"
                    | "unverified"
                    | "billing"
                    | "tip-moved"
                    | "deadline"
                    | "owner-lost"
            )
        {
            return fail;
        }
        r
    } else {
        WaitReceipt {
            schema: 1,
            sha: sha.to_owned(),
            first_utc: now_utc.to_rfc3339(),
            deadline_utc: (now_utc + Duration::from_mins(30)).to_rfc3339(),
            outcome: "pending".to_owned(),
            owner_pid: 0,
            owner_started_utc: String::new(),
            heartbeat_utc: String::new(),
            continued: false,
            reporter: String::new(),
        }
    };

    let Some(first) = convert_to_ci_utc_time(&receipt.first_utc) else {
        return fail;
    };
    let Some(due) = convert_to_ci_utc_time(&receipt.deadline_utc) else {
        return fail;
    };
    if due != first + Duration::from_mins(30) {
        return fail;
    }

    let mut changed = !exists;
    let mut admitted = false;
    if receipt.outcome == "pending" {
        let mut terminal = String::new();
        if now_utc >= due {
            terminal = "deadline".to_owned();
        } else if receipt.owner_pid > 0 {
            let hb = convert_to_ci_utc_time(&receipt.heartbeat_utc);
            if hb.is_none_or(|t| t + Duration::from_secs(120) <= now_utc)
                || !test_ci_wait_owner(&receipt)
            {
                terminal = "owner-lost".to_owned();
            }
        }
        if terminal.is_empty() {
            match action {
                WaitAction::Continue { no_continuation } => {
                    if !no_continuation && !receipt.continued && receipt.owner_pid == 0 {
                        receipt.continued = true;
                        admitted = true;
                        changed = true;
                    }
                }
                WaitAction::Claim {
                    owner_pid,
                    owner_started,
                } => {
                    if receipt.owner_pid == 0 {
                        receipt.owner_pid = owner_pid;
                        receipt.owner_started_utc = owner_started.to_rfc3339();
                        receipt.heartbeat_utc = now_utc.to_rfc3339();
                        admitted = true;
                        changed = true;
                    }
                }
                WaitAction::Heartbeat {
                    owner_pid,
                    owner_started,
                } => {
                    let owner_match = receipt.owner_pid == owner_pid
                        && convert_to_ci_utc_time(&receipt.owner_started_utc)
                            == Some(owner_started);
                    if owner_match {
                        receipt.heartbeat_utc = now_utc.to_rfc3339();
                        admitted = true;
                        changed = true;
                    }
                }
                WaitAction::Close {
                    owner_pid,
                    owner_started,
                    outcome,
                } => {
                    let owner_match = owner_started.is_some_and(|os| {
                        receipt.owner_pid == owner_pid
                            && convert_to_ci_utc_time(&receipt.owner_started_utc) == Some(os)
                    });
                    if owner_match || receipt.owner_pid == 0 {
                        terminal = outcome.to_owned();
                    }
                }
                WaitAction::Observe => {}
            }
        }
        if !terminal.is_empty() {
            receipt.outcome = terminal;
            receipt.reporter = Uuid::new_v4().simple().to_string();
            admitted = true;
            changed = true;
        }
    }

    if changed {
        let Ok(serialized) = serde_json::to_string(&receipt) else {
            return fail;
        };
        let tmp = path.with_extension(format!("{}.tmp", Uuid::new_v4().simple()));
        if fs::write(&tmp, serialized.as_bytes()).is_err() {
            let _ = fs::remove_file(&tmp);
            return fail;
        }
        if fs::rename(&tmp, path).is_err() {
            let _ = fs::remove_file(&tmp);
            return fail;
        }
    }
    WaitReceiptUpdate {
        ok: true,
        admitted,
        receipt: Some(receipt),
    }
}

pub fn get_ci_wait_outcome(snapshot: Option<&CiRunSnapshot>, moved_tip: bool) -> &'static str {
    if moved_tip {
        return "tip-moved";
    }
    let Some(s) = snapshot else {
        return "unverified";
    };
    if !s.approval_runs.is_empty() {
        return "approval-required";
    }
    if !s.pending_runs.is_empty() {
        return "pending";
    }
    if s.all_success {
        return "success";
    }
    if !s.failed_runs.is_empty() || !s.infra_runs.is_empty() {
        return "failed";
    }
    if !s.billing_runs.is_empty() {
        return "billing";
    }
    if !s.workload_reason.is_empty() {
        return "unverified";
    }
    if s.runs.is_empty() && s.checks_complete {
        return "pending";
    }
    "unverified"
}

pub fn format_ci_wait_report(
    ctx: &mut CiRuntimeCtx,
    outcome: &str,
    sha: &str,
    repo_slug: &str,
    snapshot: Option<&CiRunSnapshot>,
) -> String {
    let prefix = format!("CI {repo_slug}@{sha}: ");
    match outcome {
        "success" => get_ci_visibility_reminder(sha),
        "failed" => {
            let mut list = Vec::new();
            if let Some(s) = snapshot {
                list.extend(s.failed_runs.iter().cloned());
                list.extend(s.infra_runs.iter().cloned());
            }
            format!(
                "{prefix}FAILED: {}. Batch-fix all failures.",
                list.join("; ")
            )
        }
        "approval-required" => {
            let list = snapshot
                .map(|s| s.approval_runs.join("; "))
                .unwrap_or_default();
            format!("{prefix}workflow approval required ({list}). Ask the operator.")
        }
        "billing" => {
            let rec = get_ci_cloud_recovery(ctx, repo_slug);
            format!("{prefix}BLOCKED: GitHub billing stopped CI. {rec}")
        }
        "tip-moved" => format!("{prefix}UNVERIFIED: remote tip moved. Verify new SHA."),
        "deadline" => {
            let rec = get_ci_cloud_recovery(ctx, repo_slug);
            format!("{prefix}UNVERIFIED: wait deadline expired. {rec}")
        }
        "owner-lost" => format!("{prefix}UNVERIFIED: watcher lost. Ask the operator."),
        _ => {
            let reason = snapshot.map(|s| s.workload_reason.as_str()).unwrap_or("");
            let rec = get_ci_cloud_recovery(ctx, repo_slug);
            format!("{prefix}UNVERIFIED: {reason} Hosted CI evidence incomplete. {rec}")
        }
    }
}

pub fn write_ci_state_atomic(path: &Path, lines: &[String]) -> bool {
    if lines.len() < 2 {
        return false;
    }
    let Ok(_lock) = acquire_file_lock(path, 1000) else {
        return false;
    };
    if path.is_file()
        && let Ok(raw) = fs::read_to_string(path)
    {
        let old: Vec<String> = raw.lines().map(str::to_owned).collect();
        let prev = read_ci_carryover(&old, "", &lines[0], true);
        let fresh = read_ci_carryover(&old, "", &lines[0], false);
        let incoming = read_ci_carryover(lines, "", &lines[0], false);
        if (lines[1] == "pending" && fresh.is_some())
            || (prev.is_some()
                && incoming.is_some()
                && prev
                    .as_ref()
                    .zip(incoming.as_ref())
                    .is_some_and(|(p, inc)| {
                        inc.repository.eq_ignore_ascii_case(&p.repository)
                            && inc.parent == p.parent
                            && inc.source_fingerprint == p.source_fingerprint
                    }))
        {
            return false;
        }
    }
    if let Some(parent) = path.parent()
        && fs::create_dir_all(parent).is_err()
    {
        return false;
    }
    let tmp = path.with_extension(format!("{}.tmp", Uuid::new_v4().simple()));
    let content = lines.join("\n") + "\n";
    if fs::write(&tmp, content.as_bytes()).is_err() {
        let _ = fs::remove_file(&tmp);
        return false;
    }
    if fs::rename(&tmp, path).is_err() {
        let _ = fs::remove_file(&tmp);
        return false;
    }
    true
}

pub fn save_ci_state(
    state_path: &Path,
    sha: &str,
    repo_slug: &str,
    outcome: &str,
    evidence: &str,
    snapshot: Option<&CiRunSnapshot>,
) -> bool {
    let when = Utc::now().to_rfc3339();
    let mut lines = vec![
        sha.to_owned(),
        outcome.to_owned(),
        when.clone(),
        evidence.to_owned(),
    ];
    if evidence == "ci-green" {
        let Some(snap) = snapshot else {
            return false;
        };
        if !snap.all_success {
            return false;
        }
        let Some(mut proof) = snap.provenance.clone() else {
            return false;
        };
        if let Some(obj) = proof.as_object_mut() {
            obj.insert("observedUtc".to_owned(), Value::String(when));
        }
        let Ok(json_line) = serde_json::to_string(&proof) else {
            return false;
        };
        lines.push(json_line);
        if read_ci_provenance(&lines, repo_slug, sha, None).is_none() {
            return false;
        }
    }
    write_ci_state_atomic(state_path, &lines)
}

pub struct WaitTerminalTarget<'a> {
    pub wait_path: &'a Path,
    pub state_path: &'a Path,
    pub cwd: &'a str,
    pub sha: &'a str,
    pub repo_slug: &'a str,
    pub remote_branch: &'a str,
    pub outcome: &'a str,
    pub snapshot: Option<&'a CiRunSnapshot>,
}

pub fn try_resolve_wait_terminal(
    ctx: &mut CiRuntimeCtx,
    target: &WaitTerminalTarget<'_>,
    event_name: &str,
    client: Option<ClientId>,
) -> Option<HookOutput> {
    let upd = update_ci_wait_receipt(
        target.wait_path,
        target.sha,
        WaitAction::Close {
            owner_pid: 0,
            owner_started: None,
            outcome: target.outcome,
        },
    );
    if !upd.ok {
        return Some(silent_output(event_name, client));
    }
    let rec = upd.receipt?;
    if !upd.admitted
        && rec.outcome != "pending"
        && rec.outcome != target.outcome
        && matches!(
            target.outcome,
            "success" | "failed" | "approval-required" | "billing"
        )
    {
        return None;
    }
    if rec.outcome == "success" && target.outcome == "success" {
        let _ = save_ci_state(
            target.state_path,
            target.sha,
            target.repo_slug,
            "verified",
            "ci-green",
            target.snapshot,
        );
    }
    if upd.admitted {
        let terminal = rec.outcome.as_str();
        let mut msg =
            format_ci_wait_report(ctx, terminal, target.sha, target.repo_slug, target.snapshot);
        if terminal == "success"
            && let Some(snap) = target.snapshot
            && snap.private_dual_proof
        {
            msg.push_str(&get_ci_runner_retirement_advice(
                ctx,
                target.cwd,
                target.repo_slug,
                target.sha,
                target.remote_branch,
                snap.provenance.as_ref(),
                snap.all_success,
            ));
        }
        return Some(message_output(
            event_name,
            HookResultKind::Advisory,
            "Ci-Status-Check",
            msg,
            client,
        ));
    }
    Some(silent_output(event_name, client))
}

pub struct PendingWatchTarget<'a> {
    pub wait_path: &'a Path,
    pub sha: &'a str,
    pub repo_slug: &'a str,
    pub config: &'a HashMap<String, String>,
    pub event_name: &'a str,
    pub client: Option<ClientId>,
}

fn pending_watch_reason(input: &HookInput, target: &PendingWatchTarget<'_>) -> String {
    let binding = input
        .extra
        .get("nhm_ci_record_id")
        .and_then(serde_json::Value::as_str)
        .filter(|id| id.len() == 10 && id.bytes().all(|b| b.is_ascii_hexdigit()))
        .zip(target.client)
        .map(|(id, client)| format!(" --record-id {id} --client {}", client.as_str()))
        .unwrap_or_default();
    let invoke = if cfg!(windows) { "& " } else { "" };
    let program = crate::cross_project_sync::route_state::convert_to_sync_command_argument(
        "Numera Hook Maker",
    );
    format!(
        "From this repo, attach one silent background watcher: {invoke}{program} hook Ci-Status-Check --wait-for-ci --expected-sha {}{binding}. Wait silently (jq and gh --jq); no dispatch or partial fixes.",
        target.sha
    )
}

pub fn build_pending_watch_block(
    input: &HookInput,
    ctx: &mut CiRuntimeCtx,
    target: &PendingWatchTarget<'_>,
) -> HookOutput {
    let can_continue = target.event_name == "Stop"
        && matches!(target.client, Some(ClientId::Claude | ClientId::Codex))
        && resolve_hook_finding_kind("Ci-Status-Check", "ci-status", target.config)
            == HookResultKind::Block;
    let claim = update_ci_wait_receipt(
        target.wait_path,
        target.sha,
        WaitAction::Continue {
            no_continuation: !can_continue,
        },
    );
    if claim.ok
        && claim.admitted
        && let Some(ref rec) = claim.receipt
    {
        if rec.outcome != "pending" {
            let msg = format_ci_wait_report(ctx, &rec.outcome, target.sha, target.repo_slug, None);
            return message_output(
                target.event_name,
                HookResultKind::Advisory,
                "Ci-Status-Check",
                msg,
                target.client,
            );
        } else if target.event_name == "Stop"
            && matches!(target.client, Some(ClientId::Claude | ClientId::Codex))
        {
            let reason = pending_watch_reason(input, target);
            let fp = short_hash(&format!("{}|watch-pending", target.sha));
            return stop_block_output(
                input,
                StopTarget {
                    hook_name: "Ci-Status-Check",
                    event_name: target.event_name,
                    finding_fingerprint: &fp,
                    condition: "ci-status",
                },
                reason,
                target.config,
                target.client,
            );
        }
    }
    if !can_continue
        && claim.ok
        && claim
            .receipt
            .is_some_and(|receipt| receipt.outcome == "pending" && receipt.owner_pid == 0)
    {
        let fingerprint = short_hash(&format!("{}|watch-pending", target.sha));
        let identity = nhm_protocol::delivery::get_delivery_identity(&input.to_value());
        let path = target.wait_path.with_extension("notice.claims.json");
        if nhm_protocol::delivery::invoke_delivery_claim(&path, &identity, &fingerprint, -1, false)
            .is_ok_and(|claim| claim.ok && !claim.admitted)
        {
            return silent_output(target.event_name, target.client);
        }
        return stop_block_output(
            input,
            StopTarget {
                hook_name: "Ci-Status-Check",
                event_name: target.event_name,
                finding_fingerprint: &short_hash(&format!("{}|watch-pending", target.sha)),
                condition: "ci-status",
            },
            pending_watch_reason(input, target),
            target.config,
            target.client,
        );
    }
    silent_output(target.event_name, target.client)
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/ci_wait_state.rs"]
mod coverage_ci_wait_state;
