//! Port of `hooks/Git-Sync-Check/Git-Sync-Check.ps1`.

pub mod extras;
mod inspect;

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::{Duration as StdDuration, Instant};

use nhm_core::clock::Utc;
use nhm_core::hash::short_hash;
use nhm_core::json_io::{acquire_file_lock, read_json_file};
use nhm_core::paths::normalize_path;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use serde_json::{Value, json};

use crate::common::{
    GateReceiptGuard, StopTarget, hookmaker_state_dir, message_output, read_hook_env_for,
    silent_output, stop_block_output, test_stop_stand_down,
};

use extras::{
    format_branch_disposition_instruction, get_branch_disposition, get_commit_identity_reminder,
    get_commit_identity_report, get_git_workflow_reminder, get_open_pull_request_line, git_cmd,
};
use inspect::{
    MAX_BRANCHES_TO_INSPECT, MAX_SCAN_SECONDS, MAX_WORKTREES_TO_INSPECT, get_local_branch_list,
    get_repo_common_dir, get_worktree_dirty_fingerprint, get_worktree_list,
};

pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let _budget = extras::GitBudget::start();
    if input.hook_event_name.as_deref().map(str::trim) == Some("PreToolUse") {
        let reminder = get_git_workflow_reminder(input);
        if !reminder.is_empty() {
            return message_output(
                "PreToolUse",
                HookResultKind::Context,
                "Git-Sync-Check",
                reminder,
                client,
            );
        }
        return silent_output("PreToolUse", client);
    }

    let receipt = GateReceiptGuard::start(input, "Git-Sync-Check");
    let event_name = input
        .hook_event_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("SessionStart");
    let is_stop = matches!(event_name, "Stop" | "SubagentStop");
    if is_stop && test_stop_stand_down(input, "Git-Sync-Check") {
        return receipt.finish(silent_output(event_name, client));
    }

    let cwd = input.cwd.as_deref().unwrap_or("").trim();
    let session_id = input.session_id.as_deref().unwrap_or("");
    if cwd.is_empty() || !Path::new(cwd).is_dir() {
        return receipt.finish(silent_output(event_name, client));
    }
    let (in_ok, _, in_out) = git_cmd(cwd, &["rev-parse", "--is-inside-work-tree"]);
    if !in_ok || in_out.first().map(|s| s.trim()) != Some("true") {
        if !extras::GitBudget::complete() {
            return receipt.finish(message_output(
                event_name,
                HookResultKind::Advisory,
                "Git-Sync-Check",
                "Git repository inspection incomplete.".to_owned(),
                client,
            ));
        }
        return receipt.finish(silent_output(event_name, client));
    }
    let (rem_ok, _, rem_out) = git_cmd(cwd, &["remote"]);
    if !rem_ok || rem_out.iter().all(|l| l.trim().is_empty()) {
        if event_name == "SessionStart" {
            let msg = get_commit_identity_reminder(&get_commit_identity_report(cwd, ""), "history");
            return receipt.finish(message_output(
                event_name,
                HookResultKind::Context,
                "Git-Sync-Check",
                msg,
                client,
            ));
        }
        return receipt.finish(silent_output(event_name, client));
    }

    let Some(state_dir) = hookmaker_state_dir() else {
        return receipt.finish(silent_output(event_name, client));
    };
    let repo_common_dir = get_repo_common_dir(cwd);
    let physical_cwd = nhm_core::paths::resolve_real_directory_path(cwd);
    let session_key = short_hash(&format!(
        "{repo_common_dir}|{physical_cwd}|{}|{session_id}",
        client.map(|id| id.as_str()).unwrap_or("unknown")
    ));
    let baseline_path = state_dir.join(format!("GitSyncCheck-baseline-{session_key}.json"));

    if event_name == "SessionStart"
        && !session_id.is_empty()
        && let Ok(lock) = acquire_file_lock(&baseline_path, 1000)
    {
        let existing = read_json_file(baseline_path.to_string_lossy().into_owned()).ok();
        let has_current = existing
            .as_ref()
            .and_then(|v| v.get("sessionId").and_then(Value::as_str))
            == Some(session_id);
        if !has_current {
            capture_baseline(cwd, session_id, &lock);
        }
    }

    let mut findings: Vec<String> = Vec::new();
    let cfg = read_hook_env_for("Git-Sync-Check");
    let fetch_interval_min: u64 = cfg
        .get("FETCH_MIN_INTERVAL_MINUTES")
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v <= 1440)
        .unwrap_or(5);
    let fetch_stamp_path = state_dir.join(format!(
        "GitSyncCheck-fetch-{}.txt",
        short_hash(&repo_common_dir.to_lowercase())
    ));
    let mut fetch_due = true;
    let mut fetch_ok = true;
    if fetch_interval_min > 0
        && let Ok(meta) = fs::metadata(&fetch_stamp_path)
        && let Ok(mtime) = meta.modified()
        && let Ok(age) = mtime.elapsed()
        && age < StdDuration::from_secs(fetch_interval_min * 60)
    {
        fetch_due = false;
    }
    if fetch_due {
        let (fok, _, _) = git_cmd(cwd, &["fetch", "--quiet"]);
        fetch_ok = fok;
        if fok {
            let _ = fs::create_dir_all(&state_dir);
            let _ = fs::write(&fetch_stamp_path, Utc::now().to_rfc3339());
        } else {
            findings.push("Fetch failed, remote state stale.".to_owned());
        }
    }

    let (sok, _, sout) = git_cmd(cwd, &["status", "--porcelain"]);
    let mut status_lines: Vec<String> = if sok {
        sout.into_iter().filter(|l| !l.trim().is_empty()).collect()
    } else {
        findings.push("Git status inspection incomplete.".to_owned());
        Vec::new()
    };
    status_lines.sort();
    if !status_lines.is_empty() {
        findings.push(format!(
            "{} uncommitted change(s) (staged/unstaged/untracked).",
            status_lines.len()
        ));
    }

    let (hok, _, hout) = git_cmd(cwd, &["rev-parse", "HEAD"]);
    let head_sha = if hok {
        hout.first()
            .map(|s| s.trim().to_owned())
            .unwrap_or_default()
    } else {
        String::new()
    };
    let (bok, _, bout) = git_cmd(cwd, &["rev-parse", "--abbrev-ref", "HEAD"]);
    let branch_name = if bok {
        bout.first()
            .map(|s| s.trim().to_owned())
            .unwrap_or_default()
    } else {
        String::new()
    };

    let mut upstream_name = String::new();
    let mut ahead = 0i64;
    let mut behind = 0i64;
    let (uok, _, uout) = git_cmd(
        cwd,
        &[
            "rev-parse",
            "--abbrev-ref",
            "--symbolic-full-name",
            "@{upstream}",
        ],
    );
    if uok && let Some(up) = uout.first() {
        upstream_name = up.trim().to_owned();
        let range = format!("{upstream_name}...HEAD");
        let (cok, _, cout) = git_cmd(cwd, &["rev-list", "--left-right", "--count", &range]);
        if cok && let Some(line) = cout.first() {
            let mut parts = line.split_whitespace();
            if let (Some(b_str), Some(a_str)) = (parts.next(), parts.next()) {
                behind = b_str.parse::<i64>().unwrap_or(0);
                ahead = a_str.parse::<i64>().unwrap_or(0);
                if behind > 0 {
                    findings.push(format!(
                        "{branch_name}: {behind} commit(s) BEHIND {upstream_name} (pull; SHA mismatch)."
                    ));
                }
                if ahead > 0 {
                    findings.push(format!(
                        "{branch_name}: {ahead} commit(s) AHEAD of {upstream_name} (push; SHA mismatch)."
                    ));
                }
            }
        }
    } else if !branch_name.is_empty() && branch_name != "HEAD" {
        findings.push(format!("{branch_name} has no upstream branch configured."));
    }

    if !is_stop {
        if !extras::GitBudget::complete() {
            findings.push("Git inspection deadline or output limit exhausted.".to_owned());
        }
        let mut ctx_parts = Vec::new();
        if !findings.is_empty() {
            ctx_parts.push(format!(
                "GIT SYNC STATUS ({cwd}):\n- {}\nAccount for existing sync state before edits. Hook changes nothing.",
                findings.join("\n- ")
            ));
        }
        if event_name == "SessionStart" {
            ctx_parts.push(get_commit_identity_reminder(
                &get_commit_identity_report(cwd, ""),
                "history",
            ));
        }
        if ctx_parts.is_empty() {
            return receipt.finish(silent_output(event_name, client));
        }
        return receipt.finish(message_output(
            event_name,
            HookResultKind::Context,
            "Git-Sync-Check",
            ctx_parts.join("\n\n"),
            client,
        ));
    }

    let mut blocking_extra: Vec<String> = Vec::new();
    let mut advisory_extra: Vec<String> = Vec::new();
    let mut fingerprint_extra: Vec<String> = Vec::new();
    let mut destination_branch = String::new();

    let baseline = read_json_file(baseline_path.to_string_lossy().into_owned()).ok();
    let have_baseline = baseline
        .as_ref()
        .and_then(|b| b.get("sessionId").and_then(Value::as_str))
        == Some(session_id);
    if have_baseline && let Some(ref base_val) = baseline {
        destination_branch = base_val
            .get("primaryBranch")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        inspect_stop_deltas(
            cwd,
            base_val,
            &destination_branch,
            &mut blocking_extra,
            &mut advisory_extra,
            &mut fingerprint_extra,
        );
        if let Some(wts) = base_val.get("worktrees").and_then(Value::as_array) {
            let norm_cwd = normalize_path(cwd);
            let mut session_start_head = String::new();
            for w in wts {
                let wp = w.get("path").and_then(Value::as_str).unwrap_or("");
                if !wp.is_empty() && normalize_path(wp).eq_ignore_ascii_case(&norm_cwd) {
                    session_start_head = w
                        .get("head")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned();
                }
            }
            if !session_start_head.is_empty()
                && !head_sha.is_empty()
                && session_start_head != head_sha
            {
                let range = format!("{session_start_head}..{head_sha}");
                let rep = get_commit_identity_report(cwd, &range);
                if !rep.log_ok || rep.other_commits > 0 || !rep.effective_ok {
                    advisory_extra.push(get_commit_identity_reminder(&rep, "session"));
                }
            }
        }
    }

    if !extras::GitBudget::complete() {
        advisory_extra.push(
            "Git inspection deadline or output limit exhausted; status incomplete.".to_owned(),
        );
    }
    let mut blocking_findings = findings;
    blocking_findings.extend(blocking_extra.iter().cloned());
    if blocking_findings.is_empty() && advisory_extra.is_empty() {
        return receipt.finish(silent_output(event_name, client));
    }

    let fp_source = format!(
        "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        cwd.to_lowercase(),
        branch_name,
        head_sha,
        upstream_name,
        ahead,
        behind,
        status_lines.join("\n"),
        blocking_extra.join("\n"),
        advisory_extra.join("\n"),
        fingerprint_extra.join("\n")
    );
    let fingerprint = short_hash(&fp_source);
    let state_path = state_dir.join(format!("GitSyncCheck-{session_key}.claims.json"));
    let claim = nhm_protocol::delivery::invoke_delivery_claim(
        &state_path,
        &format!("{session_key}|{fingerprint}"),
        &fingerprint,
        -1,
        false,
    );
    if claim.is_ok_and(|c| c.ok && !c.admitted) {
        return receipt.finish(silent_output(event_name, client));
    }

    let mut parts = Vec::new();
    if !blocking_findings.is_empty() {
        parts.push(format!("- {}", blocking_findings.join("\n- ")));
    }
    if !advisory_extra.is_empty() {
        parts.push(format!(
            "Advisory (non-blocking):\n- {}",
            advisory_extra.join("\n- ")
        ));
    }
    let msg = format!("GIT SYNC STATUS ({cwd}):\n{}", parts.join("\n"));
    if blocking_findings.is_empty() {
        return receipt.finish(message_output(
            event_name,
            HookResultKind::Advisory,
            "Git-Sync-Check",
            msg,
            client,
        ));
    }

    let mut op = "\n\nBEFORE sync: global-repository-rules.md FULL. Preserve unrelated work; blocked: retain/report.".to_owned();
    if !blocking_extra.is_empty() {
        let dest = if destination_branch.is_empty() {
            "the intended destination branch"
        } else {
            &destination_branch
        };
        op.push_str(&format!(
            "\n\nReconcile branches/worktrees into {dest}; push shareable (pushed-unmerged!=blocker). Remove worktrees if clean/reconciled."
        ));
    }
    let disp = get_branch_disposition(cwd, &destination_branch, fetch_ok);
    op.push_str("\n\n");
    op.push_str(&format_branch_disposition_instruction(&disp));
    op.push('\n');
    op.push_str(&get_open_pull_request_line(cwd));
    let reason = format!("{msg}{op}");
    receipt.finish(stop_block_output(
        input,
        StopTarget {
            hook_name: "Git-Sync-Check",
            event_name,
            finding_fingerprint: &fingerprint,
            condition: "",
        },
        reason,
        &cfg,
        client,
    ))
}

fn capture_baseline(cwd: &str, session_id: &str, lock: &nhm_core::json_io::FileLockGuard) {
    let (pok, _, pout) = git_cmd(cwd, &["rev-parse", "--abbrev-ref", "HEAD"]);
    let primary_branch = if pok
        && let Some(b) = pout.first()
        && b.trim() != "HEAD"
    {
        b.trim().to_owned()
    } else {
        String::new()
    };
    let timer = Instant::now();
    let wts: Vec<Value> = get_worktree_list(cwd)
        .into_iter()
        .take(MAX_WORKTREES_TO_INSPECT)
        .map(|wt| {
            let dirty = if wt.bare || timer.elapsed().as_secs_f64() >= MAX_SCAN_SECONDS {
                String::new()
            } else {
                get_worktree_dirty_fingerprint(&wt.path)
            };
            json!({ "path": wt.path, "head": wt.head, "dirty": dirty })
        })
        .collect();
    let brs: Vec<Value> = get_local_branch_list(cwd)
        .into_iter()
        .take(MAX_BRANCHES_TO_INSPECT)
        .map(|b| json!({ "name": b.name, "head": b.head }))
        .collect();
    let baseline = json!({
        "sessionId": session_id,
        "primaryBranch": primary_branch,
        "worktrees": wts,
        "branches": brs,
        "capturedUtc": Utc::now().to_rfc3339(),
    });
    if extras::GitBudget::complete() {
        let _ = lock.write_json_atomic(baseline);
    }
}

fn inspect_stop_deltas(
    cwd: &str,
    baseline: &Value,
    destination_branch: &str,
    blocking_extra: &mut Vec<String>,
    advisory_extra: &mut Vec<String>,
    fingerprint_extra: &mut Vec<String>,
) {
    let mut base_wt_heads = HashMap::new();
    let mut base_wt_dirty = HashMap::new();
    if let Some(arr) = baseline.get("worktrees").and_then(Value::as_array) {
        for w in arr {
            let p = w.get("path").and_then(Value::as_str).unwrap_or("");
            if !p.is_empty() {
                let np = normalize_path(p).to_lowercase();
                base_wt_heads.insert(
                    np.clone(),
                    w.get("head")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                );
                base_wt_dirty.insert(
                    np,
                    w.get("dirty")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                );
            }
        }
    }
    let mut base_br_heads = HashMap::new();
    if let Some(arr) = baseline.get("branches").and_then(Value::as_array) {
        for b in arr {
            let n = b.get("name").and_then(Value::as_str).unwrap_or("");
            if !n.is_empty() {
                base_br_heads.insert(
                    n.to_owned(),
                    b.get("head")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_owned(),
                );
            }
        }
    }

    let timer = Instant::now();
    let mut scan_incomplete = false;
    let norm_cwd = normalize_path(cwd).to_lowercase();
    let mut inspected_wt = 0usize;
    for wt in get_worktree_list(cwd) {
        if wt.path.is_empty() {
            continue;
        }
        let norm_p = normalize_path(&wt.path).to_lowercase();
        if norm_p == norm_cwd {
            continue;
        }
        if wt.locked {
            let suf = if wt.lock_reason.is_empty() {
                String::new()
            } else {
                format!(" ({})", wt.lock_reason)
            };
            advisory_extra.push(format!("Worktree {} locked{suf}.", wt.path));
        }
        if wt.prunable {
            let suf = if wt.prunable_reason.is_empty() {
                String::new()
            } else {
                format!(" ({})", wt.prunable_reason)
            };
            advisory_extra.push(format!("Worktree {} prunable{suf}.", wt.path));
        }
        if inspected_wt >= MAX_WORKTREES_TO_INSPECT
            || timer.elapsed().as_secs_f64() >= MAX_SCAN_SECONDS
        {
            scan_incomplete = true;
            continue;
        }
        let is_new = !base_wt_heads.contains_key(&norm_p);
        let is_changed = !is_new && base_wt_heads.get(&norm_p) != Some(&wt.head);
        if !Path::new(&wt.path).is_dir() {
            continue;
        }
        if !is_new && !is_changed {
            if wt.bare {
                continue;
            }
            inspected_wt += 1;
            let bd = base_wt_dirty.get(&norm_p).map(String::as_str).unwrap_or("");
            let cd = get_worktree_dirty_fingerprint(&wt.path);
            let bd_valid = bd.starts_with("v2:")
                && bd.len() > 3
                && bd[3..]
                    .bytes()
                    .all(|x| matches!(x, b'a'..=b'f' | b'0'..=b'9'));
            if !bd_valid || cd.is_empty() {
                advisory_extra.push(format!(
                    "Pre-existing worktree {} baseline unavailable; dirty-state UNKNOWN; no all-clear.",
                    wt.path
                ));
                continue;
            }
            if cd == bd {
                continue;
            }
            let branch_label = if wt.detached { "detached" } else { &wt.branch };
            blocking_extra.push(format!(
                "Pre-existing worktree {} ({branch_label}) dirty state changed during this task.",
                wt.path
            ));
            fingerprint_extra.push(format!("wt-dirty:{norm_p}={cd}"));
            continue;
        }
        inspected_wt += 1;
        let (wsok, _, wsout) = git_cmd(&wt.path, &["status", "--porcelain"]);
        if wsok {
            let dirty = wsout.into_iter().filter(|l| !l.trim().is_empty()).count();
            if dirty > 0 {
                let label = if is_new { "created" } else { "changed" };
                let branch_label = if wt.detached { "detached" } else { &wt.branch };
                blocking_extra.push(format!(
                    "Task-{label} worktree {} ({branch_label}): {dirty} uncommitted change(s).",
                    wt.path
                ));
            }
        }
    }

    let mut dest_tip = String::new();
    if !destination_branch.is_empty() {
        let ref_name = format!("refs/heads/{destination_branch}");
        let (dok, _, dout) = git_cmd(cwd, &["rev-parse", &ref_name]);
        if dok && let Some(tip) = dout.first() {
            dest_tip = tip.trim().to_owned();
        }
    }
    for (inspected_br, b) in get_local_branch_list(cwd).into_iter().enumerate() {
        if inspected_br >= MAX_BRANCHES_TO_INSPECT
            || timer.elapsed().as_secs_f64() >= MAX_SCAN_SECONDS
        {
            scan_incomplete = true;
            break;
        }
        let is_new = !base_br_heads.contains_key(&b.name);
        let is_changed = !is_new && base_br_heads.get(&b.name) != Some(&b.head);
        if (!is_new && !is_changed) || dest_tip.is_empty() {
            continue;
        }
        if !b.upstream.is_empty() && !b.is_ahead {
            continue;
        }
        let (mb_ok, mb_code, _) =
            git_cmd(cwd, &["merge-base", "--is-ancestor", &b.head, &dest_tip]);
        if mb_ok || mb_code != 1 {
            continue;
        }
        let label = if is_new { "created" } else { "advanced" };
        blocking_extra.push(format!(
            "Task-{label} branch {}: commits not reconciled into {destination_branch}, not fully pushed.",
            b.name
        ));
    }
    if !destination_branch.is_empty() {
        let (mok, _, merged_out) = git_cmd(cwd, &["branch", "--merged", destination_branch]);
        if mok {
            let mut merged_side: Vec<String> = Vec::new();
            for line in merged_out {
                let is_current = line.starts_with('*');
                let name = line.trim_start_matches(['*', '+', ' ']).trim();
                if name.is_empty()
                    || is_current
                    || name == destination_branch
                    || matches!(name, "main" | "master" | "badges" | "gh-pages")
                    || name.starts_with("release/")
                {
                    continue;
                }
                merged_side.push(name.to_owned());
            }
            if !merged_side.is_empty() {
                advisory_extra.push(format!(
                    "Merged side branch(es) still present ({}): delete locally (`git branch -d <branch>`) and remotely (`git push origin --delete <branch>`) immediately after merge.",
                    merged_side.join(", ")
                ));
            }
        }
    }
    if scan_incomplete {
        advisory_extra.push("Worktree/branch PARTIAL; unseen entries.".to_owned());
    }
}
