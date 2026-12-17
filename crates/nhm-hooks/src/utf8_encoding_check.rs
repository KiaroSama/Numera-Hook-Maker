//! Port of `hooks/Utf8-Encoding-Check/` (`Utf8-Encoding-Check.ps1` + `_detection.ps1` + `_stream.ps1`).

pub mod classification;
pub mod stream;
pub mod walk;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use chrono::{DateTime, Utc};
use nhm_core::hash::short_hash;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use nhm_protocol::receipts::{complete_stop_gate_receipt, start_stop_gate_receipt};
use nhm_protocol::reply_lang::get_reply_language_line;
use nhm_protocol::stop_ledger::{
    invoke_stop_admission, register_stop_block_ledger, test_stop_stand_down_ledger,
};
use nhm_protocol::stop_ledger_closing::get_stop_finalization_clause;
use serde_json::Value;

use classification::{
    VIOLATION_CLASSES, convert_from_git_quoted_path, get_class_label, get_utf8_exceptions,
    resolve_class_with_extension, test_exception_match_typed, test_path_excluded,
};
use stream::{get_utf8_file_classification, read_git_blobs_batch};
pub use walk::evaluate_git_pre_push;
use walk::{
    BaselineDoc, BaselineEntry, DOTNET_UNIX_EPOCH_TICKS, HOOK_NAME, TICKS_PER_SECOND,
    dotnet_to_lower_invariant, hookmaker_state_dir, invoke_utf8_walk, load_config, run_git,
    save_state,
};

fn silent_out(event_name: &str, client: Option<ClientId>) -> HookOutput {
    let mut out = HookOutput::new(event_name, HookResultKind::Silent);
    if let Some(c) = client {
        out = out.with_client(c);
    }
    out
}

fn format_message_with_warnings(lines: &[String], warnings: &[String]) -> String {
    let mut all: Vec<String> = lines.to_vec();
    if !warnings.is_empty() {
        all.push(String::new());
        for w in warnings {
            all.push(format!("{HOOK_NAME} .env: {w}"));
        }
    }
    all.join("\n")
}

/// Executes `Utf8-Encoding-Check` for the given `HookInput`.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let raw_event = input.event_name_str();
    let event_name = if raw_event.trim().is_empty() {
        "SessionStart"
    } else {
        raw_event
    };
    if !matches!(
        event_name,
        "SessionStart" | "Stop" | "SubagentStop" | "GitPrePush"
    ) {
        return silent_out(event_name, client);
    }

    let val = input.to_value();
    let receipt = start_stop_gate_receipt(&val, HOOK_NAME);
    let finish = |out: HookOutput| -> HookOutput {
        complete_stop_gate_receipt(receipt.as_ref(), out.kind == HookResultKind::Block);
        out
    };

    if test_stop_stand_down_ledger(&val, HOOK_NAME, input.stop_hook_active.unwrap_or(false)) {
        return finish(silent_out(event_name, client));
    }
    let cwd = input.cwd_str();
    let cwd_path = Path::new(cwd);
    if cwd.trim().is_empty() || !cwd_path.is_dir() {
        return finish(silent_out(event_name, client));
    }

    let (cfg, hook_deadline) = load_config();
    let mut warnings = cfg.warnings.clone();
    let exceptions =
        get_utf8_exceptions(cwd, &cfg.exception_file, cfg.max_file_bytes, &mut warnings);
    let state_path = hookmaker_state_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join(format!(
            "Utf8EncodingCheck-{}.json",
            short_hash(&dotnet_to_lower_invariant(cwd))
        ));

    if event_name == "SessionStart" {
        let walk = invoke_utf8_walk(cwd, &exceptions, &cfg, hook_deadline);
        let head_sha = run_git(cwd_path, &["rev-parse", "--is-inside-work-tree"])
            .filter(|(c, out)| *c == 0 && String::from_utf8_lossy(out).trim() == "true")
            .and_then(|_| run_git(cwd_path, &["rev-parse", "HEAD"]))
            .filter(|(c, _)| *c == 0)
            .map(|(_, out)| String::from_utf8_lossy(&out).trim().to_owned())
            .unwrap_or_default();

        let now_ticks = DOTNET_UNIX_EPOCH_TICKS + Utc::now().timestamp() * TICKS_PER_SECOND;
        let baseline = BaselineDoc {
            created_utc_ticks: now_ticks.to_string(),
            head: head_sha,
            partial: walk.partial,
            files: walk.entries.clone(),
        };
        save_state(&state_path, Some(&baseline), "");

        let legacy: Vec<&BaselineEntry> = walk
            .entries
            .iter()
            .filter(|e| VIOLATION_CLASSES.contains(&e.c.as_str()))
            .collect();
        let oversized = walk.entries.iter().filter(|e| e.c == "oversized").count();
        let unreadable = walk.entries.iter().filter(|e| e.c == "unreadable").count();

        if legacy.is_empty()
            && !walk.partial
            && oversized == 0
            && unreadable == 0
            && warnings.is_empty()
        {
            return finish(silent_out(event_name, client));
        }
        let mut lines = vec!["UTF-8 baseline advisory.".to_owned()];
        if !legacy.is_empty() {
            lines.push("Legacy (edits strict UTF-8):".to_owned());
            for (idx, entry) in legacy.iter().enumerate() {
                if idx >= cfg.max_findings {
                    lines.push(format!("(+{} more)", legacy.len() - idx));
                    break;
                }
                lines.push(format!("- {} - {}", entry.p, get_class_label(&entry.c)));
            }
            lines.push(format!(
                "Convert or exception: {} {{version:1,exceptions:[{{path,encoding,reason,verification}}]}}.",
                cfg.exception_file
            ));
        }
        if oversized > 0 {
            lines.push(format!("{oversized} >UTF8_MAX_FILE_KB UNKNOWN."));
        }
        if unreadable > 0 {
            lines.push(format!("{unreadable} unreadable."));
        }
        if walk.partial {
            lines.push(format!("Baseline PARTIAL: {}.", walk.partial_cause));
        }
        let mut out = HookOutput::new(event_name, HookResultKind::Advisory)
            .with_hook_name(HOOK_NAME)
            .with_message(format_message_with_warnings(&lines, &warnings));
        if let Some(c) = client {
            out = out.with_client(c);
        }
        return finish(out);
    }

    // Stop / SubagentStop
    let state_doc: Option<Value> = fs::read_to_string(&state_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok());
    let last_block_fp = state_doc
        .as_ref()
        .and_then(|d| d.get("lastBlockFingerprint"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();
    let baseline_obj: Option<BaselineDoc> = state_doc
        .as_ref()
        .and_then(|d| d.get("baseline"))
        .and_then(|b| serde_json::from_value(b.clone()).ok())
        .filter(|b: &BaselineDoc| {
            let Ok(ticks) = b.created_utc_ticks.parse::<i64>() else {
                return false;
            };
            if ticks <= 0 {
                return false;
            }
            let secs = (ticks - DOTNET_UNIX_EPOCH_TICKS) / TICKS_PER_SECOND;
            let Some(dt) = DateTime::from_timestamp(secs, 0) else {
                return false;
            };
            let days = (Utc::now() - dt).num_seconds() as f64 / 86400.0;
            (-1.0..=7.0).contains(&days)
        });

    let mut violations = Vec::new();
    let mut unknown_notes = Vec::new();
    let in_git = run_git(cwd_path, &["rev-parse", "--is-inside-work-tree"])
        .is_some_and(|(c, out)| c == 0 && String::from_utf8_lossy(&out).trim() == "true");

    if in_git {
        let mut candidate_map: BTreeMap<String, bool> = BTreeMap::new();
        if let Some((0, out)) = run_git(
            cwd_path,
            &["status", "--porcelain", "--untracked-files=all"],
        ) {
            for raw_line in String::from_utf8_lossy(&out).lines() {
                if raw_line.len() < 4 {
                    continue;
                }
                let code = &raw_line[..2];
                let mut rel = &raw_line[3..];
                if (code.contains('R') || code.contains('C'))
                    && let Some((_, dest)) = rel.split_once(" -> ")
                {
                    rel = dest;
                }
                let Ok(decoded) = convert_from_git_quoted_path(rel.trim()) else {
                    unknown_notes.push("Path decode UNKNOWN".to_owned());
                    continue;
                };
                let norm = decoded.replace('\\', "/");
                if norm.is_empty() || test_path_excluded(&norm) {
                    continue;
                }
                let idx_ch = code.as_bytes()[0];
                let staged = !matches!(idx_ch, b' ' | b'?' | b'!');
                candidate_map
                    .entry(norm)
                    .and_modify(|s| *s = *s || staged)
                    .or_insert(staged);
            }
        } else {
            unknown_notes.push("git status failed.".to_owned());
        }

        if let Some(ref base) = baseline_obj
            && !base.head.is_empty()
            && let Some((0, cur_out)) = run_git(cwd_path, &["rev-parse", "HEAD"])
        {
            let cur_head = String::from_utf8_lossy(&cur_out).trim().to_owned();
            if !cur_head.is_empty() && cur_head != base.head {
                if let Some((0, diff_out)) =
                    run_git(cwd_path, &["diff", "--name-only", &base.head, &cur_head])
                {
                    for raw_line in String::from_utf8_lossy(&diff_out).lines() {
                        let Ok(decoded) = convert_from_git_quoted_path(raw_line.trim()) else {
                            unknown_notes.push("Diff path decode UNKNOWN".to_owned());
                            continue;
                        };
                        let norm = decoded.replace('\\', "/");
                        if !norm.is_empty() && !test_path_excluded(&norm) {
                            candidate_map.entry(norm).or_insert(false);
                        }
                    }
                } else {
                    unknown_notes.push("Baseline diff failed.".to_owned());
                }
            }
        }

        let check_timer = Instant::now();
        let check_deadline =
            (check_timer + Duration::from_secs(cfg.max_seconds)).min(hook_deadline);
        for (processed, (cand_path, is_staged)) in candidate_map.into_iter().enumerate() {
            if processed >= cfg.max_files {
                unknown_notes.push(format!(
                    "PARTIAL: changed-file cap {} (UTF8_MAX_FILES), rest UNCHECKED.",
                    cfg.max_files
                ));
                break;
            }
            if check_timer.elapsed().as_secs_f64() >= cfg.max_seconds as f64 {
                unknown_notes.push(format!(
                    "PARTIAL: scan cap {}s (UTF8_MAX_SCAN_SECONDS), rest UNCHECKED.",
                    cfg.max_seconds
                ));
                break;
            }
            if test_exception_match_typed(&exceptions, &cand_path) {
                continue;
            }
            let rel_os = if cfg!(windows) {
                cand_path.replace('/', "\\")
            } else {
                cand_path.clone()
            };
            let full_path = cwd_path.join(rel_os);
            let mut worktree_violation = false;
            if full_path.is_file() {
                let read =
                    get_utf8_file_classification(&full_path, cfg.max_file_bytes, check_deadline);
                if read.failed {
                    unknown_notes.push(format!("{cand_path} unreadable."));
                } else {
                    let class = resolve_class_with_extension(&cand_path, &read.class);
                    if VIOLATION_CLASSES.contains(&class.as_str()) {
                        violations.push(format!("{cand_path} - {}", get_class_label(&class)));
                        worktree_violation = true;
                    } else if class == "oversized" {
                        unknown_notes.push(format!("{cand_path} >UTF8_MAX_FILE_KB."));
                    }
                }
            }
            if !worktree_violation
                && is_staged
                && let Some((0, ls_out)) = run_git(cwd_path, &["ls-files", "-s", "--", &cand_path])
                && let Some(first) = String::from_utf8_lossy(&ls_out)
                    .lines()
                    .find(|l| !l.trim().is_empty())
            {
                let meta = first.split('\t').next().unwrap_or(first);
                let parts: Vec<&str> = meta.split_whitespace().collect();
                if parts.len() >= 2 {
                    let sha = parts[1].to_owned();
                    let reads = read_git_blobs_batch(
                        cwd_path,
                        std::slice::from_ref(&sha),
                        cfg.max_file_bytes,
                        check_deadline,
                    );
                    if let Some(read) = reads.get(&sha) {
                        if read.failed {
                            unknown_notes.push(format!("{cand_path} staged unreadable."));
                        } else {
                            let class = resolve_class_with_extension(&cand_path, &read.class);
                            if VIOLATION_CLASSES.contains(&class.as_str()) {
                                violations.push(format!(
                                    "{cand_path} (staged content) - {}",
                                    get_class_label(&class)
                                ));
                            } else if class == "oversized" {
                                unknown_notes
                                    .push(format!("{cand_path} staged >UTF8_MAX_FILE_KB."));
                            }
                        }
                    }
                }
            }
        }
    } else {
        let Some(ref base) = baseline_obj else {
            return finish(silent_out(event_name, client));
        };
        let base_map: HashMap<&str, &BaselineEntry> =
            base.files.iter().map(|e| (e.p.as_str(), e)).collect();
        let walk = invoke_utf8_walk(cwd, &exceptions, &cfg, hook_deadline);
        for entry in &walk.entries {
            let old = base_map.get(entry.p.as_str());
            let is_new = old.is_none();
            let is_changed = old.is_some_and(|o| o.s != entry.s || o.t != entry.t);
            if !is_new && !is_changed {
                continue;
            }
            if is_new && base.partial {
                if VIOLATION_CLASSES.contains(&entry.c.as_str()) {
                    unknown_notes.push(format!(
                        "{} - {}; baseline PARTIAL.",
                        entry.p,
                        get_class_label(&entry.c)
                    ));
                }
                continue;
            }
            if VIOLATION_CLASSES.contains(&entry.c.as_str()) {
                violations.push(format!("{} - {}", entry.p, get_class_label(&entry.c)));
            } else if entry.c == "oversized" {
                unknown_notes.push(format!("{} >UTF8_MAX_FILE_KB.", entry.p));
            } else if entry.c == "unreadable" {
                unknown_notes.push(format!("{} unreadable.", entry.p));
            }
        }
        if walk.partial {
            unknown_notes.push(format!("PARTIAL: {}", walk.partial_cause));
        }
    }

    let session_id = input.session_id_str();
    let baseline_ref = baseline_obj.as_ref();

    if !violations.is_empty() {
        let mut v_sorted = violations.clone();
        v_sorted.sort();
        let mut u_sorted = unknown_notes.clone();
        u_sorted.sort();
        let fp = short_hash(&format!(
            "{session_id}|{}|{}",
            v_sorted.join(";"),
            u_sorted.join(";")
        ));
        if fp == last_block_fp {
            return finish(silent_out(event_name, client));
        }
        save_state(&state_path, baseline_ref, &fp);

        let mut lines = vec!["Task non-UTF8:".to_owned()];
        for (idx, v) in violations.iter().enumerate() {
            if idx >= cfg.max_findings {
                lines.push(format!("(+{} more)", violations.len() - idx));
                break;
            }
            lines.push(format!("- {v}"));
        }
        if !unknown_notes.is_empty() {
            lines.push("UNVERIFIED:".to_owned());
            for n in &unknown_notes {
                lines.push(format!("- {n}"));
            }
        }
        lines.push(format!(
            "Save UTF-8 or {} {{version:1,exceptions:[{{path,encoding,reason,verification}}]}}; hook never rewrites.",
            cfg.exception_file
        ));
        let msg = format_message_with_warnings(&lines, &warnings);
        if !cfg.advisory_only {
            let is_cont = input.stop_hook_active.unwrap_or(false);
            let admit = if is_cont {
                invoke_stop_admission(&val, HOOK_NAME, true, &fp)
            } else {
                register_stop_block_ledger(&val, HOOK_NAME, false, &fp)
            };
            if !admit.admitted {
                return finish(silent_out(event_name, client));
            }
            let mut text = msg;
            let clause = get_stop_finalization_clause(&val);
            if !clause.trim().is_empty() {
                text.push('\n');
                text.push_str(&clause);
            }
            text.push_str(&get_reply_language_line(Some(&val), "\n"));
            let mut out = HookOutput::new(event_name, HookResultKind::Block)
                .with_hook_name(HOOK_NAME)
                .with_reason(text.clone())
                .with_message(text);
            if let Some(c) = client {
                out = out.with_client(c);
            }
            return finish(out);
        }
        let mut out = HookOutput::new(event_name, HookResultKind::Advisory)
            .with_hook_name(HOOK_NAME)
            .with_message(format!("UTF8 advisory:\n{msg}"));
        if let Some(c) = client {
            out = out.with_client(c);
        }
        return finish(out);
    }

    if !unknown_notes.is_empty() {
        let mut u_sorted = unknown_notes.clone();
        u_sorted.sort();
        let fp = short_hash(&format!("{session_id}|unknown|{}", u_sorted.join(";")));
        if fp == last_block_fp {
            return finish(silent_out(event_name, client));
        }
        save_state(&state_path, baseline_ref, &fp);
        let mut lines = vec!["Changed files UNVERIFIED:".to_owned()];
        for n in &unknown_notes {
            lines.push(format!("- {n}"));
        }
        let mut out = HookOutput::new(event_name, HookResultKind::Advisory)
            .with_hook_name(HOOK_NAME)
            .with_message(format_message_with_warnings(&lines, &warnings));
        if let Some(c) = client {
            out = out.with_client(c);
        }
        return finish(out);
    }

    if !last_block_fp.is_empty() {
        save_state(&state_path, baseline_ref, "");
    }
    let _ = BTreeSet::<String>::new();
    finish(silent_out(event_name, client))
}
