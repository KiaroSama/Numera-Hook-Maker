//! Port of `hooks/Rules-Check/` (`Rules-Check.ps1`, `_languagechoice.ps1`,
//! `_telegrambot.ps1`, `_typescriptfirst.ps1`).

mod analyzers;
mod linter_policy;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use nhm_core::hash::short_hash;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind, get_hook_client_id};
use nhm_protocol::delivery::{get_delivery_identity, invoke_delivery_claim};
use nhm_protocol::evidence::{get_task_closing_evidence, test_closing_declaration};
use nhm_protocol::scope::{get_research_workflow_reminder, test_explicit_research_prompt};
use nhm_protocol::stop_ledger_closing::get_evidence_transcript_path;
use regex::Regex;
use walkdir::WalkDir;

use crate::common::{
    GateReceiptGuard, StopTarget, hookmaker_state_dir, message_output, read_hook_env_for,
    read_transcript_tail, silent_output, stop_block_output, test_stop_stand_down,
};

use analyzers::{
    get_apk_reverse_reminder, get_language_choice_reminder, get_telegram_bot_reminder,
    get_typescript_first_advice, get_unread_claimed_rules, get_unverified_apk_delivery_note,
    should_report_closing,
};
use linter_policy::get_linter_policy_advice;

const HOOK_NAME: &str = "Rules-Check";
const RULES_REQUIREMENT: &str =
    "Final standalone \"Rules applied: <files + purpose>\" or \"Rules applied: none - <reason>\".";

/// Executes `Rules-Check` for the supplied hook input and resolved client.
pub fn execute(input: &HookInput, explicit_client: Option<ClientId>) -> HookOutput {
    let raw_event = input.hook_event_name.as_deref().unwrap_or("").trim();
    let event_name = if raw_event.is_empty() {
        "SessionStart"
    } else {
        raw_event
    };
    let cwd = input.cwd_str();
    let receipt = GateReceiptGuard::start(input, HOOK_NAME);
    if cwd.trim().is_empty() || !Path::new(cwd).is_dir() {
        return receipt.finish(silent_output(event_name, explicit_client));
    }
    if !matches!(
        event_name,
        "SessionStart" | "UserPromptSubmit" | "Stop" | "SubagentStop" | "PreToolUse"
    ) {
        return receipt.finish(silent_output(event_name, explicit_client));
    }

    let closing = matches!(event_name, "Stop" | "SubagentStop");
    if closing && test_stop_stand_down(input, HOOK_NAME) {
        return receipt.finish(silent_output(event_name, explicit_client));
    }

    let resolved_client = explicit_client.or_else(get_hook_client_id);
    let Some(client_id) = resolved_client else {
        return receipt.finish(silent_output(event_name, explicit_client));
    };
    let client_str = client_id.as_str();
    let client_dir_name = format!(".{client_str}");

    let config = read_hook_env_for(HOOK_NAME);
    let state_dir = hookmaker_state_dir();
    let mut ts_advice =
        get_typescript_first_advice(input, cwd, event_name, state_dir.as_deref(), client_str);
    let linter_advice =
        get_linter_policy_advice(input, cwd, event_name, state_dir.as_deref(), client_str);
    if !linter_advice.is_empty() {
        if !ts_advice.is_empty() {
            ts_advice.push('\n');
        }
        ts_advice.push_str(&linter_advice);
    }
    if event_name == "PreToolUse" {
        return receipt.finish(if ts_advice.is_empty() {
            silent_output(event_name, Some(client_id))
        } else {
            message_output(
                event_name,
                HookResultKind::Advisory,
                HOOK_NAME,
                ts_advice,
                Some(client_id),
            )
        });
    }

    let home_dir = std::env::var("USERPROFILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| dirs::home_dir().map(|p| p.to_string_lossy().into_owned()))
        .unwrap_or_default();
    let global_rules_dir = config
        .get("GLOBAL_RULES_DIR")
        .filter(|s| !s.is_empty())
        .cloned()
        .unwrap_or_else(|| {
            if home_dir.is_empty() {
                String::new()
            } else {
                Path::new(&home_dir)
                    .join(&client_dir_name)
                    .join("rules")
                    .to_string_lossy()
                    .into_owned()
            }
        });
    let project_rules_dir = Path::new(cwd)
        .join(&client_dir_name)
        .join("rules")
        .to_string_lossy()
        .into_owned();

    let rule_sets = [
        ("Global rules", global_rules_dir.as_str()),
        ("Project rules", project_rules_dir.as_str()),
    ];
    let mut current_entries: BTreeMap<String, String> = BTreeMap::new();
    for (_, dir_str) in rule_sets {
        if dir_str.is_empty() || !Path::new(dir_str).is_dir() {
            continue;
        }
        for entry in WalkDir::new(dir_str)
            .follow_links(false)
            .into_iter()
            .flatten()
        {
            if entry.file_type().is_file()
                && entry.path().extension().and_then(|e| e.to_str()) == Some("md")
                && let Ok(meta) = entry.metadata()
            {
                let full = entry.path().to_string_lossy().into_owned();
                let ticks = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map_or(0u128, |d| d.as_nanos() / 100 + 621_355_968_000_000_000);
                current_entries.insert(full.clone(), format!("{full}|{}|{ticks}", meta.len()));
            }
        }
    }

    let input_val = input.to_value();
    let project_key = nhm_protocol::stop_ledger::get_ascii_folded_local_project_key(cwd);
    let session_id = input.session_id.as_deref().unwrap_or("");

    if closing {
        let enforcement = config
            .get("RULES_CONFIRMATION_ENFORCEMENT")
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| matches!(s.as_str(), "block" | "advisory" | "off"))
            .unwrap_or_else(|| "block".to_owned());
        if enforcement == "off" || current_entries.is_empty() {
            return receipt.finish(silent_output(event_name, Some(client_id)));
        }

        let closing_ev = get_task_closing_evidence(&input_val);
        if !closing_ev.known {
            return receipt.finish(silent_output(event_name, Some(client_id)));
        }
        let tail = closing_ev.text;
        let gate_path = state_dir
            .as_ref()
            .map(|d| d.join(format!("RulesCheck-close-{client_str}-{project_key}.txt")));

        let raw_tail = read_transcript_tail(
            Path::new(&get_evidence_transcript_path(&input_val)),
            262_144,
        )
        .unwrap_or_default();
        let apk_delivery_note = get_unverified_apk_delivery_note(&tail, &raw_tail);

        let emit_closing = |reason: String, fp: &str| {
            if enforcement == "advisory" {
                message_output(
                    event_name,
                    HookResultKind::Advisory,
                    HOOK_NAME,
                    reason,
                    Some(client_id),
                )
            } else {
                stop_block_output(
                    input,
                    StopTarget {
                        hook_name: HOOK_NAME,
                        event_name,
                        finding_fingerprint: fp,
                        condition: "required-workflow",
                    },
                    reason,
                    &config,
                    Some(client_id),
                )
            }
        };

        let decl = test_closing_declaration(&tail, r"Rules[ \t]+(?:applied|followed|read)", false);
        if decl.substantive {
            let unread = get_unread_claimed_rules(
                &decl.value,
                client_str,
                &home_dir,
                &config,
                &current_entries,
                &input_val,
            );
            if !unread.is_empty()
                && should_report_closing(
                    input,
                    gate_path.as_deref(),
                    event_name,
                    &format!("unread|{}", unread.join(",")),
                )
            {
                let mut reason = format!(
                    "RULES CHECK ({client_str}): \"Rules applied\" lists unread rules: {}.\nRead each FULL or omit and note unread.",
                    unread.join(", ")
                );
                if let Some(ref apk_note) = apk_delivery_note {
                    reason.push('\n');
                    reason.push_str(apk_note);
                }
                if !ts_advice.is_empty() {
                    reason.push('\n');
                    reason.push_str(&ts_advice);
                }
                return receipt.finish(emit_closing(reason, ""));
            }
            if let Some(apk_note) = apk_delivery_note
                && should_report_closing(
                    input,
                    gate_path.as_deref(),
                    event_name,
                    "apk-delivery-unverified",
                )
            {
                return receipt.finish(emit_closing(apk_note, "apk-delivery-unverified"));
            }
            return receipt.finish(silent_output(event_name, Some(client_id)));
        }

        if let Some(apk_note) = apk_delivery_note
            && should_report_closing(
                input,
                gate_path.as_deref(),
                event_name,
                "apk-delivery-unverified",
            )
        {
            return receipt.finish(emit_closing(apk_note, "apk-delivery-unverified"));
        }
        let edit_evidence = Regex::new(
            r#""name"[ \t]*:[ \t]*"(Edit|Write|MultiEdit|NotebookEdit|str_replace[A-Za-z_]*)""#,
        )
        .ok()
        .is_some_and(|re| re.is_match(&raw_tail));

        let minimal_note = "Auto-loaded files, or none - <reason>, are enough; do not pad.";
        if edit_evidence {
            if !should_report_closing(
                input,
                gate_path.as_deref(),
                event_name,
                "missing-after-edit",
            ) {
                return receipt.finish(silent_output(event_name, Some(client_id)));
            }
            let mut reason = format!(
                "RULES CHECK ({client_str}): files edited; final governing rules missing.\n{minimal_note}\nFinal standalone \"Rules applied: <actual files + purpose>\"; disclose unread rules, or \"Rules applied: none - <reason>\"."
            );
            if !ts_advice.is_empty() {
                reason.push('\n');
                reason.push_str(&ts_advice);
            }
            if enforcement == "advisory" {
                return receipt.finish(message_output(
                    event_name,
                    HookResultKind::Advisory,
                    HOOK_NAME,
                    reason,
                    Some(client_id),
                ));
            }
            return receipt.finish(stop_block_output(
                input,
                StopTarget {
                    hook_name: HOOK_NAME,
                    event_name,
                    finding_fingerprint: "",
                    condition: "required-workflow",
                },
                reason,
                &config,
                Some(client_id),
            ));
        }

        if !should_report_closing(input, gate_path.as_deref(), event_name, "missing-no-edit") {
            return receipt.finish(silent_output(event_name, Some(client_id)));
        }
        let mut note = format!(
            "RULES CHECK ({client_str}) - no rule-compliance confirmation found in this session.\n{minimal_note}\n{RULES_REQUIREMENT}"
        );
        if !ts_advice.is_empty() {
            note.push('\n');
            note.push_str(&ts_advice);
        }
        return receipt.finish(message_output(
            event_name,
            HookResultKind::Advisory,
            HOOK_NAME,
            note,
            Some(client_id),
        ));
    }

    let state_path = state_dir
        .as_ref()
        .map(|d| d.join(format!("RulesCheck-{client_str}-{project_key}.txt")));
    let mut previous_entries: BTreeMap<String, String> = BTreeMap::new();
    let mut first_run = true;
    if let Some(ref sp) = state_path
        && sp.is_file()
        && let Ok(txt) = fs::read_to_string(sp)
    {
        first_run = false;
        for line in txt.lines() {
            if line.trim().is_empty() {
                continue;
            }
            if let Some((path, _)) = line.split_once('|') {
                previous_entries.insert(path.to_owned(), line.to_owned());
            }
        }
    }

    let language_note = get_language_choice_reminder(
        input,
        &input_val,
        client_str,
        cwd,
        state_dir.as_deref(),
        &current_entries,
    );
    let telegram_note =
        get_telegram_bot_reminder(input, &input_val, client_str, cwd, state_dir.as_deref());
    let apk_reverse_note =
        get_apk_reverse_reminder(input, &input_val, client_str, cwd, state_dir.as_deref());
    let mut research_note = String::new();
    if event_name == "UserPromptSubmit"
        && test_explicit_research_prompt(input.prompt.as_deref().unwrap_or(""))
        && let Some(ref dir) = state_dir
    {
        let note = get_research_workflow_reminder(false);
        let cpath = dir.join(format!(
            "RulesCheck-research-{client_str}-{project_key}.claims.json"
        ));
        let fp = short_hash(&format!(
            "{}|{}",
            input.prompt.as_deref().unwrap_or("").trim(),
            note
        ));
        if let Ok(c) =
            invoke_delivery_claim(&cpath, &get_delivery_identity(&input_val), &fp, -1, false)
            && c.admitted
        {
            research_note = note.to_owned();
        }
    }

    let mut new_files = Vec::new();
    let mut changed_files = Vec::new();
    let mut removed_files = Vec::new();
    for (p, line) in &current_entries {
        match previous_entries.get(p) {
            None => new_files.push(p.clone()),
            Some(prev) if prev != line => changed_files.push(p.clone()),
            _ => {}
        }
    }
    for p in previous_entries.keys() {
        if !current_entries.contains_key(p) {
            removed_files.push(p.clone());
        }
    }

    let mut deep_debug = false;
    let mut final_closure = false;
    if event_name == "UserPromptSubmit" {
        let prompt = input.prompt.as_deref().unwrap_or("");
        deep_debug = Regex::new(r"(?i)(^|\s)::deep-debug([\s.,;:!?]|$)")
            .ok()
            .is_some_and(|re| re.is_match(prompt));
        final_closure = Regex::new(r"(?i)\A\s*::final-closure(?:[\s.,;:!?]|\z)")
            .ok()
            .is_some_and(|re| re.is_match(prompt));
    }

    let dd_state = state_dir
        .as_ref()
        .map(|d| d.join(format!("RulesCheck-dd-{client_str}-{project_key}.txt")));
    let closure_state = state_dir
        .as_ref()
        .map(|d| d.join(format!("RulesCheck-closure-{client_str}-{project_key}.txt")));
    if final_closure
        && !session_id.is_empty()
        && let Some(ref cp) = closure_state
        && fs::read_to_string(cp)
            .ok()
            .is_some_and(|s| s.trim() == session_id)
    {
        final_closure = false;
    }
    if deep_debug
        && !session_id.is_empty()
        && let Some(ref dp) = dd_state
        && fs::read_to_string(dp)
            .ok()
            .is_some_and(|s| s.trim() == session_id)
    {
        deep_debug = false;
    }

    let rules_moved = first_run
        || !new_files.is_empty()
        || !changed_files.is_empty()
        || !removed_files.is_empty();
    let anything_changed = !rules_moved
        && !deep_debug
        && !final_closure
        && language_note.is_empty()
        && research_note.is_empty()
        && telegram_note.is_empty()
        && apk_reverse_note.is_empty()
        && ts_advice.is_empty();
    if anything_changed
        || (first_run
            && current_entries.is_empty()
            && language_note.is_empty()
            && research_note.is_empty()
            && telegram_note.is_empty()
            && apk_reverse_note.is_empty()
            && ts_advice.is_empty())
    {
        return receipt.finish(silent_output(event_name, Some(client_id)));
    }

    let (policy_name, ponytail_ref) = if client_str == "codex" {
        (
            "skill-policy-codex-optimized.md",
            "verified installed ponytail-audit (this client's supported invocation)",
        )
    } else {
        ("skill-policy.md", "/ponytail:ponytail-audit (native)")
    };

    let mut lines = Vec::new();
    for note in [
        &language_note,
        &research_note,
        &telegram_note,
        &apk_reverse_note,
    ] {
        if !note.is_empty() {
            lines.push(note.clone());
        }
    }
    if rules_moved {
        if first_run {
            lines.push(format!(
                "RULES CHECK ({client_str}): first check; read FULL only the owners the router routes for THIS task; do not pre-read others:"
            ));
        } else {
            lines.push(format!(
                "RULES CHECK ({client_str}): rules changed; read new/changed files BEFORE work:"
            ));
            for p in &new_files {
                lines.push(format!("- NEW: {p}"));
            }
            for p in &changed_files {
                lines.push(format!("- CHANGED: {p}"));
            }
            for p in &removed_files {
                lines.push(format!("- REMOVED: {p} (no longer applies)"));
            }
            if !current_entries.is_empty() {
                lines.push("Route complete registry by task:".to_owned());
            }
        }
        for (label, dir_str) in rule_sets {
            if dir_str.is_empty() {
                continue;
            }
            let prefix = format!("{}\\", dir_str.trim_end_matches(['\\', '/']));
            let names: Vec<String> = current_entries
                .keys()
                .filter(|k| {
                    k.to_ascii_lowercase()
                        .starts_with(&prefix.to_ascii_lowercase())
                })
                .filter_map(|k| k.get(prefix.len()..).map(str::to_owned))
                .collect();
            if !names.is_empty() {
                lines.push(format!("- {label} ({dir_str}): {}", names.join(", ")));
            }
        }
        lines.push(format!(
            "Skill policy routing: active client = {client_str} -> load ONLY {policy_name} as the skill policy; never load other."
        ));
        lines.push("UTF-8: explicit strict I/O, BOM separate. Exception: path/scope/encoding/reason/forcing system and compatibility proof.".to_owned());
        if let Ok(suf_re) = Regex::new(r"\s\(\d+\)\.md$") {
            let suffixed: BTreeSet<String> = current_entries
                .keys()
                .filter_map(|k| Path::new(k).file_name().and_then(|n| n.to_str()))
                .filter(|n| suf_re.is_match(n))
                .map(str::to_owned)
                .collect();
            if !suffixed.is_empty() {
                let list: Vec<String> = suffixed.into_iter().collect();
                lines.push(format!(
                    "WARNING: version-suffixed copies, NOT canonical; use installed canonical names:{}",
                    list.join(", ")
                ));
            }
        }
        lines.push("Routed owners: read FULL first; \"Rules applied\" = read files.".to_owned());
        lines.push(RULES_REQUIREMENT.to_owned());
    }
    if deep_debug {
        lines.push(format!(
            "RULES CHECK ({client_str}): BEFORE ::deep-debug read WORKFLOWS.md Deep Debug/skill-policy-deep-debug.md/CODEWORDS.md FULL, EVERY bug/phase."
        ));
        lines.push(
            "- Bounded. End with # **DEEP DEBUG: COMPLETE** or # **DEEP DEBUG: BLOCKED**."
                .to_owned(),
        );
        lines.push(
            "- Ledger first: verify/reject/defer/block each item; goal is human-only.".to_owned(),
        );
        lines.push("- ::multi-agent: independent streams, unified proof; no nesting.".to_owned());
        lines.push(format!(
            "After proof: {ponytail_ref} ONCE, safe cuts/targeted checks/final proof only."
        ));
    }
    if final_closure {
        lines.push("::final-closure: WORKFLOWS.md Final Project Closure FULL. End with # **FINAL CLOSURE: COMPLETE** or # **FINAL CLOSURE: BLOCKED**.".to_owned());
    }
    if deep_debug || final_closure {
        lines.push("Verdict: bold H1, plain LTR (no RLM/RLI/PDI), exactly two blank lines before and after.".to_owned());
    }

    if let Some(ref dir) = state_dir
        && (rules_moved || ((deep_debug || final_closure) && !session_id.is_empty()))
        && fs::create_dir_all(dir).is_ok()
    {
        if rules_moved && let Some(ref sp) = state_path {
            let body: Vec<&str> = current_entries.values().map(String::as_str).collect();
            let _ = fs::write(sp, body.join("\n"));
        }
        if deep_debug
            && !session_id.is_empty()
            && let Some(ref dp) = dd_state
        {
            let _ = fs::write(dp, session_id);
        }
        if final_closure
            && !session_id.is_empty()
            && let Some(ref cp) = closure_state
        {
            let _ = fs::write(cp, session_id);
        }
    }

    if !ts_advice.is_empty() {
        lines.push(std::mem::take(&mut ts_advice));
    }
    receipt.finish(message_output(
        event_name,
        HookResultKind::Context,
        HOOK_NAME,
        lines.join("\n"),
        Some(client_id),
    ))
}
