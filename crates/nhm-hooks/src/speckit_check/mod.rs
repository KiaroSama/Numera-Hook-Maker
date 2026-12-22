//! Port of `hooks/Speckit-Check/` (`_speckitclass.ps1` + `Speckit-Check.ps1`).

mod classify;

pub use classify::{SpecKitClassFinding, get_spec_kit_class_finding, test_spec_kit_typed_prompt};

use classify::{lexical_full, resolve_under_cwd, root_prefix_with_sep};

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use nhm_core::clock::Utc;
use nhm_core::hash::short_hash;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use nhm_protocol::evidence::{
    TranscriptEventKind, get_transcript_tool_evidence, test_new_gate_fingerprint,
};
use nhm_protocol::receipts::{complete_stop_gate_receipt, start_stop_gate_receipt};
use nhm_protocol::reply_lang::get_reply_language_line;
use nhm_protocol::scope::test_project_changing_prompt;
use nhm_protocol::stop_ledger::{
    get_stop_agent_key, register_stop_block_ledger, test_stop_stand_down_ledger,
};
use nhm_protocol::stop_ledger_closing::{
    get_stop_finalization_clause, test_task_summary_already_published,
};
use regex::Regex;
use serde_json::Value;

const DEFAULT_MAX_TRANSCRIPT_BYTES: u64 = 20_000_000;
const REFRESH_DATE_MAX_BYTES: u64 = 1_048_576;

fn verified_feature(path: &Path, root: &Path) -> bool {
    use nhm_protocol::scope::is_reparse_or_symlink;
    if !path.is_dir() || root.ancestors().any(is_reparse_or_symlink) || is_reparse_or_symlink(path)
    {
        return false;
    }
    let (Ok(effective), Ok(root)) = (fs::canonicalize(path), fs::canonicalize(root)) else {
        return false;
    };
    if effective.parent() != Some(root.as_path()) {
        return false;
    }
    ["spec.md", "tasks.md"]
        .iter()
        .all(|name| !is_reparse_or_symlink(&path.join(name)))
}

fn state_dir() -> Option<PathBuf> {
    let base = std::env::var("LOCALAPPDATA")
        .ok()
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .or_else(dirs::data_local_dir)?;
    Some(base.join("HookMaker").join("state"))
}

fn read_speckit_env() -> HashMap<String, String> {
    crate::common::read_hook_env_for("Speckit-Check")
}

fn build_block_output(
    input_val: &Value,
    event_name: &str,
    fingerprint: &str,
    raw_msg: String,
    condition: &str,
    client: Option<ClientId>,
) -> HookOutput {
    let admit = register_stop_block_ledger(input_val, "Speckit-Check", false, fingerprint);
    if !admit.admitted {
        return silent_out(event_name, client);
    }
    let mut text = raw_msg;
    let clause = get_stop_finalization_clause(input_val);
    if !clause.trim().is_empty() {
        text.push('\n');
        text.push_str(&clause);
    }
    text.push_str(&get_reply_language_line(Some(input_val), "\n"));
    let _ = get_stop_agent_key(input_val);
    let _ = test_task_summary_already_published(input_val);
    let mut out = HookOutput::new(event_name, HookResultKind::Block)
        .with_hook_name("Speckit-Check")
        .with_condition(condition)
        .with_reason(text.clone())
        .with_message(text);
    if let Some(c) = client {
        out = out.with_client(c);
    }
    out
}

fn silent_out(event_name: &str, client: Option<ClientId>) -> HookOutput {
    let mut out = HookOutput::new(event_name, HookResultKind::Silent);
    if let Some(c) = client {
        out = out.with_client(c);
    }
    out
}

fn run_stop(
    input: &HookInput,
    input_val: &Value,
    cwd: &str,
    event_name: &str,
    client: Option<ClientId>,
) -> HookOutput {
    let receipt = start_stop_gate_receipt(input_val, "Speckit-Check");
    let mut is_block = false;
    let out = (|| -> HookOutput {
        let is_cont = input.stop_hook_active.unwrap_or(false);
        if test_stop_stand_down_ledger(input_val, "Speckit-Check", is_cont) {
            return silent_out(event_name, client);
        }
        let transcript_path = input.transcript_path.as_deref().unwrap_or("");
        if transcript_path.trim().is_empty() {
            return silent_out(event_name, client);
        }
        let cfg = read_speckit_env();
        let max_bytes = cfg
            .get("MAX_TRANSCRIPT_BYTES")
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&v| v >= 100_000)
            .unwrap_or(DEFAULT_MAX_TRANSCRIPT_BYTES);

        let evidence = get_transcript_tool_evidence(Path::new(transcript_path), max_bytes);
        if !evidence.ok || evidence.partial {
            return silent_out(event_name, client);
        }

        if let Some(finding) = get_spec_kit_class_finding(input_val, &evidence.events, cwd) {
            if finding.kind == "order" {
                if test_new_gate_fingerprint("SpeckitOrder", cwd, &finding.fingerprint) {
                    let msg = format!(
                        "SPECKIT CHECK: {} edited before speckit-implement; start edits there.",
                        finding.detail
                    );
                    let res = build_block_output(
                        input_val,
                        event_name,
                        &finding.fingerprint,
                        msg,
                        "advisory",
                        client,
                    );
                    is_block = res.kind == HookResultKind::Block;
                    return res;
                }
            } else if test_new_gate_fingerprint("SpeckitClass", cwd, &finding.fingerprint) {
                let msg = match finding.kind.as_str() {
                    "missing" => format!(
                        "SPECKIT CHECK: {} edited file(s), no Spec Kit line. Add \"Spec Kit: CHAIN (<route>)\" or \"Spec Kit: EXEMPT (question | review | small)\".",
                        finding.edit_count
                    ),
                    "exempt" => format!(
                        "SPECKIT CHECK: EXEMPT contradicted ({}). Reclassify as CHAIN and run chain, or fix line.",
                        finding.detail
                    ),
                    _ => "SPECKIT CHECK: CHAIN has no speckit-* step or specs/ write. Run chain or fix line.".to_owned(),
                };
                let res = build_block_output(
                    input_val,
                    event_name,
                    &finding.fingerprint,
                    msg,
                    "required-workflow",
                    client,
                );
                is_block = res.kind == HookResultKind::Block;
                return res;
            }
        }

        let Some(root) = root_prefix_with_sep(cwd) else {
            return silent_out(event_name, client);
        };
        let root_lower = root.to_ascii_lowercase();
        let own_re = Regex::new(r"(?im)^[ \t-]*(?:SPECKIT CHECK|Speckit-Check:)").ok();
        let speckit_skill_re = Regex::new(r"(?i)(^|:)speckit-").ok();
        let chain_dir_re = Regex::new(r"^(?i)(specs|\.specify)[\\/]").ok();
        let ignored_re = Regex::new(r"^(?i)(\.ai|\.claude|plans)[\\/]").ok();

        let mut change_prompts: Vec<String> = Vec::new();
        let mut edited: HashSet<String> = HashSet::new();
        let mut chain_ran = false;

        for ev in &evidence.events {
            match ev.kind {
                TranscriptEventKind::Prompt => {
                    let is_own = own_re.as_ref().is_some_and(|re| re.is_match(&ev.value));
                    if !is_own && test_project_changing_prompt(&ev.value) {
                        change_prompts.push(ev.value.clone());
                    }
                }
                TranscriptEventKind::Skill => {
                    if speckit_skill_re
                        .as_ref()
                        .is_some_and(|re| re.is_match(&ev.value))
                    {
                        chain_ran = true;
                    }
                }
                TranscriptEventKind::Write => {
                    let Some(full) = resolve_under_cwd(&ev.value, cwd) else {
                        continue;
                    };
                    if !full.to_ascii_lowercase().starts_with(&root_lower) {
                        continue;
                    }
                    let relative = &full[root.len()..];
                    if chain_dir_re
                        .as_ref()
                        .is_some_and(|re| re.is_match(relative))
                    {
                        chain_ran = true;
                    } else if !ignored_re.as_ref().is_some_and(|re| re.is_match(relative)) {
                        edited.insert(full.to_ascii_lowercase());
                    }
                }
                _ => {}
            }
        }

        if change_prompts.is_empty() || chain_ran || edited.len() < 3 {
            return silent_out(event_name, client);
        }

        let session_id = input.session_id.as_deref().unwrap_or("");
        let mut hashes: Vec<String> = change_prompts.iter().map(|p| short_hash(p)).collect();
        hashes.sort();
        let fp = short_hash(&format!("{session_id}|{}", hashes.join(",")));

        if let Some(dir) = state_dir() {
            let gate_path = dir.join(format!(
                "SpeckitCheck-gate-{}.txt",
                nhm_protocol::stop_ledger::get_ascii_folded_local_project_key(cwd)
            ));
            if let Ok(prev) = fs::read_to_string(&gate_path)
                && prev.trim() == fp
            {
                return silent_out(event_name, client);
            }
            let _ = fs::create_dir_all(&dir);
            let _ = fs::write(&gate_path, &fp);
        }

        let ws_re = Regex::new(r"\s+").ok();
        let mut first_prompt = ws_re
            .map(|re| re.replace_all(&change_prompts[0], " ").into_owned())
            .unwrap_or_else(|| change_prompts[0].clone());
        if first_prompt.chars().count() > 120 {
            let truncated: String = first_prompt.chars().take(120).collect();
            first_prompt = format!("{truncated}...");
        }
        let block_msg = format!(
            "SPECKIT CHECK: request \"{first_prompt}\" edited {} files; no speckit-* step or specs/ write in transcript.\nRun the Spec Kit chain (global-spec-kit-rules.md FULL) or state the exemption.",
            edited.len()
        );
        let res = build_block_output(
            input_val,
            event_name,
            &fp,
            block_msg,
            "required-workflow",
            client,
        );
        is_block = res.kind == HookResultKind::Block;
        res
    })();

    if receipt.is_some() {
        complete_stop_gate_receipt(receipt.as_ref(), is_block);
    }
    out
}

fn check_monthly_refresh(cwd: &str, project_key: &str, sdir: Option<&Path>) -> Option<String> {
    let commands_path = Path::new(cwd).join(".ai").join("COMMANDS.md");
    let mut last_refresh: Option<Utc> = None;
    if commands_path.is_file() {
        let meta = fs::metadata(&commands_path).ok()?;
        if meta.len() > REFRESH_DATE_MAX_BYTES {
            return None;
        }
        let content = fs::read_to_string(&commands_path).ok()?;
        let trigger_re =
            Regex::new(r"(?i)spec[ -]?kit refresh|specify integration upgrade").ok()?;
        let date_re = Regex::new(r"\b(\d{4}-\d{2}-\d{2})\b").ok()?;
        for line in content.lines() {
            if !trigger_re.is_match(line) {
                continue;
            }
            for caps in date_re.captures_iter(line) {
                if let Some(dt) = Utc::midnight(&caps[1])
                    && last_refresh.is_none_or(|cur| dt > cur)
                {
                    last_refresh = Some(dt);
                }
            }
        }
    }

    let today = Utc::now().timestamp().div_euclid(86_400);
    let due = match last_refresh {
        None => true,
        Some(dt) => today - dt.timestamp().div_euclid(86_400) >= 30,
    };
    if !due {
        return None;
    }

    let recorded = last_refresh
        .map(|d| d.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| "none".to_owned());
    let refresh_key = short_hash(&format!("{}|{recorded}", cwd.to_ascii_lowercase()));

    if let Some(dir) = sdir {
        let rpath = dir.join(format!("SpeckitCheck-refresh-{project_key}.txt"));
        if let Ok(prev) = fs::read_to_string(&rpath)
            && prev.trim() == refresh_key
        {
            return None;
        }
        let _ = fs::create_dir_all(dir);
        let _ = fs::write(&rpath, &refresh_key);
    }

    Some(format!(
        "Refresh: `specify integration status` -> `specify integration upgrade <key>` EACH -> `specify extension update`; date .ai/COMMANDS.md `Spec Kit refresh: YYYY-MM-DD` (last: {recorded}). NEVER `--force`."
    ))
}

/// Executes `Speckit-Check` for the supplied hook input and resolved client.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let raw_event = input.hook_event_name.as_deref().unwrap_or("").trim();
    let event_name = if raw_event.is_empty() {
        "SessionStart"
    } else {
        raw_event
    };
    if !matches!(event_name, "SessionStart" | "UserPromptSubmit" | "Stop") {
        return silent_out(event_name, client);
    }
    let cwd = input.cwd.as_deref().unwrap_or("");
    if cwd.trim().is_empty() || !Path::new(cwd).is_dir() {
        return silent_out(event_name, client);
    }

    let input_val = input.to_value();
    if event_name == "Stop" {
        return run_stop(input, &input_val, cwd, event_name, client);
    }

    if event_name == "UserPromptSubmit" {
        let prompt = input
            .prompt
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| input.extra.get("user_prompt").and_then(Value::as_str))
            .unwrap_or("");
        if !test_project_changing_prompt(prompt) {
            return silent_out(event_name, client);
        }
    }

    let specify_dir = Path::new(cwd).join(".specify");
    let has_infra = specify_dir.is_dir();
    let has_constitution = specify_dir.join("memory").join("constitution.md").is_file();

    let specs_dir = Path::new(cwd).join("specs");
    let mut newest_feature = String::new();
    let mut newest_tasks_utc: Option<Utc> = None;
    let mut feature_from_pointer = false;
    let mut specs_readable = true;

    let pointer_path = specify_dir.join("feature.json");
    if pointer_path.is_file()
        && let Ok(raw) = fs::read_to_string(&pointer_path)
        && let Ok(pointer) =
            serde_json::from_str::<Value>(raw.strip_prefix('\u{feff}').unwrap_or(&raw))
        && let Some(named_raw) = pointer.get("feature_directory").and_then(Value::as_str)
        && !named_raw.trim().is_empty()
    {
        let p = Path::new(named_raw);
        let candidate = if p.is_absolute() {
            p.to_path_buf()
        } else {
            Path::new(cwd).join(p)
        };
        if let (Some(full_cand), Some(full_specs)) =
            (lexical_full(&candidate), lexical_full(&specs_dir))
        {
            let cand_path = Path::new(full_cand.trim_end_matches(['\\', '/']));
            let specs_clean = full_specs.trim_end_matches(['\\', '/']);
            if let Some(parent) = cand_path.parent()
                && (if cfg!(windows) {
                    parent.to_string_lossy().eq_ignore_ascii_case(specs_clean)
                } else {
                    parent == Path::new(specs_clean)
                })
                && verified_feature(cand_path, &specs_dir)
                && cand_path.join("spec.md").is_file()
                && let Some(leaf) = cand_path.file_name()
            {
                newest_feature = leaf.to_string_lossy().into_owned();
                feature_from_pointer = true;
                let tasks_ptr = cand_path.join("tasks.md");
                newest_tasks_utc = fs::metadata(&tasks_ptr)
                    .or_else(|_| fs::metadata(cand_path))
                    .ok()
                    .and_then(|m| m.modified().ok())
                    .map(Utc::from);
            }
        }
    }

    if !feature_from_pointer && specs_dir.is_dir() {
        match fs::read_dir(&specs_dir) {
            Err(_) => {
                specs_readable = false;
                newest_feature.clear();
                newest_tasks_utc = None;
            }
            Ok(entries) => {
                for entry in entries.flatten() {
                    let path = entry.path();
                    if !verified_feature(&path, &specs_dir) || !path.join("spec.md").is_file() {
                        continue;
                    }
                    let tasks_path = path.join("tasks.md");
                    let stamp = fs::metadata(&tasks_path)
                        .or_else(|_| entry.metadata())
                        .ok()
                        .and_then(|m| m.modified().ok())
                        .map(Utc::from);
                    if let Some(dt) = stamp
                        && newest_tasks_utc.is_none_or(|cur| dt > cur)
                    {
                        newest_tasks_utc = Some(dt);
                        newest_feature = entry.file_name().to_string_lossy().into_owned();
                    }
                }
            }
        }
    }

    let mut open_tasks: i64 = -1;
    if !newest_feature.is_empty() {
        let tasks_path = specs_dir.join(&newest_feature).join("tasks.md");
        if tasks_path.is_file()
            && let Ok(meta) = fs::metadata(&tasks_path)
            && meta.len() <= REFRESH_DATE_MAX_BYTES
            && let Ok(text) = fs::read_to_string(&tasks_path)
            && let Ok(re) = Regex::new(r"(?m)^\s*- \[ \]")
        {
            open_tasks = re
                .find_iter(text.strip_prefix('\u{feff}').unwrap_or(&text))
                .count() as i64;
        }
    }

    let feature_label = if feature_from_pointer {
        "Active feature (.specify/feature.json)"
    } else {
        "Newest feature here (navigation only, no active-feature pointer or ownership claim)"
    };

    let lead = if !specs_readable {
        "- Specs unreadable: route UNKNOWN; inspect.".to_owned()
    } else if !has_infra {
        "- No .specify/: speckit-init -> speckit-constitution.".to_owned()
    } else if newest_feature.is_empty() {
        let mut s = "- .specify/ without feature spec: full chain from speckit-specify.".to_owned();
        if !has_constitution {
            s.push_str(" Missing constitution: speckit-constitution FIRST.");
        }
        s
    } else if open_tasks < 0 {
        format!(
            "- {feature_label}: specs/{newest_feature} tasks.md unreadable -> speckit-converge."
        )
    } else if open_tasks > 0 {
        format!(
            "- {feature_label}: specs/{newest_feature} - its tasks.md still has {open_tasks} unchecked -> speckit-implement; NEW requests: intake first."
        )
    } else {
        format!(
            "- {feature_label}: specs/{newest_feature} tasks checked. New work: new feature; doubt: speckit-converge."
        )
    };

    let note = format!(
        "{lead}\nSpeckit-Check: advisory; behavior: specify->clarify->plan->tasks->analyze->implement; bug: diagnose->converge->implement. Delta: IDs/AC, amend artifacts, refresh gates. Follow scripts/gates; ask unknowns. Newest!=owner; other-project needs consent. global-spec-kit-rules.md/global-project-lifecycle-rules.md FULL; read-only/typo exempt."
    );

    let session_id = input.session_id.as_deref().unwrap_or("");
    let project_key = nhm_protocol::stop_ledger::get_ascii_folded_local_project_key(cwd);
    let stamp = newest_tasks_utc.map(|d| d.utc_nanos()).unwrap_or_default();
    let request_key = if event_name == "UserPromptSubmit" {
        let p = input
            .prompt
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .or_else(|| input.extra.get("user_prompt").and_then(Value::as_str))
            .unwrap_or("");
        short_hash(p)
    } else {
        String::new()
    };

    let fp = short_hash(&format!(
        "{session_id}|{event_name}|{cwd}|{has_infra}|{has_constitution}|{newest_feature}|{stamp}|{open_tasks}|{request_key}|{note}"
    ));
    let sdir = state_dir();
    let state_path = sdir
        .as_ref()
        .map(|d| d.join(format!("SpeckitCheck-{project_key}.txt")));
    let mut route_due = true;
    if let Some(ref sp) = state_path
        && let Ok(prev) = fs::read_to_string(sp)
        && prev.trim() == fp
    {
        route_due = false;
    }

    let refresh_line = if has_infra {
        check_monthly_refresh(cwd, &project_key, sdir.as_deref())
    } else {
        None
    };

    if !route_due && refresh_line.is_none() {
        return silent_out(event_name, client);
    }

    let mut message = String::new();
    if route_due {
        if let Some(ref dir) = sdir
            && let Some(ref sp) = state_path
        {
            let _ = fs::create_dir_all(dir);
            let _ = fs::write(sp, &fp);
        }
        message = note;
    }
    if let Some(ref rline) = refresh_line {
        if !message.is_empty() {
            message.push('\n');
        }
        message.push_str(rline);
    }

    let mut out = HookOutput::new(event_name, HookResultKind::Context)
        .with_hook_name("Speckit-Check")
        .with_message(message);
    if let Some(c) = client {
        out = out.with_client(c);
    }
    out
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/speckit_refresh.rs"]
mod coverage_refresh;
