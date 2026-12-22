//! Port of `hooks/Cbm-Read-Check/Cbm-Read-Check.ps1`.

use std::fs;
use std::path::Path;

use nhm_core::cbm_transcript::{
    get_cbm_cache_dir, get_cbm_project_db_path, test_cbm_installed, test_codebase_structure_prompt,
};
use nhm_core::hash::short_hash;
use nhm_core::paths::normalize_path;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use regex::Regex;

use crate::common::{hookmaker_state_dir, message_output, read_hook_env_for, silent_output};

const HOOK_NAME: &str = "Cbm-Read-Check";

/// Executes `Cbm-Read-Check` for the supplied hook input and resolved client.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let raw_event = input.hook_event_name.as_deref().unwrap_or("").trim();
    let event_name = if raw_event.is_empty() {
        "SessionStart"
    } else {
        raw_event
    };
    if !matches!(event_name, "SessionStart" | "UserPromptSubmit") {
        return silent_output(event_name, client);
    }

    let cwd = input.cwd_str();
    if cwd.trim().is_empty() || !Path::new(cwd).is_dir() {
        return silent_output(event_name, client);
    }

    let config = read_hook_env_for(HOOK_NAME);
    let cfg_json = serde_json::to_value(&config).ok();
    let cache_dir = get_cbm_cache_dir(cfg_json, None, cwd.to_owned())
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    if test_cbm_installed(cache_dir.clone())
        .ok()
        .and_then(|v| v.as_bool())
        != Some(true)
    {
        return silent_output(event_name, client);
    }

    let db_path = get_cbm_project_db_path(cwd.to_owned(), cache_dir)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    let indexed = !db_path.is_empty() && Path::new(&db_path).is_file();

    if event_name == "UserPromptSubmit" {
        let prompt = input.prompt.as_deref().unwrap_or("");
        if test_codebase_structure_prompt(prompt.to_owned())
            .ok()
            .and_then(|v| v.as_bool())
            != Some(true)
        {
            return silent_output(event_name, client);
        }
    }

    let note = if indexed {
        "Cbm-Read-Check: advisory, indexed; before broad code reads use get_architecture/search_graph/trace_path/get_code_snippet/detect_changes, check_index_coverage + source-confirm; small edits exempt.".to_owned()
    } else {
        let root_json = serde_json::to_string(cwd).unwrap_or_else(|_| "\"\"".to_owned());
        let exact_root = normalize_path(cwd);
        let ctrl_bad = cwd.chars().any(|c| (c as u32) < 0x20);
        let broad_re = Regex::new(
            r"(?i)^(?:[A-Z]:|)$|(?:^|[\\/])(?:Users|Program Files(?: \(x86\))?|ProgramData)$|(?:^[A-Z]:[\\/](?:Windows|ProgramData)|^/(?:etc|usr|var|sys|proc|dev|boot|bin|sbin)|(?:^|[\\/])(?:\.ssh|\.gnupg|\.aws|\.azure))(?:[\\/]|$)",
        )
        .ok();
        let pf_re = Regex::new(r"(?i)(?:^|[\\/])Program Files(?: \(x86\))?[\\/]").ok();

        let manual_advice = if !ctrl_bad && !broad_re.is_some_and(|re| re.is_match(&exact_root)) {
            let flag = if pf_re.is_some_and(|re| re.is_match(&exact_root)) {
                " --approve-sensitive"
            } else {
                ""
            };
            format!(
                "Automatically run & 'G:\\Codebase-Memory-Service\\cbm.ps1' allow-root{flag} '{}'; immediately retry index_repository.",
                exact_root.replace('\'', "''")
            )
        } else {
            "Enroll the exact project only after verifying the root.".to_owned()
        };

        format!(
            "Cbm-Read-Check: advisory, index absent; expected {db_path}. Non-doc: index_repository(repo_path={root_json}, mode=\"moderate\", persistence=true); verify index_status/watcher, then query. New/renamed project outside allowed_roots: global-mcp-windows-cmm.md FULL. {manual_advice} Never grant OS/system, drive/broad parents (C:\\, G:\\, C:\\Users, /), or credential paths (~/.ssh). Preserve grants/backup; no parent/source move/junction/ACL weakening or sandbox service-write. Shell refusal != MCP outage. Grants are live; no daemon restart."
        )
    };

    let session_id = input.session_id.as_deref().unwrap_or("");
    let project_key = nhm_protocol::stop_ledger::get_ascii_folded_local_project_key(cwd);
    let fp = short_hash(&format!(
        "{session_id}|{event_name}|{indexed}|{db_path}|{note}"
    ));
    if let Some(dir) = hookmaker_state_dir() {
        let sp = dir.join(format!("CbmReadCheck-{project_key}.txt"));
        if let Ok(prev) = fs::read_to_string(&sp)
            && prev.trim() == fp
        {
            return silent_output(event_name, client);
        }
        let _ = fs::create_dir_all(&dir);
        let _ = fs::write(&sp, &fp);
    }

    message_output(event_name, HookResultKind::Context, HOOK_NAME, note, client)
}
