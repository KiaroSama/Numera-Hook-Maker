//! Port of `hooks/Cbm-Update-Check/Cbm-Update-Check.ps1`.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use nhm_core::cbm_transcript::{get_cbm_cache_dir, get_cbm_project_db_path, test_cbm_installed};
use nhm_core::clock::Utc;
use nhm_core::git_meta::get_latest_work_time_utc;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use nhm_protocol::evidence::{
    TranscriptEventKind, get_structural_refresh_finding, get_transcript_tool_evidence,
};

use crate::common::{
    GateReceiptGuard, StopTarget, hookmaker_state_dir, message_output, read_hook_env_for,
    silent_output, stop_block_output, test_stop_stand_down,
};

const HOOK_NAME: &str = "Cbm-Update-Check";

fn int_setting(cfg: &HashMap<String, String>, key: &str, default: i64, min: i64, max: i64) -> i64 {
    cfg.get(key)
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|&v| v >= min && v <= max)
        .unwrap_or(default)
}

/// Executes `Cbm-Update-Check` for the supplied hook input and resolved client.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let raw_event = input.hook_event_name.as_deref().unwrap_or("").trim();
    let event_name = if raw_event.is_empty() {
        "Stop"
    } else {
        raw_event
    };
    if !matches!(event_name, "Stop" | "SubagentStop") {
        return silent_output(event_name, client);
    }

    let guard = if event_name == "Stop" {
        Some(GateReceiptGuard::start(input, HOOK_NAME))
    } else {
        None
    };

    let finish = |out: HookOutput| match guard {
        Some(g) => g.finish(out),
        None => out,
    };

    if event_name == "Stop" && test_stop_stand_down(input, HOOK_NAME) {
        return finish(silent_output(event_name, client));
    }

    let cwd = input.cwd_str();
    if cwd.trim().is_empty() || !Path::new(cwd).is_dir() {
        return finish(silent_output(event_name, client));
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
        return finish(silent_output(event_name, client));
    }

    let db_path = get_cbm_project_db_path(cwd.to_owned(), cache_dir)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_default();
    let db_p = Path::new(&db_path);
    let Ok(db_meta) = fs::metadata(db_p) else {
        return finish(silent_output(event_name, client));
    };
    if !db_meta.is_file() {
        return finish(silent_output(event_name, client));
    }

    let input_val = input.to_value();
    if event_name == "Stop" {
        let max_bytes = config
            .get("MAX_TRANSCRIPT_BYTES")
            .and_then(|s| s.parse::<u64>().ok())
            .filter(|&v| v >= 100_000)
            .unwrap_or(20_000_000);
        let transcript = input.transcript_path.as_deref().unwrap_or("");
        let evidence = get_transcript_tool_evidence(Path::new(transcript), max_bytes);
        if evidence.ok
            && !evidence.partial
            && let Some(finding) = get_structural_refresh_finding(
                &input_val,
                &evidence.events,
                &TranscriptEventKind::Cbm,
                r"^index_repository$",
                "CBM",
                r"(?im)^[ \t-]*CBM UPDATE CHECK",
            )
        {
            let client_label = nhm_protocol::client::client_label(
                client.or_else(nhm_protocol::client::get_hook_client_id),
            );
            let gate_marker = hookmaker_state_dir().map(|dir| {
                (
                    dir.join(format!(
                        "CbmUpdateCheck-gate-{client_label}-{}.txt",
                        nhm_protocol::stop_ledger::get_ascii_folded_local_project_key(cwd)
                    )),
                    finding.fingerprint.clone(),
                )
            });
            if gate_marker.as_ref().is_some_and(|(path, fp)| {
                fs::read_to_string(path).is_ok_and(|seen| seen.trim() == fp)
            }) {
                return finish(silent_output(event_name, client));
            }
            let root_json = serde_json::to_string(cwd).unwrap_or_else(|_| "\"\"".to_owned());
            let block_msg = format!(
                "CBM UPDATE CHECK: request \"{}\" edited {} project files; no index_repository after the last edit.\nRun index_repository(repo_path={root_json}, mode=\"moderate\", persistence=true) now, or end the reply with `CBM: not refreshed - <reason>`.",
                finding.first_prompt, finding.edit_count
            );
            return finish(
                stop_block_output(
                    input,
                    StopTarget {
                        hook_name: HOOK_NAME,
                        event_name,
                        finding_fingerprint: &finding.fingerprint,
                        condition: "required-workflow",
                    },
                    block_msg,
                    &config,
                    client,
                )
                .with_delivery_marker(gate_marker),
            );
        }
    }

    if input.stop_hook_active.unwrap_or(false) {
        return finish(silent_output(event_name, client));
    }

    let stale_minutes = int_setting(&config, "STALE_MINUTES", 10, 1, 1440);
    let cooldown_minutes = int_setting(&config, "COOLDOWN_MINUTES", 60, 0, 10080);

    let project_key = nhm_protocol::stop_ledger::get_ascii_folded_local_project_key(cwd);
    let state_dir = hookmaker_state_dir();
    let client_label = nhm_protocol::client::client_label(
        client.or_else(nhm_protocol::client::get_hook_client_id),
    );
    let cooldown_path = state_dir
        .as_ref()
        .map(|d| d.join(format!("CbmUpdateCheck-{client_label}-{project_key}.txt")));
    let now_utc = Utc::now();
    if cooldown_minutes > 0
        && let Some(ref cp) = cooldown_path
        && let Ok(txt) = fs::read_to_string(cp)
        && let Ok(dt) = Utc::parse_from_rfc3339(txt.trim())
        && (now_utc - dt).as_mins() < cooldown_minutes
    {
        return finish(silent_output(event_name, client));
    }

    let Some(work_utc) = get_latest_work_time_utc(cwd) else {
        return finish(silent_output(event_name, client));
    };
    let Ok(db_mtime) = db_meta.modified() else {
        return finish(silent_output(event_name, client));
    };
    let db_utc: Utc = db_mtime.into();
    if (work_utc - db_utc).as_mins() <= stale_minutes {
        return finish(silent_output(event_name, client));
    }

    let root_json = serde_json::to_string(cwd).unwrap_or_else(|_| "\"\"".to_owned());
    let msg = format!(
        "Code newer than index ({} vs {}).\nWatcher UNVERIFIED: lag/absent.\nBefore query: index_status; stale -> index_repository(repo_path={root_json}, mode=\"moderate\", persistence=true).\nStructure only; docs/format/generated exempt.",
        db_utc.format("%Y-%m-%d %H:%M:%S"),
        work_utc.format("%Y-%m-%d %H:%M:%S"),
    );
    finish(
        message_output(
            event_name,
            HookResultKind::Context,
            HOOK_NAME,
            msg.clone(),
            client,
        )
        .with_delivery_fingerprint(msg)
        .with_delivery_marker(cooldown_path.map(|path| (path, now_utc.to_rfc3339()))),
    )
}
