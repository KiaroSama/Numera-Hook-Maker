//! Port of `hooks/Graph-Update-Check/` (`Graph-Update-Check.ps1` + `_markdownwork.ps1`).

use std::fs;
use std::path::Path;
use std::time::Instant;

use nhm_core::clock::{Duration, Utc};
use nhm_core::git_meta::get_latest_work_time_utc;
use nhm_protocol::client::{ClientId, HookInput, HookOutput};
use nhm_protocol::evidence::{
    TranscriptEventKind, get_structural_refresh_finding, get_transcript_tool_evidence,
};

use crate::common::{
    GateReceiptGuard, StopTarget, hookmaker_state_dir, read_hook_env_for, silent_output,
    stop_block_output, test_stop_stand_down,
};

const HOOK_NAME: &str = "Graph-Update-Check";
const MARKDOWN_WORK_NAMED: &[&str] = &[".ai", "specs", ".specify", "plans"];
const MARKDOWN_WORK_SKIP: &[&str] = &[
    "node_modules",
    ".venv",
    "venv",
    "dist",
    "build",
    "coverage",
    "logs",
    ".codebase-memory",
    "graphify-out",
    ".git",
    ".claude",
    ".codex",
    ".agents",
    ".kiro",
    ".cursor",
    ".cline",
    ".ignoreme",
    ".playwright-mcp",
];

fn test_markdown_work_skipped(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    MARKDOWN_WORK_SKIP.contains(&lower.as_str()) || lower.starts_with(".ci-")
}

struct MarkdownScan {
    newest: Option<Utc>,
    count: usize,
    partial: bool,
}

fn scan_markdown_folder(
    root: &Path,
    max_depth: usize,
    clock: Instant,
    budget_ms: u64,
    files_left: &mut usize,
) -> MarkdownScan {
    let mut newest: Option<Utc> = None;
    let mut count = 0usize;
    let mut partial = false;
    let mut stack = vec![(root.to_path_buf(), 0usize)];

    while let Some((dir, depth)) = stack.pop() {
        if clock.elapsed().as_millis() > u128::from(budget_ms) || *files_left == 0 {
            partial = true;
            break;
        }
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink()) {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                let name = entry.file_name().to_string_lossy().into_owned();
                if depth < max_depth && !test_markdown_work_skipped(&name) {
                    stack.push((path, depth + 1));
                }
                continue;
            }
            if path.extension().and_then(|e| e.to_str()) != Some("md") {
                continue;
            }
            if *files_left == 0 {
                partial = true;
                break;
            }
            count += 1;
            *files_left -= 1;
            if let Ok(meta) = entry.metadata()
                && let Ok(mod_time) = meta.modified()
            {
                let dt: Utc = mod_time.into();
                if newest.is_none_or(|cur| dt > cur) {
                    newest = Some(dt);
                }
            }
        }
    }

    MarkdownScan {
        newest,
        count,
        partial,
    }
}

fn get_markdown_work_time(project_root: &Path) -> Option<Utc> {
    let clock = Instant::now();
    let mut files_left = 5000usize;
    let mut newest: Option<Utc> = None;

    let Ok(entries) = fs::read_dir(project_root) else {
        return None;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if fs::symlink_metadata(&path).is_ok_and(|m| m.file_type().is_symlink())
            || !entry.file_type().is_ok_and(|ft| ft.is_dir())
        {
            continue;
        }
        let name_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
        let named = MARKDOWN_WORK_NAMED.contains(&name_lower.as_str());
        if !named && test_markdown_work_skipped(&name_lower) {
            continue;
        }
        let scan = scan_markdown_folder(&path, 4, clock, 2000, &mut files_left);
        if (named || scan.count >= 10)
            && let Some(dt) = scan.newest
            && newest.is_none_or(|cur| dt > cur)
        {
            newest = Some(dt);
        }
        if scan.partial {
            break;
        }
    }
    newest
}

/// Executes `Graph-Update-Check` for the supplied hook input and resolved client.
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

    let guard = GateReceiptGuard::start(input, HOOK_NAME);
    if test_stop_stand_down(input, HOOK_NAME) {
        return guard.finish(silent_output(event_name, client));
    }

    let cwd = input.cwd_str();
    let root = Path::new(cwd);
    if cwd.trim().is_empty() || !root.is_dir() {
        return guard.finish(silent_output(event_name, client));
    }
    let graph_path = root.join("graphify-out").join("graph.json");
    if !graph_path.is_file() {
        return guard.finish(silent_output(event_name, client));
    }

    let config = read_hook_env_for(HOOK_NAME);
    let lifecycle_note = " BEFORE update/cleanup: graphify.md/graphify-markdown.md FULL. Loss: restore; retain active/evidence/unknown. Hook deletes nothing.";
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
                &TranscriptEventKind::Shell,
                r#"(?i)\bgraphify(?:\.exe)?["']?\s+(?:update|extract)\b|\bgraphify(?:\.exe)?["']?\s+\.(?:\s|$|[;&|])"#,
                "Graph",
                r"(?im)^[ \t-]*GRAPH UPDATE CHECK",
            )
        {
            let client_label = nhm_protocol::client::client_label(
                client.or_else(nhm_protocol::client::get_hook_client_id),
            );
            let gate_marker = hookmaker_state_dir().map(|dir| {
                (
                    dir.join(format!(
                        "GraphUpdateCheck-gate-{client_label}-{}.txt",
                        nhm_protocol::stop_ledger::get_ascii_folded_local_project_key(cwd)
                    )),
                    finding.fingerprint.clone(),
                )
            });
            if gate_marker.as_ref().is_some_and(|(path, fp)| {
                fs::read_to_string(path).is_ok_and(|seen| seen.trim() == fp)
            }) {
                return guard.finish(silent_output(event_name, client));
            }
            let block_msg = format!(
                "GRAPH UPDATE CHECK: request \"{}\" edited {} project files; no graphify update after the last edit.\nRun `graphify update .` (local AST), or `Graph: not refreshed - <reason>`.{lifecycle_note}",
                finding.first_prompt, finding.edit_count
            );
            return guard.finish(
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

    let cooldown_minutes = config
        .get("COOLDOWN_MINUTES")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|&v| (0..=10080).contains(&v))
        .unwrap_or(60);

    let state_dir = hookmaker_state_dir();
    let client_label = nhm_protocol::client::client_label(
        client.or_else(nhm_protocol::client::get_hook_client_id),
    );
    let state_path = state_dir.as_ref().map(|d| {
        d.join(format!(
            "GraphUpdateCheck-{client_label}-{}.txt",
            nhm_protocol::stop_ledger::get_ascii_folded_local_project_key(cwd)
        ))
    });
    if let Some(ref sp) = state_path
        && let Ok(txt) = fs::read_to_string(sp)
        && let Ok(dt) = Utc::parse_from_rfc3339(txt.trim())
        && (Utc::now() - dt).as_mins() < cooldown_minutes
    {
        return guard.finish(silent_output(event_name, client));
    }

    let work_time = get_latest_work_time_utc(cwd);
    let md_time = get_markdown_work_time(root);
    let Some(graph_mtime) = fs::metadata(&graph_path)
        .ok()
        .and_then(|m| m.modified().ok())
    else {
        return guard.finish(silent_output(event_name, client));
    };
    let graph_time: Utc = graph_mtime.into();
    let threshold = graph_time + Duration::from_mins(2);

    let code_stale = work_time.is_some_and(|w| w > threshold);
    let md_stale = md_time.is_some_and(|m| m > threshold);
    if !code_stale && !md_stale {
        return guard.finish(silent_output(event_name, client));
    }

    let md_note = if md_stale && (!code_stale || md_time > work_time) {
        "Covered Markdown changed beyond Git: graphify update . (local); .ai/: host-agent semantic only, no external model. "
    } else {
        ""
    };
    let reason = format!(
        "GRAPH UPDATE CHECK: graph.json stale. {md_note}Graphed/structural impact: graphify update . (local AST); else explain.{lifecycle_note}"
    );
    guard.finish(
        stop_block_output(
            input,
            StopTarget {
                hook_name: HOOK_NAME,
                event_name,
                finding_fingerprint: "",
                condition: "advisory",
            },
            reason,
            &config,
            client,
        )
        .with_delivery_fingerprint("graph-stale".to_owned())
        .with_delivery_marker(state_path.map(|path| (path, Utc::now().to_rfc3339()))),
    )
}
