//! Port of `hooks/Ai-Memory-Check/Ai-Memory-Check.ps1`.
//!
//! Checks on `Stop`/`SubagentStop` whether `.ai/memory.md` is missing or older
//! than the newest project work (git commit or dirty file mtime + 2 minutes).

use std::fs;
use std::path::Path;

use nhm_core::clock::{Duration, Utc};
use nhm_core::git_meta::get_latest_work_time_utc;
use nhm_core::hash::short_hash;
use nhm_protocol::client::{ClientId, HookInput, HookOutput};

use crate::common::{
    GateReceiptGuard, StopTarget, hookmaker_state_dir, read_hook_env_for, silent_output,
    stop_block_output, test_stop_stand_down,
};

const DEFAULT_COOLDOWN_MINUTES: i64 = 30;
const MAX_COOLDOWN_MINUTES: i64 = 10_080;

/// Evaluates `Ai-Memory-Check` for the supplied hook payload.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let event_raw = input.event_name_str().trim();
    let event_name = if event_raw.is_empty() {
        "Stop"
    } else {
        event_raw
    };

    let receipt = GateReceiptGuard::start(input, "Ai-Memory-Check");

    if test_stop_stand_down(input, "Ai-Memory-Check") {
        return receipt.finish(silent_output(event_name, client));
    }
    if event_name != "Stop" && event_name != "SubagentStop" {
        return receipt.finish(silent_output(event_name, client));
    }

    let cwd = input.cwd_str();
    if cwd.trim().is_empty() || !Path::new(cwd).is_dir() {
        return receipt.finish(silent_output(event_name, client));
    }
    let ai_dir = Path::new(cwd).join(".ai");
    if !ai_dir.is_dir() {
        return receipt.finish(silent_output(event_name, client));
    }

    let config = read_hook_env_for("Ai-Memory-Check");
    let cooldown_minutes = config
        .get("COOLDOWN_MINUTES")
        .and_then(|raw| raw.trim().parse::<i64>().ok())
        .filter(|&v| (0..=MAX_COOLDOWN_MINUTES).contains(&v))
        .unwrap_or(DEFAULT_COOLDOWN_MINUTES);

    let state_dir = hookmaker_state_dir();
    let state_path = state_dir.as_ref().map(|d| {
        d.join(format!(
            "AiMemoryCheck-{}.txt",
            short_hash(&cwd.to_lowercase())
        ))
    });

    if let Some(ref sp) = state_path
        && sp.is_file()
        && let Ok(raw) = fs::read_to_string(sp)
        && let Ok(last) = Utc::parse_from_rfc3339(raw.trim())
    {
        let elapsed_ms = (Utc::now() - last).as_millis();
        if elapsed_ms < i128::from(cooldown_minutes.saturating_mul(60_000)) {
            return receipt.finish(silent_output(event_name, client));
        }
    }

    let Some(work_time) = get_latest_work_time_utc(cwd) else {
        return receipt.finish(silent_output(event_name, client));
    };

    let memory_path = ai_dir.join("memory.md");
    let reason_why = if !memory_path.is_file() {
        ".ai/ exists; startup router .ai/memory.md missing"
    } else {
        let Ok(meta) = fs::metadata(&memory_path) else {
            return receipt.finish(silent_output(event_name, client));
        };
        let Ok(modified) = meta.modified() else {
            return receipt.finish(silent_output(event_name, client));
        };
        let memory_time: Utc = modified.into();
        if work_time > memory_time + Duration::from_mins(2) {
            ".ai/memory.md is older than the latest project changes"
        } else {
            ""
        }
    };

    if reason_why.is_empty() {
        return receipt.finish(silent_output(event_name, client));
    }

    if let Some(ref dir) = state_dir
        && let Some(ref sp) = state_path
        && fs::create_dir_all(dir).is_ok()
    {
        let _ = fs::write(sp, Utc::now().utc_nanos());
    }

    let existing_files = list_other_ai_markdown_files(&ai_dir);
    let files_clause = if existing_files.is_empty() && memory_path.is_file() {
        "Only memory.md exists; specialized file ONLY for reusable task knowledge.".to_owned()
    } else if existing_files.is_empty() {
        "No Markdown files currently in .ai/.".to_owned()
    } else {
        format!(
            "Other files currently in .ai/: {}.",
            existing_files.join(", ")
        )
    };

    let reason = format!(
        "AI MEMORY CHECK: {reason_why}. BEFORE update/debug notes: ai-context-memory-policy.md/ai-context-memory-details.md FULL. {files_clause} Dedupe/link, memory.md LAST; strict UTF-8. No durable value: explain/no write."
    );

    let out = stop_block_output(
        input,
        StopTarget {
            hook_name: "Ai-Memory-Check",
            event_name,
            finding_fingerprint: "",
            condition: "advisory",
        },
        reason,
        &config,
        client,
    );
    receipt.finish(out)
}

fn list_other_ai_markdown_files(ai_dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(ai_dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .filter_map(|entry| {
            let path = entry.path();
            if !path.is_file() {
                return None;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let is_md = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("md"));
            if !is_md || name.eq_ignore_ascii_case("memory.md") {
                return None;
            }
            Some(name)
        })
        .collect();
    names.sort_by(|a, b| {
        a.to_lowercase()
            .cmp(&b.to_lowercase())
            .then_with(|| a.cmp(b))
    });
    names
}

#[cfg(test)]
mod tests {
    use super::*;
    use nhm_protocol::client::HookResultKind;
    use tempfile::tempdir;

    #[test]
    fn skips_non_stop_events_and_missing_ai_dir() {
        let input = HookInput {
            hook_event_name: Some("UserPromptSubmit".to_owned()),
            ..Default::default()
        };
        let out = execute(&input, Some(ClientId::Codex));
        assert_eq!(out.kind, HookResultKind::Silent);

        let dir = tempdir().ok();
        if let Some(ref d) = dir {
            let stop_input = HookInput {
                hook_event_name: Some("Stop".to_owned()),
                cwd: Some(d.path().to_string_lossy().into_owned()),
                ..Default::default()
            };
            let stop_out = execute(&stop_input, Some(ClientId::Claude));
            assert_eq!(stop_out.kind, HookResultKind::Silent);
        }
    }

    #[test]
    fn lists_other_ai_markdown_files_sorted_excluding_memory() {
        let Ok(dir) = tempdir() else {
            return;
        };
        let _ = fs::write(dir.path().join("memory.md"), "# router");
        let _ = fs::write(dir.path().join("LESSON.md"), "# lesson");
        let _ = fs::write(dir.path().join("CONTEXT.md"), "# context");
        let _ = fs::write(dir.path().join("notes.txt"), "ignored");
        let listed = list_other_ai_markdown_files(dir.path());
        assert_eq!(
            listed,
            vec!["CONTEXT.md".to_owned(), "LESSON.md".to_owned()]
        );
    }
}
