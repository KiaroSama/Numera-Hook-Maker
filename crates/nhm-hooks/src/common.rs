//! Shared helpers for hook modules inside `nhm-hooks`.

use std::collections::HashMap;
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};

use nhm_core::hash::short_hash;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind, get_hook_client_id};
use nhm_protocol::receipts::{
    StartedGateReceipt, complete_stop_gate_receipt, start_stop_gate_receipt,
};
use nhm_protocol::reply_lang::get_reply_language_line;
use nhm_protocol::stop_ledger::{
    get_stop_agent_key, invoke_stop_admission, register_stop_block_ledger,
    test_stop_stand_down_ledger,
};
use nhm_protocol::stop_ledger_closing::get_stop_finalization_clause;
use serde_json::Value;

/// Drops cleanly, recording whether the Stop gate returned a block verdict.
pub struct GateReceiptGuard {
    receipt: Option<StartedGateReceipt>,
}

impl GateReceiptGuard {
    pub fn start(input: &HookInput, hook_name: &str) -> Self {
        let val = input.to_value();
        let receipt = start_stop_gate_receipt(&val, hook_name);
        Self { receipt }
    }

    pub fn finish(mut self, output: HookOutput) -> HookOutput {
        complete_stop_gate_receipt(
            self.receipt.take().as_ref(),
            output.kind == HookResultKind::Block,
        );
        output
    }
}

impl Drop for GateReceiptGuard {
    fn drop(&mut self) {
        if let Some(mut receipt) = self.receipt.take() {
            receipt.crashed = true;
            complete_stop_gate_receipt(Some(&receipt), false);
        }
    }
}

/// Returns `%LOCALAPPDATA%\HookMaker\state` (or XDG/data local fallback).
pub fn hookmaker_state_dir() -> Option<PathBuf> {
    nhm_core::paths::hookmaker_state_dir(dirs::data_local_dir)
}

/// Each native hook invocation runs in its own process. Bind only the verified
/// registration from the launcher, never a path from the incoming event.
static RUNTIME: std::sync::OnceLock<(String, Option<PathBuf>, u64)> = std::sync::OnceLock::new();

pub fn bind_runtime(hook: &str, directory: PathBuf, timeout: u64) {
    let _ = RUNTIME.set((hook.to_owned(), Some(directory), timeout));
}

pub fn bind_invalid_runtime(hook: &str) {
    let _ = RUNTIME.set((hook.to_owned(), None, 0));
}

pub(crate) fn runtime_timeout(hook: &str) -> Option<u64> {
    RUNTIME
        .get()
        .filter(|(name, _, seconds)| name.eq_ignore_ascii_case(hook) && (5..=600).contains(seconds))
        .map(|(_, _, seconds)| *seconds)
}

/// Read-HookEnv uses case-insensitive keys, strict UTF-8, and the last assignment.
pub fn read_hook_env_for(hook_dir_name: &str) -> HashMap<String, String> {
    resolve_hook_env_path(hook_dir_name)
        .and_then(|path| std::fs::read_to_string(path).ok())
        .map(|raw| parse_hook_env(&raw))
        .unwrap_or_default()
}

pub fn parse_hook_env(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in raw.trim_start_matches('\u{feff}').split(['\n', '\r']) {
        let line = line.trim();
        if !line.starts_with('#')
            && let Some((key, value)) = line.split_once('=')
            && !key.trim().is_empty()
        {
            map.insert(key.trim().to_ascii_uppercase(), value.trim().to_owned());
        }
    }
    map
}

pub(crate) fn resolve_hook_env_path(hook_dir_name: &str) -> Option<PathBuf> {
    if let Some((name, dir, _)) = RUNTIME.get()
        && name.eq_ignore_ascii_case(hook_dir_name)
    {
        return dir
            .as_ref()
            .map(|dir| dir.join(".env"))
            .filter(|path| path.is_file());
    }
    let mut candidates: Vec<PathBuf> = Vec::new();
    if let Ok(root) = std::env::var("HOOKMAKER_ROOT")
        && !root.trim().is_empty()
    {
        candidates.push(
            PathBuf::from(root)
                .join("hooks")
                .join(hook_dir_name)
                .join(".env"),
        );
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(exe_dir) = exe.parent()
    {
        candidates.push(exe_dir.join("hooks").join(hook_dir_name).join(".env"));
        if let Some(parent) = exe_dir.parent() {
            candidates.push(parent.join("hooks").join(hook_dir_name).join(".env"));
        }
    }
    candidates.into_iter().find(|p| p.is_file())
}

/// Resolves silent output with optional client attribution.
pub fn silent_output(event_name: &str, client: Option<ClientId>) -> HookOutput {
    let mut out = HookOutput::new(event_name, HookResultKind::Silent);
    if let Some(c) = client {
        out = out.with_client(c);
    }
    out
}

/// Resolves context/advisory output with optional hook name & client.
pub fn message_output(
    event_name: &str,
    kind: HookResultKind,
    hook_name: &str,
    message: String,
    client: Option<ClientId>,
) -> HookOutput {
    let mut out = HookOutput::new(event_name, kind)
        .with_hook_name(hook_name)
        .with_message(message);
    if let Some(c) = client {
        out = out.with_client(c);
    }
    out
}

/// Mirrors `Get-HookFindingKind` (`hooks/_hooklib.ps1:825`).
pub fn resolve_hook_finding_kind(
    hook_name: &str,
    condition: &str,
    settings: &HashMap<String, String>,
) -> HookResultKind {
    if hook_name == "Test-Run-Guard" && condition == "local-ci-consent" {
        return HookResultKind::Block;
    }
    let key = match hook_name {
        "Rules-Check" => "RULES_CONFIRMATION_ENFORCEMENT",
        "Skills-Check" => "SKILLS_SUMMARY_ENFORCEMENT",
        "Mcp-Usage-Check" => "MCP_SUMMARY_ENFORCEMENT",
        _ => "HOOK_ENFORCEMENT",
    };
    let effective_key = if settings.contains_key(key) {
        Some(key)
    } else if settings.contains_key("HOOK_ENFORCEMENT") {
        Some("HOOK_ENFORCEMENT")
    } else {
        None
    };
    if let Some(k) = effective_key
        && let Some(raw) = settings.get(k)
    {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" => return HookResultKind::Silent,
            "block" => return HookResultKind::Block,
            "advisory" => return HookResultKind::Advisory,
            _ => {}
        }
    }
    match condition {
        "secret-exposure"
        | "unsafe-delete"
        | "data-loss"
        | "live-or-leaked-test-process"
        | "required-workflow"
        | "local-ci-consent"
        | "skill-manifest-parity"
        | "bare-cargo-clean"
        | "rust-stable-channel"
        | "desktop-headed" => HookResultKind::Block,
        "unknown" => HookResultKind::Silent,
        _ => HookResultKind::Advisory,
    }
}

/// Mirrors `Test-StopStandDown` (`hooks/_hooklib.ps1:749`).
pub fn test_stop_stand_down(input: &HookInput, hook_name: &str) -> bool {
    let val = input.to_value();
    let is_cont = input.stop_hook_active.unwrap_or(false);
    test_stop_stand_down_ledger(&val, hook_name, is_cont)
}

/// Target descriptor passed to [`stop_block_output`].
pub struct StopTarget<'a> {
    pub hook_name: &'a str,
    pub event_name: &'a str,
    pub finding_fingerprint: &'a str,
    pub condition: &'a str,
}

/// Mirrors `Write-StopBlockResult` (`hooks/_hooklib.ps1:863`).
pub fn stop_block_output(
    input: &HookInput,
    target: StopTarget<'_>,
    raw_text: String,
    settings: &HashMap<String, String>,
    client: Option<ClientId>,
) -> HookOutput {
    let StopTarget {
        hook_name,
        event_name,
        finding_fingerprint,
        condition,
    } = target;
    let kind = resolve_hook_finding_kind(hook_name, condition, settings);
    if kind == HookResultKind::Silent || raw_text.trim().is_empty() {
        return silent_output(event_name, client);
    }
    if kind != HookResultKind::Block {
        return message_output(
            event_name,
            HookResultKind::Advisory,
            hook_name,
            raw_text,
            client,
        );
    }
    let val = input.to_value();
    let fp = if finding_fingerprint.is_empty() {
        short_hash(&format!("{hook_name}|{raw_text}"))
    } else {
        finding_fingerprint.to_owned()
    };
    let is_cont = input.stop_hook_active.unwrap_or(false);
    let admit = if is_cont {
        invoke_stop_admission(&val, hook_name, is_cont, &fp)
    } else {
        register_stop_block_ledger(&val, hook_name, false, &fp)
    };
    if !admit.admitted {
        if admit.degraded
            && (input.session_id_str().trim().is_empty()
                || input.extra.contains_key("hookmaker_identity_error"))
        {
            return message_output(
                event_name,
                HookResultKind::Advisory,
                hook_name,
                raw_text,
                client,
            );
        }
        return silent_output(event_name, client);
    }

    let mut text = raw_text;
    let clause = get_stop_finalization_clause(&val);
    if !clause.trim().is_empty() {
        text.push('\n');
        text.push_str(&clause);
    }
    text.push_str(&get_reply_language_line(Some(&val), "\n"));

    let mut out = HookOutput::new(event_name, HookResultKind::Block)
        .with_hook_name(hook_name)
        .with_condition(condition)
        .with_reason(text.clone())
        .with_message(text);
    if let Some(c) = client {
        out = out.with_client(c);
    }
    out
}

/// Mirrors `Get-HookSuppressionIdentity` (`hooks/_hooklib.ps1:812`).
pub fn get_suppression_identity(input: &HookInput) -> String {
    let val = input.to_value();
    let client = get_hook_client_id()
        .map(|c| c.as_str())
        .unwrap_or("unknown");
    let session = input.session_id.as_deref().unwrap_or("");
    let agent = get_stop_agent_key(&val);
    format!("{client}|{session}|{agent}|")
}

/// Mirrors `Get-TranscriptTailText` (`hooks/Rules-Check/Rules-Check.ps1:207`).
pub fn read_transcript_tail(path: &Path, max_bytes: usize) -> Option<String> {
    if path.as_os_str().is_empty() || !path.is_file() {
        return None;
    }
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let take = len.min(max_bytes as u64) as usize;
    if take == 0 {
        return None;
    }
    if len > take as u64 {
        file.seek(SeekFrom::End(-(take as i64))).ok()?;
    }
    let mut buf = vec![0u8; take];
    let mut filled = 0usize;
    while filled < take {
        let n = file.read(&mut buf[filled..]).ok()?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    if filled == 0 {
        return None;
    }
    Some(String::from_utf8_lossy(&buf[..filled]).into_owned())
}

/// Injected prompt marker check matching `hooks/_replylanguage.ps1`.
pub fn is_injected_prompt_text(text: &str) -> bool {
    const MARKERS: &[&str] = &[
        "Base directory for this skill",
        "(Re-invocation of",
        "This session is being continued from a previous conversation",
        "Stop hook feedback:",
        "[HOOKMAKER-CORRECTION:",
        "<system-reminder>",
        "<task-notification>",
        "[SYSTEM NOTIFICATION",
    ];
    MARKERS.iter().any(|m| text.contains(m))
}

/// Safely reads a relative directory label (`/` for root, `/sub` for child).
pub fn rel_unix_dir(dir: &Path, root: &Path) -> String {
    let Ok(rel) = dir.strip_prefix(root) else {
        return "/".to_owned();
    };
    let s = rel.to_string_lossy().replace('\\', "/");
    let trimmed = s.trim_start_matches('/');
    if trimmed.is_empty() {
        "/".to_owned()
    } else {
        format!("/{trimmed}")
    }
}

/// Bounded JSON/field extractor helper.
pub fn json_str_field<'a>(val: Option<&'a Value>, key: &str) -> &'a str {
    val.and_then(|v| v.get(key))
        .and_then(Value::as_str)
        .unwrap_or("")
}

/// Runs a subprocess with non-interactive Git/GH env, wall timeout, and bounded stdout capture.
/// Preserves raw stdout bytes for `-z` NUL-delimited callers.
pub(crate) fn run_cmd_bytes_bounded(
    mut cmd: std::process::Command,
    timeout_secs: u64,
    max_bytes: usize,
) -> Option<(i32, Vec<u8>)> {
    use std::process::Stdio;
    use std::time::{Duration, Instant};

    cmd.env("GIT_TERMINAL_PROMPT", "0")
        .env("GH_PROMPT_DISABLED", "1")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = cmd.spawn().ok()?;
    let stdout = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = stdout.take(max_bytes as u64).read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + Duration::from_secs(timeout_secs.max(1));
    let mut sleep_ms = 1u64;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(sleep_ms));
                sleep_ms = (sleep_ms * 2).min(15);
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return None;
            }
        }
    };
    let bytes = reader.join().ok()?;
    Some((status.code().unwrap_or(1), bytes))
}

/// Runs `git -C <cwd> <args...>` with bounded timeout and stdout capture.
pub(crate) fn run_git_bytes_bounded(
    cwd: &Path,
    args: &[&str],
    timeout_secs: u64,
) -> Option<(i32, Vec<u8>)> {
    let mut cmd = std::process::Command::new("git");
    cmd.arg("-C").arg(cwd).args(args);
    run_cmd_bytes_bounded(cmd, timeout_secs, 8 * 1024 * 1024)
}

/// Converts a file's modification time into .NET UTC ticks (0 if unavailable).
pub(crate) fn file_mtime_ticks(meta: &std::fs::Metadata) -> i64 {
    const DOTNET_UNIX_EPOCH_TICKS: i64 = 621_355_968_000_000_000;
    const TICKS_PER_SECOND: i64 = 10_000_000;
    let Ok(modified) = meta.modified() else {
        return 0;
    };
    let Ok(dur) = modified.duration_since(std::time::UNIX_EPOCH) else {
        return 0;
    };
    DOTNET_UNIX_EPOCH_TICKS
        + (dur.as_secs() as i64) * TICKS_PER_SECOND
        + (dur.subsec_nanos() as i64) / 100
}
