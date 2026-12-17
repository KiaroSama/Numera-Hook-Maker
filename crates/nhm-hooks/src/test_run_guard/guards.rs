//! Active-run deferral (`_activeowner.ps1`), runner-stop guard (`_runnerstop.ps1`),
//! and visible-window invocation checks (`_visibility.ps1`).

use std::sync::LazyLock;

use chrono::{DateTime, Utc};
use nhm_core::json_io::field;
use nhm_core::process_tree::ProcessSnapshotEntry;
use nhm_core::tokens::{program_name, split_command_segments};
use regex::Regex;
use serde_json::Value;

use super::command_analysis::convert_to_utc_date;

const VISIBLE_HEADED_TOKENS: &[&str] = &["--headed", "--no-headless", "pwdebug=1", "headless=0"];
const VISIBLE_LAUNCHER_PROGRAMS: &[&str] = &["start", "wt", "wt.exe", "conhost", "conhost.exe"];

static RE_RUNNER_IMAGE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^runner\.(listener|worker)(\.exe)?$").ok());
static RE_SLUG_REPLACE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"[^a-z0-9._-]+").ok());
static RE_PS_STOP_NAME_FLAG: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)^-(n|na|nam|name|pr|pro|proc|proce|proces|process|processn|processna|processnam|processname)$").ok()
});

/// Finding produced when a test command would open a visible console or browser window.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VisibleInvocationFinding {
    pub reason: String,
    pub safe_form: String,
    pub inner_tokens: Option<Vec<String>>,
}

/// Finding produced when a command attempts to kill CI runners by image/service wildcard.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunnerStopFinding {
    pub deny: bool,
    pub message: String,
}

fn json_text(doc: Option<&Value>, key: &str) -> String {
    match field(doc, key) {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(true)) => "True".to_owned(),
        Some(Value::Bool(false)) => "False".to_owned(),
        _ => String::new(),
    }
}

#[cfg(not(windows))]
fn read_live_executable_path(pid: u32) -> Option<String> {
    std::fs::read_link(format!("/proc/{pid}/exe"))
        .ok()
        .map(|p| p.to_string_lossy().into_owned())
}

#[cfg(windows)]
fn read_live_executable_path(_pid: u32) -> Option<String> {
    // Executable path is an optional secondary confirmation; on Windows `ProcessSnapshotEntry`
    // pins `(pid, creation_date)` via ToolHelp32 + `GetProcessTimes` without requiring extra FFI.
    None
}

/// Verifies whether an active marker's recorded owner PID and start time match a live OS process.
pub fn test_active_marker_owner_live(doc: &Value, snapshot: &[ProcessSnapshotEntry]) -> bool {
    let raw_pid = field(Some(doc), "ownerPid").or_else(|| field(Some(doc), "pid"));
    let pid_i64 = match raw_pid {
        Some(Value::Number(n)) => n.as_i64(),
        Some(Value::String(s)) => s.trim().parse::<i64>().ok(),
        _ => None,
    };
    let Some(pid) = pid_i64
        .and_then(|v| u32::try_from(v).ok())
        .filter(|&v| v > 0)
    else {
        return false;
    };

    let Some(recorded_start) = convert_to_utc_date(field(Some(doc), "ownerProcessStartUtc")) else {
        return false;
    };

    let Some(live_proc) = snapshot.iter().find(|entry| entry.process_id == pid) else {
        return false;
    };
    let Some(live_start) = live_proc.creation_date else {
        return false;
    };

    let delta_ms = (live_start - recorded_start).num_milliseconds().abs();
    if delta_ms > 1_000 {
        return false;
    }

    let recorded_exe = json_text(Some(doc), "ownerExecutablePath");
    if !recorded_exe.trim().is_empty()
        && let Some(live_exe) = read_live_executable_path(pid)
        && !live_exe.trim().is_empty()
        && !recorded_exe.eq_ignore_ascii_case(&live_exe)
    {
        return false;
    }
    true
}

/// Active state entry paired with its parsed JSON document.
#[derive(Debug, Clone)]
pub struct StateEntry {
    pub doc: Value,
    pub path: String,
    pub age_minutes: f64,
    pub mtime_utc: Option<DateTime<Utc>>,
}

/// Finds the live active marker belonging to the current test observation, if any.
pub fn get_deferring_active_run(
    active_entries: &[StateEntry],
    run_id: &str,
    command_fingerprint: &str,
    state_fingerprint: &str,
    observed: Option<&Value>,
    snapshot: &[ProcessSnapshotEntry],
) -> Option<Value> {
    let observed_run_id = json_text(observed, "runId");
    let wanted = if run_id.trim().is_empty() {
        observed_run_id.as_str()
    } else {
        run_id
    };

    for entry in active_entries {
        let doc = &entry.doc;
        let marker_run_id = json_text(Some(doc), "runId");
        if !wanted.trim().is_empty() {
            if !marker_run_id.eq_ignore_ascii_case(wanted) {
                continue;
            }
        } else {
            if state_fingerprint.trim().is_empty() || command_fingerprint.trim().is_empty() {
                continue;
            }
            let marker_fp = json_text(Some(doc), "projectFingerprint");
            let marker_cmd_fp = json_text(Some(doc), "commandFingerprint");
            if !marker_fp.eq_ignore_ascii_case(state_fingerprint)
                || !marker_cmd_fp.eq_ignore_ascii_case(command_fingerprint)
            {
                continue;
            }
        }
        if !test_active_marker_owner_live(doc, snapshot) {
            continue;
        }
        return Some(doc.clone());
    }
    None
}

/// Extracts a structured execution session ID when bound to the current client session.
pub fn get_bound_execution_session_id(hook_input: &Value) -> String {
    let client_session = json_text(Some(hook_input), "session_id");
    if client_session.trim().is_empty() {
        return String::new();
    }
    let Some(tool_input) = field(Some(hook_input), "tool_input") else {
        return String::new();
    };
    for key in ["session_id", "sessionId"] {
        let value = json_text(Some(tool_input), key);
        if value.trim().is_empty() {
            continue;
        }
        let envelope_client = json_text(Some(tool_input), "client_session_id");
        if !envelope_client.trim().is_empty() && envelope_client != client_session {
            return String::new();
        }
        return value;
    }
    String::new()
}

/// Returns `true` when `token` matches an item in `set` after stripping outer quotes (case-insensitive).
pub fn test_token_in(token: &str, set: &[&str]) -> bool {
    let needle = token.trim_matches('"').trim_matches('\'').to_lowercase();
    set.iter().any(|&item| needle == item)
}

/// Checks whether a parsed command would unmistakably open a visible window or browser.
pub fn get_visible_invocation_finding(tokens: &[String]) -> Option<VisibleInvocationFinding> {
    if tokens.is_empty() {
        return None;
    }
    let lower: Vec<String> = tokens
        .iter()
        .map(|t| t.trim_matches('"').trim_matches('\'').to_lowercase())
        .collect();

    if let Some(start_at) = lower.iter().position(|t| t == "start-process") {
        let mut silent = false;
        for i in (start_at + 1)..lower.len() {
            if lower[i] == "-wait"
                || lower[i] == "-nonewwindow"
                || (lower[i] == "-windowstyle" && i + 1 < lower.len() && lower[i + 1] == "hidden")
            {
                silent = true;
                break;
            }
        }
        if !silent {
            let mut inner = Vec::new();
            for i in (start_at + 1)..tokens.len() {
                if lower[i] == "-filepath" || lower[i] == "-argumentlist" {
                    continue;
                }
                inner.push(tokens[i].clone());
            }
            return Some(VisibleInvocationFinding {
                reason: "Start-Process visible: add -Wait/-NoNewWindow/-WindowStyle Hidden."
                    .to_owned(),
                safe_form: "Use current session or -Wait -NoNewWindow.".to_owned(),
                inner_tokens: Some(inner),
            });
        }
    }

    for token in &lower {
        if test_token_in(token, VISIBLE_HEADED_TOKENS) {
            return Some(VisibleInvocationFinding {
                reason: format!("passes {token} (visible browser)"),
                safe_form: "Use headless.".to_owned(),
                inner_tokens: None,
            });
        }
    }

    if test_token_in(&lower[0], VISIBLE_LAUNCHER_PROGRAMS) {
        let inner = if tokens.len() > 1 {
            tokens[1..].to_vec()
        } else {
            Vec::new()
        };
        return Some(VisibleInvocationFinding {
            reason: format!("launches via {} (new window)", lower[0]),
            safe_form: "Run directly; no window.".to_owned(),
            inner_tokens: Some(inner),
        });
    }

    if (lower[0] == "cmd" || lower[0] == "cmd.exe")
        && lower.len() >= 3
        && (lower[1] == "/c" || lower[1] == "/k")
        && lower[2] == "start"
    {
        let inner = if tokens.len() > 3 {
            tokens[3..].to_vec()
        } else {
            Vec::new()
        };
        return Some(VisibleInvocationFinding {
            reason: "`cmd /c start` opens console".to_owned(),
            safe_form: "Run directly; no window.".to_owned(),
            inner_tokens: Some(inner),
        });
    }

    if matches!(
        lower[0].as_str(),
        "powershell" | "powershell.exe" | "pwsh" | "pwsh.exe"
    ) && lower.iter().any(|t| t == "-noexit")
    {
        return Some(VisibleInvocationFinding {
            reason: "-NoExit keeps PowerShell open".to_owned(),
            safe_form: "Drop -NoExit.".to_owned(),
            inner_tokens: None,
        });
    }

    None
}

/// Returns `true` when `value` names a GitHub runner process image or wildcard pattern.
pub fn test_runner_image_token(value: &str) -> bool {
    if value.contains(',') {
        return value.split(',').any(test_runner_image_token);
    }
    let v = value.trim().to_lowercase();
    if v.is_empty() {
        return false;
    }
    if RE_RUNNER_IMAGE.as_ref().is_some_and(|re| re.is_match(&v)) {
        return true;
    }
    v.starts_with("runner") && (v.contains('*') || v.contains('?'))
}

/// Returns `true` when `value` is a wildcard pattern over `actions.runner*` services.
pub fn test_runner_service_wildcard(value: &str) -> bool {
    let v = value.trim().to_lowercase();
    v.starts_with("actions.runner") && (v.contains('*') || v.contains('?'))
}

/// Drops transparent `sudo`, `wsl`, and `&` launch wrappers to find the underlying program index.
pub fn get_runner_segment_program_index(segment: &[String]) -> isize {
    let mut i = 0usize;
    while i < segment.len() {
        let name = program_name(&segment[i]);
        if name == "&" {
            i += 1;
            continue;
        }
        if name == "sudo" {
            i += 1;
            while i < segment.len() && segment[i].starts_with('-') {
                let f = segment[i].to_lowercase();
                if matches!(
                    f.as_str(),
                    "-u" | "-g" | "-c" | "-h" | "-p" | "-d" | "-r" | "-t"
                ) {
                    i += 2;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if name == "wsl" {
            let mut j = i + 1;
            while j < segment.len()
                && !matches!(segment[j].to_lowercase().as_str(), "-e" | "--exec" | "--")
            {
                let f = segment[j].to_lowercase();
                if matches!(
                    f.as_str(),
                    "-d" | "--distribution" | "-u" | "--user" | "--cd"
                ) {
                    j += 2;
                } else {
                    j += 1;
                }
            }
            if j >= segment.len() {
                return i as isize;
            }
            i = j + 1;
            continue;
        }
        return i as isize;
    }
    -1
}

/// Derives the repository runner slug from the project root directory name.
pub fn get_runner_repository_slug(project_root: &str) -> String {
    let trimmed = project_root.trim_end_matches(['\\', '/']);
    let leaf = trimmed.rsplit(['\\', '/']).next().unwrap_or("");
    let lower = leaf.to_lowercase();
    let replaced = match RE_SLUG_REPLACE.as_ref() {
        Some(re) => re.replace_all(&lower, "-").into_owned(),
        None => lower,
    };
    replaced.trim_matches('-').to_owned()
}

fn escape_ps_wildcard(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        if matches!(ch, '*' | '?' | '[' | ']') {
            out.push('`');
        }
        out.push(ch);
    }
    out
}

/// Builds the project-scoped runner-stop replacement instruction for Windows or WSL.
pub fn get_runner_stop_replacement(project_root: &str, wsl: bool) -> String {
    let slug = get_runner_repository_slug(project_root);
    if wsl {
        return format!(
            "Own runner only: pkill -f '/srv/ci/runners/{slug}/' or own run.sh PID; verify exit."
        );
    }
    let base = project_root.trim_end_matches(['\\', '/']);
    let folder_path = if base.is_empty() {
        ".ci-runner-win\\".to_owned()
    } else {
        format!("{base}\\.ci-runner-win\\")
    };
    let folder = format!("{}*", escape_ps_wildcard(&folder_path).replace('\'', "''"));
    format!(
        "Own runner only: Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{folder}' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}; or taskkill /PID <own run.cmd pid> /T; verify exit."
    )
}

/// Detects unsafe name/wildcard self-hosted runner stop commands and returns a scoped finding.
pub fn get_runner_stop_finding(tokens: &[String], project_root: &str) -> Option<RunnerStopFinding> {
    let segments = split_command_segments(tokens);
    let rule =
        " Rule: global-github-automation-rules.md Self-Hosted Runners; exact own identity only.";
    let lead = "name/wildcard stop also kills other projects' CI runners/jobs. ";
    let slug = get_runner_repository_slug(project_root);

    for (s, segment) in segments.iter().enumerate() {
        let start_idx = get_runner_segment_program_index(segment);
        if start_idx < 0 {
            continue;
        }
        let start = start_idx as usize;
        let program = program_name(&segment[start]);
        let rest = &segment[start + 1..];
        let via_wsl = start > 0
            && segment[..start]
                .iter()
                .any(|tok| program_name(tok) == "wsl");
        let mut by_name = false;
        let mut wsl = via_wsl;

        match program.as_str() {
            "taskkill" => {
                for k in 0..rest.len().saturating_sub(1) {
                    if (rest[k].eq_ignore_ascii_case("/im") || rest[k].eq_ignore_ascii_case("-im"))
                        && test_runner_image_token(&rest[k + 1])
                    {
                        by_name = true;
                    }
                }
            }
            "stop-process" | "spps" | "kill" => {
                for k in 0..rest.len().saturating_sub(1) {
                    if RE_PS_STOP_NAME_FLAG
                        .as_ref()
                        .is_some_and(|re| re.is_match(&rest[k]))
                        && test_runner_image_token(&rest[k + 1])
                    {
                        by_name = true;
                    }
                }
            }
            "get-process" | "gps" => {
                let named = rest
                    .iter()
                    .any(|arg| !arg.starts_with('-') && test_runner_image_token(arg));
                if named && s + 1 < segments.len() {
                    let next = &segments[s + 1];
                    if !next.is_empty()
                        && matches!(
                            program_name(&next[0]).as_str(),
                            "stop-process" | "spps" | "kill"
                        )
                    {
                        by_name = true;
                    }
                }
            }
            "pkill" | "killall" => {
                wsl = true;
                let own_path = format!("/srv/ci/runners/{slug}/");
                for arg in rest {
                    if arg.starts_with('-') {
                        continue;
                    }
                    let a = arg.to_lowercase();
                    if a.contains(&own_path) {
                        continue;
                    }
                    if a.contains("runner.listener")
                        || a.contains("runner.worker")
                        || a == "run.sh"
                        || a.ends_with("/run.sh")
                        || a.contains("actions.runner")
                        || a.contains("/srv/ci/runners")
                    {
                        by_name = true;
                    }
                }
            }
            "stop-service" | "restart-service" | "spsv" => {
                if rest.iter().any(|arg| test_runner_service_wildcard(arg)) {
                    by_name = true;
                }
            }
            "get-service" | "gsv" => {
                if rest.iter().any(|arg| test_runner_service_wildcard(arg))
                    && s + 1 < segments.len()
                {
                    let next = &segments[s + 1];
                    if !next.is_empty()
                        && matches!(
                            program_name(&next[0]).as_str(),
                            "stop-service" | "restart-service" | "spsv"
                        )
                    {
                        by_name = true;
                    }
                }
            }
            "sc" | "net" => {
                if rest.len() >= 2
                    && rest[0].eq_ignore_ascii_case("stop")
                    && test_runner_service_wildcard(&rest[1])
                {
                    by_name = true;
                }
            }
            "systemctl" => {
                wsl = true;
                if rest
                    .iter()
                    .any(|a| matches!(a.to_lowercase().as_str(), "stop" | "restart" | "kill"))
                    && rest.iter().any(|a| test_runner_service_wildcard(a))
                {
                    by_name = true;
                }
            }
            "wsl" => {
                if let Some(flag) = rest.iter().find(|a| {
                    matches!(
                        a.to_lowercase().as_str(),
                        "--shutdown" | "--terminate" | "-t"
                    )
                }) {
                    return Some(RunnerStopFinding {
                        deny: false,
                        message: format!(
                            "`wsl {flag}` also stops other projects' WSL runners/jobs. Own-project alternative:{}{rule}",
                            get_runner_stop_replacement(project_root, true)
                        ),
                    });
                }
            }
            _ => {}
        }

        if by_name {
            return Some(RunnerStopFinding {
                deny: true,
                message: format!(
                    "{lead}{}{rule}",
                    get_runner_stop_replacement(project_root, wsl)
                ),
            });
        }
    }

    None
}
