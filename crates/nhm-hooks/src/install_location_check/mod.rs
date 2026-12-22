//! Port of `hooks/Install-Location-Check/` (`Install-Location-Check.ps1` + `_installfamilies.ps1` + `_physicalpath.ps1`).

pub mod cargo_policy;
pub mod families;
mod outside_guard;
pub mod physical_path;
pub mod recognizers;

use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};

use nhm_core::hash::short_hash;
use nhm_core::paths::is_path_inside;
use nhm_core::tokens::{split_command_segments, tokenize_command};
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use regex::RegexBuilder;
use serde_json::Value;

use cargo_policy::get_segment_policy_warnings;
use physical_path::{
    get_cached_install_query_for_project, get_install_system_drive, resolve_physical_path,
    test_on_system_drive,
};
use recognizers::get_install_findings;

const HOOK_NAME: &str = "Install-Location-Check";

fn install_state_directory() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA")
        && !local.trim().is_empty()
    {
        return PathBuf::from(local.trim()).join("HookMaker").join("state");
    }
    std::env::temp_dir().join("HookMaker").join("state")
}

fn read_query_timeout_seconds() -> u64 {
    crate::common::read_hook_env_for(HOOK_NAME)
        .get("QUERY_TIMEOUT_SECONDS")
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|v| (1..=8).contains(v))
        .unwrap_or(5)
}

fn dotnet_to_lower_invariant(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\u{0130}' | '\u{017F}' => out.push(ch),
            _ => out.extend(ch.to_lowercase()),
        }
    }
    out
}

/// Computes deduplicated system-drive install advisories (`Get-InstallAdvisories`).
pub fn get_install_advisories(
    tokens_in: &[String],
    project_root: &str,
    session_id: &str,
    state_directory: &Path,
    multi_binary_reason: bool,
    timeout_seconds: u64,
) -> Vec<String> {
    let session_key = short_hash(&dotnet_to_lower_invariant(session_id));
    let seen_path = state_directory.join(format!("InstallLocation-{session_key}.txt"));
    let cache_path = state_directory.join(format!("InstallLocation-query-v2-{session_key}.txt"));

    let can_cache = nhm_core::paths::check_state_file(&seen_path).is_ok()
        && nhm_core::paths::check_state_file(&cache_path).is_ok();
    let mut seen: HashSet<String> = can_cache
        .then(|| nhm_core::verified_file::read_regular_single_link(&seen_path, 1_048_576).ok())
        .flatten()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .map(|s| s.lines().map(|l| l.trim().to_owned()).collect())
        .unwrap_or_default();

    let mut lines = Vec::new();
    let mut new_fingerprints = Vec::new();
    let drive = get_install_system_drive();

    let mut split_tokens = Vec::with_capacity(tokens_in.len());
    for tok in tokens_in {
        if tok.len() > 1 && tok.ends_with(';') {
            split_tokens.push(tok.trim_end_matches(';').to_owned());
            split_tokens.push(";".to_owned());
        } else {
            split_tokens.push(tok.clone());
        }
    }

    let mut staged_exe = HashSet::new();
    for segment in split_command_segments(&split_tokens) {
        for warn in get_segment_policy_warnings(
            &segment,
            project_root,
            &mut staged_exe,
            multi_binary_reason,
        ) {
            let warning_id = if warn.key.starts_with("cargo-")
                || warn.key.starts_with("outside-project-")
                || warn.key.starts_with("apk-")
            {
                format!("{}|{}", warn.key, warn.message)
            } else {
                warn.key
            };
            let wfp = short_hash(&dotnet_to_lower_invariant(&format!(
                "{session_id}|policy|{warning_id}"
            )));
            if seen.insert(wfp.clone()) {
                new_fingerprints.push(wfp);
                lines.push(warn.message);
            }
        }

        let mut stale = Vec::new();
        let findings = get_install_findings(&segment, &split_tokens, project_root, &mut stale);
        for finding in findings {
            let fp = short_hash(&dotnet_to_lower_invariant(&format!(
                "{session_id}|{}|{}",
                finding.family, finding.package
            )));
            if seen.contains(&fp) {
                continue;
            }
            let mut target = finding.target.clone();
            if target.as_deref().is_none_or(|t| t.trim().is_empty())
                && can_cache
                && let Some(ref q) = finding.query
            {
                target = get_cached_install_query_for_project(
                    &cache_path,
                    &q.kind,
                    &q.program,
                    &q.arguments,
                    timeout_seconds,
                    Path::new(project_root),
                );
            }

            let mut on_drive = Vec::new();
            let candidates = target.into_iter().chain(finding.extra_targets);
            for cand in candidates {
                if cand.trim().is_empty() {
                    continue;
                }
                let rooted = if Path::new(&cand).is_absolute() {
                    cand
                } else {
                    Path::new(project_root)
                        .join(&cand)
                        .to_string_lossy()
                        .into_owned()
                };
                let physical = resolve_physical_path(&rooted);
                if !test_on_system_drive(&physical) || is_path_inside(&physical, project_root) {
                    continue;
                }
                if !on_drive.contains(&physical) {
                    on_drive.push(physical);
                }
            }
            if on_drive.is_empty() {
                continue;
            }
            seen.insert(fp.clone());
            new_fingerprints.push(fp);
            let head = format!(
                "INSTALL LOCATION: {} would install {} into {} on {drive}. ",
                finding.family,
                finding.package,
                on_drive.join(" and ")
            );
            if let Some(ref advice) = finding.advice
                && !advice.is_empty()
            {
                lines.push(format!("{head}{advice}"));
            } else if !stale.is_empty() {
                let vars: Vec<String> = stale.iter().map(|s| format!("`{s}`")).collect();
                lines.push(format!(
                    "{head}set {} in-command: user env newer than shell; no path question; verify target. global-environment-rules.md Install Locations.",
                    vars.join(" and ")
                ));
            } else {
                lines.push(format!(
                    "{head}BEFORE install/cleanup: global-environment-rules.md/global-project-lifecycle-rules.md FULL. Approved root/new G:\\Program Files\\<program-name>; ask if unavailable/different. Path!=consent."
                ));
            }
        }
    }

    if can_cache && !new_fingerprints.is_empty() {
        let _ = save_fingerprints(&seen_path, &new_fingerprints);
    }
    lines
}

fn save_fingerprints(path: &Path, fingerprints: &[String]) -> Result<(), String> {
    use nhm_core::paths::check_state_file;
    let lock_path = path.with_extension("txt.lock");
    check_state_file(&lock_path).map_err(|e| e.to_string())?;
    let _guard = nhm_core::json_io::acquire_file_lock(path, 500)?;
    check_state_file(path).map_err(|e| e.to_string())?;
    let mut bytes = match nhm_core::verified_file::read_regular_single_link(path, 1_048_576) {
        Ok(data) => data,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(e) => return Err(e.to_string()),
    };
    for fingerprint in fingerprints {
        bytes.extend_from_slice(fingerprint.as_bytes());
        bytes.extend_from_slice(b"\r\n");
    }
    if bytes.len() > 1_048_576 {
        return Err("Install notification cache is full".into());
    }
    let mut temp = tempfile::NamedTempFile::new_in(path.parent().ok_or("Missing cache directory")?)
        .map_err(|e| e.to_string())?;
    temp.write_all(&bytes).map_err(|e| e.to_string())?;
    temp.persist(path).map_err(|e| e.to_string())?;
    Ok(())
}

fn silent_out(event_name: &str, client: Option<ClientId>) -> HookOutput {
    let mut out = HookOutput::new(event_name, HookResultKind::Silent);
    if let Some(c) = client {
        out = out.with_client(c);
    }
    out
}

/// Executes `Install-Location-Check` for the given `HookInput`.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let event_name = input.event_name_str();
    if event_name != "PreToolUse" {
        return silent_out(event_name, client);
    }
    let Some(tool_input) = input.tool_input.as_ref() else {
        return silent_out(event_name, client);
    };
    let raw_cmd = tool_input.get("command").or_else(|| tool_input.get("cmd"));
    let tokens: Vec<String> = match raw_cmd {
        Some(Value::String(s)) => tokenize_command(s),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| match v {
                Value::String(s) if !s.is_empty() => Some(s.clone()),
                Value::Number(n) => Some(n.to_string()),
                Value::Bool(b) => Some(b.to_string()),
                _ => None,
            })
            .collect(),
        _ => Vec::new(),
    };
    if tokens.is_empty() {
        return silent_out(event_name, client);
    }

    let project_root = if !input.cwd_str().trim().is_empty() {
        input.cwd_str().to_owned()
    } else if let Ok(claude_dir) = std::env::var("CLAUDE_PROJECT_DIR")
        && !claude_dir.trim().is_empty()
    {
        claude_dir
    } else {
        std::env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    let session_id = if input.session_id_str().trim().is_empty() {
        "no-session"
    } else {
        input.session_id_str()
    };
    let description = tool_input
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or("");
    let multi_binary_reason = RegexBuilder::new(r"^Multi-binary reason:[ \t]*\S")
        .case_insensitive(true)
        .multi_line(true)
        .build()
        .is_ok_and(|re| re.is_match(description));

    let lines = get_install_advisories(
        &tokens,
        &project_root,
        session_id,
        &install_state_directory(),
        multi_binary_reason,
        read_query_timeout_seconds(),
    );
    if lines.is_empty() {
        return silent_out(event_name, client);
    }
    let mut out = HookOutput::new(event_name, HookResultKind::Advisory)
        .with_hook_name(HOOK_NAME)
        .with_message(lines.join("\n"));
    if let Some(c) = client {
        out = out.with_client(c);
    }
    out
}
