//! Port of `hooks/Dependabot-Check/Dependabot-Check.ps1`.

use std::fs;
use std::path::Path;
use std::process::Command;

use chrono::{DateTime, Utc};
use nhm_core::git_meta::get_git_hub_repository;
use nhm_core::hash::short_hash;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use regex::Regex;
use serde_json::Value;

use crate::common::{
    hookmaker_state_dir, json_str_field, message_output, read_hook_env_for, silent_output,
};

const HOOK_NAME: &str = "Dependabot-Check";

fn update_kind(pr: &Value) -> &'static str {
    let title = json_str_field(Some(pr), "title");
    let mut is_security_label = false;
    if let Some(labels) = pr.get("labels").and_then(Value::as_array) {
        for lbl in labels {
            let name = json_str_field(Some(lbl), "name");
            if name.eq_ignore_ascii_case("security") {
                is_security_label = true;
                break;
            }
        }
    }
    if is_security_label || title.to_ascii_lowercase().contains("security") {
        return "SECURITY";
    }
    if let Ok(group_re) = Regex::new(r"(?i)\bthe\s+\S+.*\bgroup\b")
        && group_re.is_match(title)
    {
        return "grouped";
    }
    if let Ok(ver_re) = Regex::new(r"from\s+([0-9][\w.+-]*)\s+to\s+([0-9][\w.+-]*)")
        && let Some(caps) = ver_re.captures(title)
    {
        let from_v = &caps[1];
        let to_v = &caps[2];
        if to_v.contains('-') {
            return "PRERELEASE";
        }
        let from_parts: Vec<&str> = from_v.split('.').collect();
        let to_parts: Vec<&str> = to_v.split('.').collect();
        if from_parts.first() != to_parts.first() {
            return "MAJOR";
        }
        if from_parts.get(1).copied().unwrap_or("") != to_parts.get(1).copied().unwrap_or("") {
            return "minor";
        }
        return "patch";
    }
    "update"
}

fn check_summary(pr: &Value) -> String {
    let mut pass = 0usize;
    let mut fail = 0usize;
    let mut pending = 0usize;
    if let Some(arr) = pr.get("statusCheckRollup").and_then(Value::as_array) {
        for check in arr {
            if check.is_null() {
                continue;
            }
            let status = json_str_field(Some(check), "status").to_ascii_uppercase();
            let conclusion = json_str_field(Some(check), "conclusion").to_ascii_uppercase();
            if !status.is_empty() && status != "COMPLETED" {
                pending += 1;
            } else if matches!(conclusion.as_str(), "SUCCESS" | "NEUTRAL" | "SKIPPED") {
                pass += 1;
            } else if matches!(
                conclusion.as_str(),
                "FAILURE"
                    | "TIMED_OUT"
                    | "CANCELLED"
                    | "STARTUP_FAILURE"
                    | "STALE"
                    | "ACTION_REQUIRED"
            ) {
                fail += 1;
            } else {
                pending += 1;
            }
        }
    }
    if pass + fail + pending == 0 {
        return "no checks reported".to_owned();
    }
    let mut parts = Vec::new();
    if pass > 0 {
        parts.push(format!("{pass} pass"));
    }
    if fail > 0 {
        parts.push(format!("{fail} FAILED"));
    }
    if pending > 0 {
        parts.push(format!("{pending} pending"));
    }
    parts.join(", ")
}

fn read_cached_cooldown(path: &Path) -> (String, DateTime<Utc>) {
    let Ok(raw) = fs::read_to_string(path) else {
        return (String::new(), DateTime::<Utc>::MIN_UTC);
    };
    let lines: Vec<&str> = raw.lines().collect();
    if lines.len() < 2 {
        return (String::new(), DateTime::<Utc>::MIN_UTC);
    }
    let fp = lines[0].trim().to_owned();
    let ts = DateTime::parse_from_rfc3339(lines[1].trim())
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or(DateTime::<Utc>::MIN_UTC);
    (fp, ts)
}

struct CooldownGate<'a> {
    state_path: Option<&'a Path>,
    last_fp: &'a str,
    last_time: DateTime<Utc>,
    cooldown_minutes: i64,
}

fn context_if_new(
    gate: &CooldownGate<'_>,
    fp: &str,
    event_name: &str,
    message: String,
    client: Option<ClientId>,
) -> HookOutput {
    if fp == gate.last_fp && (Utc::now() - gate.last_time).num_minutes() < gate.cooldown_minutes {
        return silent_output(event_name, client);
    }
    if let Some(sp) = gate.state_path {
        if let Some(parent) = sp.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let body = format!("{fp}\n{}", Utc::now().to_rfc3339());
        let _ = fs::write(sp, body);
    }
    message_output(
        event_name,
        HookResultKind::Context,
        HOOK_NAME,
        message,
        client,
    )
}

/// Executes `Dependabot-Check` for the supplied hook input and resolved client.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let cwd = input.cwd_str();
    let raw_event = input.hook_event_name.as_deref().unwrap_or("").trim();
    let event_name = if raw_event.is_empty() {
        "SessionStart"
    } else {
        raw_event
    };
    if cwd.trim().is_empty()
        || !Path::new(cwd).is_dir()
        || matches!(event_name, "Stop" | "SubagentStop")
    {
        return silent_output(event_name, client);
    }

    let Ok(inside_out) = Command::new("git")
        .args(["-C", cwd, "rev-parse", "--is-inside-work-tree"])
        .output()
    else {
        return silent_output(event_name, client);
    };
    if !inside_out.status.success() || String::from_utf8_lossy(&inside_out.stdout).trim() != "true"
    {
        return silent_output(event_name, client);
    }

    let Some(repo) = get_git_hub_repository(cwd) else {
        return silent_output(event_name, client);
    };
    let repo_slug = repo.repository;

    let config = read_hook_env_for(HOOK_NAME);
    let cooldown_minutes = config
        .get("COOLDOWN_MINUTES")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|&v| (0..=10080).contains(&v))
        .unwrap_or(120);
    let pr_limit = config
        .get("PR_LIMIT")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&v| (1..=100).contains(&v))
        .unwrap_or(5);

    let state_path = hookmaker_state_dir().map(|d| {
        d.join(format!(
            "DependabotCheck-{}.txt",
            short_hash(&format!(
                "{}|{}",
                cwd.to_ascii_lowercase(),
                repo_slug.to_ascii_lowercase()
            ))
        ))
    });
    let (last_fp, last_time) = state_path
        .as_deref()
        .map(read_cached_cooldown)
        .unwrap_or((String::new(), DateTime::<Utc>::MIN_UTC));

    let mut limit_reason = String::new();
    match Command::new("gh").args(["auth", "status"]).output() {
        Err(_) => limit_reason = "the GitHub CLI (gh) is not installed".to_owned(),
        Ok(out) if !out.status.success() => {
            limit_reason = "gh is not authenticated (gh auth login)".to_owned();
        }
        Ok(_) => {}
    }

    let mut prs: Vec<Value> = Vec::new();
    if limit_reason.is_empty() {
        match Command::new("gh")
            .args([
                "pr",
                "list",
                "--repo",
                &repo_slug,
                "--author",
                "app/dependabot",
                "--state",
                "open",
                "--json",
                "number,title,author,headRefName,baseRefName,headRefOid,isDraft,mergeStateStatus,labels,statusCheckRollup",
                "--limit",
                "30",
            ])
            .output()
        {
            Ok(out) if out.status.success() => {
                let raw = String::from_utf8_lossy(&out.stdout);
                if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&raw) {
                    for pr in items {
                        let login = json_str_field(pr.get("author"), "login");
                        if matches!(login, "app/dependabot" | "dependabot" | "dependabot[bot]") {
                            prs.push(pr);
                        }
                    }
                }
            }
            _ => {
                limit_reason =
                    "gh could not query pull requests (network or repository permissions)"
                        .to_owned();
            }
        }
    }

    if !limit_reason.is_empty() {
        let msg = format!(
            "DEPENDABOT CHECK ({repo_slug}): pending Dependabot work UNVERIFIED because {limit_reason}. Report the limit."
        );
        return context_if_new(
            &CooldownGate {
                state_path: state_path.as_deref(),
                last_fp: &last_fp,
                last_time,
                cooldown_minutes,
            },
            &format!("limited:{limit_reason}"),
            event_name,
            msg,
            client,
        );
    }

    if prs.is_empty() {
        if !last_fp.is_empty()
            && let Some(ref sp) = state_path
        {
            let _ = fs::remove_file(sp);
        }
        return silent_output(event_name, client);
    }

    prs.sort_by_key(|p| p.get("number").and_then(Value::as_i64).unwrap_or(0));

    let mut fp_parts = Vec::new();
    let mut pr_lines = Vec::new();
    for pr in &prs {
        let number = pr.get("number").and_then(Value::as_i64).unwrap_or(0);
        let sha = json_str_field(Some(pr), "headRefOid");
        let sha7 = if sha.len() > 7 { &sha[..7] } else { sha };
        let merge_state = json_str_field(Some(pr), "mergeStateStatus").to_ascii_uppercase();
        let state_note = match merge_state.as_str() {
            "DIRTY" => "MERGE CONFLICT".to_owned(),
            "BEHIND" => "behind base".to_owned(),
            "BLOCKED" => "blocked".to_owned(),
            "CLEAN" => "clean".to_owned(),
            "" => "state unknown".to_owned(),
            other => other.to_ascii_lowercase(),
        };
        let chk = check_summary(pr);
        fp_parts.push(format!("{number}:{sha}:{merge_state}:{chk}"));
        if pr_lines.len() < pr_limit {
            let mut title = json_str_field(Some(pr), "title").to_owned();
            if title.chars().count() > 70 {
                let trunc: String = title.chars().take(67).collect();
                title = format!("{trunc}...");
            }
            let draft_tag = if pr.get("isDraft").and_then(Value::as_bool) == Some(true) {
                "[draft] "
            } else {
                ""
            };
            let kind = update_kind(pr);
            let base = json_str_field(Some(pr), "baseRefName");
            pr_lines.push(format!(
                "- #{number} {draft_tag}{title} [{kind}; checks: {chk}; {state_note}] base {base}, head sha {sha7}"
            ));
        }
    }

    let more_note = if prs.len() > pr_lines.len() {
        format!("\n- ... and {} more", prs.len() - pr_lines.len())
    } else {
        String::new()
    };
    let has_security = prs.iter().any(|pr| update_kind(pr) == "SECURITY");
    let priority_note = if has_security {
        "A PR above is marked SECURITY (by title/label, not independently verified severity)."
    } else {
        "None of these are marked SECURITY."
    };

    let msg = format!(
        "DEPENDABOT CHECK ({repo_slug}): {} pending Dependabot PR(s) (verified app/dependabot):\n{}{more_note}\n{priority_note} BEFORE action global-github-automation-rules.md Dependabot FULL. Unrelated incl.SECURITY: defer; interrupt only if requested/relevant/confirmed unsafe. No label-only action/auto MAJOR/PRERELEASE.\nCoverage: public dependabot[bot], github-advanced-security[bot] (CodeQL), socket-security[bot], semgrep-code-kiarosama, coderabbitai[bot], Gitleaks workflow; private dependabot[bot], socket-security[bot], Gitleaks workflow, hosted Semgrep only on Sec12's nine repos. vercel[bot] and cloudflare-workers-and-pages are deploy apps, not security coverage.",
        prs.len(),
        pr_lines.join("\n"),
    );

    fp_parts.sort();
    context_if_new(
        &CooldownGate {
            state_path: state_path.as_deref(),
            last_fp: &last_fp,
            last_time,
            cooldown_minutes,
        },
        &fp_parts.join("|"),
        event_name,
        msg,
        client,
    )
}

#[cfg(test)]
#[path = "../tests/coverage_cases/dependabot_reports.rs"]
mod coverage_reports;
