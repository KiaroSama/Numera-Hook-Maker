//! Port of `hooks/Dependabot-Check/Dependabot-Check.ps1`.

use crate::ci_status_check::api::capture_command;
use nhm_core::budget::HookDeadline;
use std::fs;
use std::path::Path;
use std::process::Command;
use std::sync::LazyLock;

use nhm_core::clock::Utc;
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
    static GROUP_RE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"(?i)\bthe\s+\S+.*\bgroup\b").ok());
    if let Some(group_re) = GROUP_RE.as_ref()
        && group_re.is_match(title)
    {
        return "grouped";
    }
    static VERSION_RE: LazyLock<Option<Regex>> =
        LazyLock::new(|| Regex::new(r"from\s+([0-9][\w.+-]*)\s+to\s+([0-9][\w.+-]*)").ok());
    if let Some(ver_re) = VERSION_RE.as_ref()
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
    let mut counts = [0usize; 5];
    if let Some(arr) = pr.get("statusCheckRollup").and_then(Value::as_array) {
        for check in arr {
            if check.is_null() {
                continue;
            }
            let status = json_str_field(Some(check), "status").to_ascii_uppercase();
            let conclusion = json_str_field(Some(check), "conclusion").to_ascii_uppercase();
            let legacy = json_str_field(Some(check), "state").to_ascii_uppercase();
            let result = if !status.is_empty() && status != "COMPLETED" {
                "PENDING"
            } else if status == "COMPLETED" {
                conclusion.as_str()
            } else {
                legacy.as_str()
            };
            let index = match result {
                "SUCCESS" => 0,
                "FAILURE" | "ERROR" | "TIMED_OUT" | "CANCELLED" | "STARTUP_FAILURE" | "STALE"
                | "ACTION_REQUIRED" => 1,
                "SKIPPED" => 2,
                "NEUTRAL" => 3,
                _ => 4,
            };
            counts[index] += 1;
        }
    }
    if counts.iter().all(|&count| count == 0) {
        return "no checks reported".to_owned();
    }
    counts
        .iter()
        .zip(["pass", "FAILED", "skipped", "neutral", "pending"])
        .filter(|(count, _)| **count != 0)
        .map(|(count, label)| format!("{count} {label}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Exact per-project markers shared by the writer and complete removal.
pub fn cooldown_filenames(cwd: &str, repo_slug: &str) -> [String; 2] {
    let hash = short_hash(&format!(
        "{}|{}",
        cwd.to_ascii_lowercase(),
        repo_slug.to_ascii_lowercase()
    ));
    [
        format!("DependabotCheck-{hash}.txt"),
        format!("DependabotCheck-{hash}.limited.txt"),
    ]
}

fn read_cached_cooldown(path: &Path) -> (String, Utc) {
    let Ok(raw) = fs::read_to_string(path) else {
        return (String::new(), Utc::MIN);
    };
    let lines: Vec<&str> = raw.lines().collect();
    if lines.len() < 2 {
        return (String::new(), Utc::MIN);
    }
    let fp = lines[0].trim().to_owned();
    let ts = Utc::parse_from_rfc3339(lines[1].trim()).unwrap_or(Utc::MIN);
    (fp, ts)
}

struct CooldownGate<'a> {
    state_path: Option<&'a Path>,
    last_fp: &'a str,
    last_time: Utc,
    cooldown_minutes: i64,
}

fn context_if_new(
    gate: &CooldownGate<'_>,
    fp: &str,
    event_name: &str,
    message: String,
    client: Option<ClientId>,
) -> HookOutput {
    if fp == gate.last_fp && (Utc::now() - gate.last_time).as_mins() < gate.cooldown_minutes {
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

    let deadline = HookDeadline::from_timeout_seconds(
        crate::common::runtime_timeout(HOOK_NAME).unwrap_or(60),
        5,
    );
    let (ok, _, inside) = capture_command(
        Command::new("git").args(["-C", cwd, "rev-parse", "--is-inside-work-tree"]),
        deadline.remaining_seconds().min(5),
        65_536,
    );
    if !ok || inside.trim() != "true" {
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

    let [state_path, limit_path] = match hookmaker_state_dir() {
        Some(dir) => cooldown_filenames(cwd, &repo_slug).map(|name| Some(dir.join(name))),
        None => [None, None],
    };
    let (last_fp, last_time) = state_path
        .as_deref()
        .map(read_cached_cooldown)
        .unwrap_or((String::new(), Utc::MIN));

    // B-10: Skip spawning `gh` during active cooldown when a prior finding fingerprint exists.
    if cooldown_minutes > 0
        && !last_fp.is_empty()
        && last_time != Utc::MIN
        && (Utc::now() - last_time).as_mins() < cooldown_minutes
    {
        return silent_output(event_name, client);
    }

    let mut limit_reason = String::new();
    let (authenticated, _, _) = capture_command(
        Command::new("gh").args(["auth", "status"]),
        deadline.remaining_seconds().min(10),
        1_048_576,
    );
    if !authenticated {
        limit_reason = "gh is not authenticated or authentication unavailable".to_owned();
    }
    let mut prs: Vec<Value> = Vec::new();
    let mut capped = false;
    if limit_reason.is_empty() {
        let limit = pr_limit.max(30);
        let (ok, _, raw) = capture_command(Command::new("gh").args([
                "pr", "list", "--repo", &repo_slug, "--author", "app/dependabot", "--state", "open",
                "--json", "number,title,author,headRefName,baseRefName,headRefOid,isDraft,mergeStateStatus,labels,statusCheckRollup",
                "--limit", &limit.to_string(),
            ]), deadline.remaining_seconds().min(20), 1_048_576);
        if ok && let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&raw) {
            capped = items.len() >= limit;
            let returned = items.len();
            let mut numbers = std::collections::HashSet::new();
            for pr in items {
                let login = json_str_field(pr.get("author"), "login");
                if login.is_empty() {
                    limit_reason = "gh pull request evidence is malformed".to_owned();
                    break;
                }
                if !matches!(login, "app/dependabot" | "dependabot" | "dependabot[bot]") {
                    continue;
                }
                let valid = pr
                    .get("number")
                    .and_then(Value::as_u64)
                    .is_some_and(|n| n > 0 && numbers.insert(n))
                    && [
                        "title",
                        "headRefName",
                        "baseRefName",
                        "headRefOid",
                        "mergeStateStatus",
                    ]
                    .iter()
                    .all(|key| pr.get(key).is_some_and(Value::is_string))
                    && pr
                        .get("headRefOid")
                        .and_then(Value::as_str)
                        .is_some_and(|sha| {
                            sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit())
                        })
                    && pr.get("isDraft").is_some_and(Value::is_boolean)
                    && ["labels", "statusCheckRollup"]
                        .iter()
                        .all(|key| pr.get(key).is_some_and(Value::is_array));
                if !valid {
                    limit_reason = "gh pull request evidence is malformed".to_owned();
                    break;
                }
                prs.push(pr);
            }
            if returned > 0 && prs.is_empty() && limit_reason.is_empty() {
                limit_reason = "gh returned no verified Dependabot rows".to_owned();
            }
        } else {
            limit_reason = "gh could not query pull requests with complete evidence".to_owned();
        }
    }

    if !limit_reason.is_empty() {
        let (limited_fp, limited_time) = limit_path
            .as_deref()
            .map(read_cached_cooldown)
            .unwrap_or((String::new(), Utc::MIN));
        let msg = format!(
            "DEPENDABOT CHECK ({repo_slug}): pending Dependabot work UNVERIFIED because {limit_reason}. Report the limit."
        );
        return context_if_new(
            &CooldownGate {
                state_path: limit_path.as_deref(),
                last_fp: &limited_fp,
                last_time: limited_time,
                cooldown_minutes,
            },
            &format!("limited:{limit_reason}"),
            event_name,
            msg,
            client,
        );
    }

    if let Some(path) = limit_path.as_deref() {
        let _ = fs::remove_file(path);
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
        let sha7 = sha.get(..7).unwrap_or(sha);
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
        let draft = pr.get("isDraft").and_then(Value::as_bool).unwrap_or(false);
        let kind = update_kind(pr);
        let base = json_str_field(Some(pr), "baseRefName");
        fp_parts.push(format!(
            "{number}:{sha}:{merge_state}:{chk}:{kind}:{draft}:{base}"
        ));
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
    let security = prs
        .iter()
        .filter(|pr| update_kind(pr) == "SECURITY")
        .map(|pr| format!("#{}", pr["number"]))
        .collect::<Vec<_>>();
    let priority_note = if security.is_empty() {
        "None of these are marked SECURITY.".to_owned()
    } else {
        format!(
            "PRs marked SECURITY by title/label (severity unverified): {}.",
            security.join(", ")
        )
    };
    let completeness = if capped {
        " (query cap reached; total incomplete)"
    } else {
        ""
    };
    fp_parts.push(format!("capped={capped}"));

    let msg = format!(
        "DEPENDABOT CHECK ({repo_slug}): {} pending Dependabot PR(s){completeness} (verified app/dependabot):\n{}{more_note}\n{priority_note} BEFORE action global-github-automation-rules.md Dependabot FULL. Unrelated incl.SECURITY: defer; interrupt only if requested/relevant/confirmed unsafe. No label-only action/auto MAJOR/PRERELEASE.\nCoverage: public dependabot[bot], github-advanced-security[bot] (CodeQL), socket-security[bot], semgrep-code-kiarosama, coderabbitai[bot], Gitleaks workflow; private dependabot[bot], socket-security[bot], Gitleaks workflow, hosted Semgrep only on Sec12's nine repos. vercel[bot] and cloudflare-workers-and-pages are deploy apps, not security coverage.",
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
