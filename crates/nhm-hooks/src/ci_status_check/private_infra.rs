use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;

use chrono::{DateTime, Utc};
use nhm_core::hash::short_hash;
use nhm_core::paths::normalize_path;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use nhm_protocol::delivery::{get_delivery_identity, invoke_delivery_claim};
use regex::Regex;
use serde_json::Value;

use crate::common::message_output;

use super::api::{
    CiRuntimeCtx, dotnet_to_lower_invariant, json_id_or_str, json_str, parse_utc_time,
};

static RE_WIN_CTX: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9_. /():-]{0,199}$").ok());
static RE_GITLEAKS: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"(?i)gitleaks").ok());
static RE_SEC_WF: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)gitleaks|codeql|semgrep|security|dependabot").ok());
static RE_ID_19: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^[1-9][0-9]{0,18}$").ok());
static RE_GITLEAKS_WF: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\.github/workflows/gitleaks\.ya?ml$").ok());
static RE_GROUP: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9][A-Za-z0-9 _.-]{0,99}$").ok());
static RE_LABEL: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_.-]+$").ok());
static RE_SENGI_LABEL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)^sengi(?:[._-]|$)").ok());
static RE_CIRCLE_URL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^https://(?:app\.)?circleci\.com/[A-Za-z0-9_./-]+/?$").ok());
static RE_CIRCLE_BAD: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"/\.\.?(/|$)|//[^/]+//").ok());
static RE_REPO_SLUG: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+$").ok());
static RE_BRANCH: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*$").ok());
static RE_BRANCH_BAD: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?:^|/)\.{1,2}(?:/|$)").ok());
static RE_SHA40: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^[a-f0-9]{40}$").ok());

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CircleState {
    Pending,
    Unverified,
    Failed,
    Success(DateTime<Utc>),
}

pub fn test_ci_circle_target(target: &str, prefix: &str) -> bool {
    if !RE_CIRCLE_URL.as_ref().is_some_and(|re| re.is_match(target))
        || RE_CIRCLE_BAD.as_ref().is_some_and(|re| re.is_match(target))
    {
        return false;
    }
    if prefix.is_empty() {
        return target.ends_with('/');
    }
    target.len() > prefix.len() && target.starts_with(prefix)
}

pub fn test_ci_private_workload_review(binding: &Value, workflows: &[Value], branch: &str) -> bool {
    if !binding.is_object() {
        return false;
    }
    let win_ctx = json_str(binding.get("windowsContext"));
    if !RE_WIN_CTX.as_ref().is_some_and(|re| re.is_match(&win_ctx))
        || RE_GITLEAKS.as_ref().is_some_and(|re| re.is_match(&win_ctx))
    {
        return false;
    }
    let app = json_id_or_str(binding.get("windowsAppId"));
    let creator = json_id_or_str(binding.get("windowsCreatorId"));
    let prefix = json_str(binding.get("windowsTargetPrefix"));
    if (app.is_empty() && creator.is_empty())
        || (!app.is_empty() && !RE_ID_19.as_ref().is_some_and(|re| re.is_match(&app)))
        || (creator.is_empty() && !prefix.is_empty())
        || (!creator.is_empty()
            && (!RE_ID_19.as_ref().is_some_and(|re| re.is_match(&creator))
                || !test_ci_circle_target(&prefix, "")))
    {
        return false;
    }
    let linux_wf = json_str(binding.get("linuxWorkflow"));
    let linux: Vec<&Value> = workflows
        .iter()
        .filter(|w| {
            json_str(w.get("path")) == linux_wf
                && json_str(w.get("branch")) == branch
                && matches!(
                    json_str(w.get("event")).as_str(),
                    "push" | "workflow_dispatch"
                )
        })
        .collect();
    let scan: Vec<&Value> = workflows
        .iter()
        .filter(|w| {
            json_str(w.get("event")) == "push"
                && json_str(w.get("branch")) == branch
                && RE_GITLEAKS_WF
                    .as_ref()
                    .is_some_and(|re| re.is_match(&json_str(w.get("path"))))
        })
        .collect();
    if linux.len() != 1
        || scan.len() != 1
        || RE_SEC_WF
            .as_ref()
            .is_some_and(|re| re.is_match(&json_str(linux[0].get("path"))))
    {
        return false;
    }
    let linux_job_name = json_str(binding.get("linuxJob"));
    let linux_jobs_count = linux[0]
        .get("jobs")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|j| {
                    json_str(j.get("name")) == linux_job_name && j.get("disposition").is_none()
                })
                .count()
        })
        .unwrap_or(0);
    let scan_jobs_count = scan[0]
        .get("jobs")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter(|j| {
                    json_str(j.get("name")) == "Gitleaks secret scan"
                        && j.get("disposition").is_none()
                })
                .count()
        })
        .unwrap_or(0);
    let group = json_str(binding.get("linuxRunnerGroup"));
    let Some(labels) = binding.get("linuxLabels").and_then(Value::as_array) else {
        return false;
    };
    if linux_jobs_count != 1
        || scan_jobs_count != 1
        || !RE_GROUP.as_ref().is_some_and(|re| re.is_match(&group))
        || !(1..=16).contains(&labels.len())
    {
        return false;
    }
    let mut seen = HashSet::new();
    let mut has_sengi = false;
    for lbl in labels {
        let Some(s) = lbl.as_str() else {
            return false;
        };
        if !RE_LABEL.as_ref().is_some_and(|re| re.is_match(s)) || !seen.insert(s) {
            return false;
        }
        if RE_SENGI_LABEL.as_ref().is_some_and(|re| re.is_match(s)) {
            has_sengi = true;
        }
    }
    has_sengi
}

pub fn get_ci_circle_observation(
    binding: &Value,
    checks: &[Value],
    statuses: &[Value],
    sha: &str,
) -> CircleState {
    let context = json_str(binding.get("windowsContext"));
    let app = json_id_or_str(binding.get("windowsAppId"));
    let creator = json_id_or_str(binding.get("windowsCreatorId"));
    let prefix = json_str(binding.get("windowsTargetPrefix"));
    let mut check_count = 0usize;
    let mut status_count = 0usize;
    let mut rows: Vec<(String, Option<Value>)> = Vec::new();

    for check in checks {
        if json_str(check.get("name")) != context {
            continue;
        }
        check_count += 1;
        let check_app = json_id_or_str(check.get("app").and_then(|a| a.get("id")));
        if app.is_empty() || check_app != app || json_str(check.get("head_sha")) != sha {
            return CircleState::Unverified;
        }
        let state = if json_str(check.get("status")) == "completed" {
            json_str(check.get("conclusion"))
        } else {
            "pending".to_owned()
        };
        rows.push((state, check.get("completed_at").cloned()));
    }
    for status in statuses {
        if json_str(status.get("context")) != context {
            continue;
        }
        status_count += 1;
        let creator_id = json_id_or_str(status.get("creator").and_then(|c| c.get("id")));
        let target_url = json_str(status.get("target_url"));
        if creator.is_empty()
            || creator_id != creator
            || !test_ci_circle_target(&target_url, &prefix)
        {
            return CircleState::Unverified;
        }
        rows.push((
            json_str(status.get("state")),
            status.get("updated_at").cloned(),
        ));
    }
    if check_count > 1 || status_count > 1 {
        return CircleState::Unverified;
    }
    if rows.is_empty() || rows.iter().any(|(s, _)| s == "pending") {
        return CircleState::Pending;
    }
    let now = Utc::now();
    let mut oldest: Option<DateTime<Utc>> = None;
    for (state, time_val) in &rows {
        if matches!(
            state.as_str(),
            "cancelled" | "timed_out" | "stale" | "error" | "startup_failure"
        ) {
            return CircleState::Unverified;
        }
        if state != "success" {
            return CircleState::Failed;
        }
        let Some(t) = parse_utc_time(time_val.as_ref()) else {
            return CircleState::Unverified;
        };
        if t > now {
            return CircleState::Unverified;
        }
        oldest = Some(match oldest {
            Some(prev) if prev <= t => prev,
            _ => t,
        });
    }
    match oldest {
        Some(t) => CircleState::Success(t),
        None => CircleState::Unverified,
    }
}

pub fn test_ci_sengi_job(binding: &Value, job: &Value) -> bool {
    let Some(labels) = job.get("labels").and_then(Value::as_array) else {
        return false;
    };
    let Some(expected) = binding.get("linuxLabels").and_then(Value::as_array) else {
        return false;
    };
    let label_strs: Vec<String> = labels.iter().map(|v| json_str(Some(v))).collect();
    let exp_strs: Vec<String> = expected.iter().map(|v| json_str(Some(v))).collect();
    let uniq: HashSet<&str> = label_strs.iter().map(String::as_str).collect();
    label_strs.len() == exp_strs.len()
        && uniq.len() == label_strs.len()
        && label_strs.iter().all(|l| exp_strs.iter().any(|e| e == l))
        && json_str(job.get("runner_group_name")) == json_str(binding.get("linuxRunnerGroup"))
}

pub fn get_ci_remote_tip(
    ctx: &mut CiRuntimeCtx,
    repo_slug: &str,
    branch: &str,
    fresh: bool,
) -> String {
    if !RE_REPO_SLUG
        .as_ref()
        .is_some_and(|re| re.is_match(repo_slug))
        || !RE_BRANCH.as_ref().is_some_and(|re| re.is_match(branch))
        || RE_BRANCH_BAD.as_ref().is_some_and(|re| re.is_match(branch))
    {
        return String::new();
    }
    let ep = format!("repos/{repo_slug}/branches/{branch}");
    let tip = if fresh {
        let (ok, code, text) = ctx.run_gh(&["api", &ep, "--jq", ".commit.sha"]);
        if !ok || code != 0 {
            return String::new();
        }
        let lines: Vec<&str> = text.lines().collect();
        if lines.len() != 1 {
            return String::new();
        }
        lines[0].trim().to_owned()
    } else {
        let Some(res) = ctx.read_gh_api(&ep) else {
            return String::new();
        };
        json_str(res.get("commit").and_then(|c| c.get("sha")))
    };
    if RE_SHA40.as_ref().is_some_and(|re| re.is_match(&tip)) {
        tip
    } else {
        String::new()
    }
}

pub fn get_ci_repository_visibility(ctx: &mut CiRuntimeCtx, repo_slug: &str) -> &'static str {
    if !RE_REPO_SLUG
        .as_ref()
        .is_some_and(|re| re.is_match(repo_slug))
    {
        return "unknown";
    }
    let ep = format!("repos/{repo_slug}");
    let Some(repo) = ctx.read_gh_api(&ep) else {
        return "unknown";
    };
    if !json_str(repo.get("full_name")).eq_ignore_ascii_case(repo_slug) {
        return "unknown";
    }
    let Some(is_priv) = repo.get("private").and_then(Value::as_bool) else {
        return "unknown";
    };
    match (json_str(repo.get("visibility")).as_str(), is_priv) {
        ("public", false) => "public",
        ("private", true) => "private",
        _ => "unknown",
    }
}

pub fn get_ci_cloud_recovery(ctx: &mut CiRuntimeCtx, repo_slug: &str) -> &'static str {
    match get_ci_repository_visibility(ctx, repo_slug) {
        "private" => {
            "Operator setup only: sengi.run Linux: install GitHub App, grant repo access, select Ubuntu 24.04. circleci.com Windows: connect repo, set job, bind GitHub result. Ask the operator on failure. No local fallback."
        }
        "public" => {
            "Use native GitHub-hosted runners only. Check Actions access; Ask the operator on failure. No local fallback."
        }
        _ => {
            "Confirm repo visibility before routing. Ask the operator if inaccessible. No local fallback."
        }
    }
}

pub fn get_ci_visibility_reminder(sha: &str) -> String {
    format!(
        "CI execution verified: {sha}. Reports/UI UNVERIFIED: global-github-automation-rules.md Section8 FULL before all-test claim. No auto dispatch/upload."
    )
}

pub fn emit_ci_visibility_reminder(
    input: &HookInput,
    sha: &str,
    state_dir: &str,
    event_name: &str,
    client: Option<ClientId>,
) -> Option<HookOutput> {
    let key = short_hash(&dotnet_to_lower_invariant(&normalize_path(input.cwd_str())));
    let claim_path =
        Path::new(state_dir).join(format!("CiStatusCheck-Visibility-{key}.claims.json"));
    let val = input.to_value();
    let identity = get_delivery_identity(&val);
    let outcome = invoke_delivery_claim(&claim_path, &identity, sha, -1, false).ok()?;
    let reminder = get_ci_visibility_reminder(sha);
    if outcome.admitted {
        Some(message_output(
            event_name,
            HookResultKind::Advisory,
            "Ci-Status-Check",
            reminder,
            client,
        ))
    } else if !outcome.ok {
        Some(message_output(
            event_name,
            HookResultKind::Advisory,
            "Ci-Status-Check",
            format!("CI visibility reservation UNVERIFIED; {reminder}"),
            client,
        ))
    } else {
        None
    }
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/ci_private_infra.rs"]
mod coverage_ci_private_infra;
