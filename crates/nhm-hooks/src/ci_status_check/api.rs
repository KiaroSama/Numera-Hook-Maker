use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::process::Command;
use std::sync::LazyLock;

use nhm_core::budget::HookDeadline;
use nhm_core::clock::Utc;
use nhm_core::git_meta::get_git_hub_repository;
use nhm_core::hash::{sha256_hex, short_hash};
use nhm_protocol::ci_provenance::convert_to_ci_utc_time;
use nhm_protocol::client::HookInput;
use regex::Regex;
use serde_json::Value;

pub(crate) use super::capture::capture_command;

pub const DEFAULT_GH_BUDGET_SECONDS: u64 = 40;
pub const BILLING_ANNOTATION_RE: &str =
    r"(?i)(payments have failed|spending limit|billing & plans)";

static RE_ENDPOINT_PATH: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"^repos/[A-Za-z0-9_-]+/[A-Za-z0-9_.-]+(?:/(?:actions/runs(?:/[1-9][0-9]*(?:/attempts/[1-9][0-9]*/jobs|/jobs)?)?|commits/[0-9a-fA-F]{40}/(?:check-runs|status)|check-runs/[1-9][0-9]*/annotations|actions/runners|(?:branches|rules/branches)/[A-Za-z0-9_%./-]+))?$",
    )
    .ok()
});
static RE_DOT_SEG: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(^|/)\.{1,2}(/|$)").ok());
static RE_KV_PAIR: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^(per_page|page|head_sha|filter|status|event|branch)=([A-Za-z0-9_%./-]+)$").ok()
});
static RE_BILLING: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(BILLING_ANNOTATION_RE).ok());
static RE_GH_URL: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^(?:https://github\.com/|ssh://git@github\.com/|git@github\.com:)([^/\s]+)/([^/\s]+?)(?:\.git)?/?$").ok()
});
static RE_SHA_HEX: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(?:[a-f0-9]{40}|[a-f0-9]{64})$").ok());

#[derive(Debug, Clone)]
pub struct PushedHeadInfo {
    pub repo_slug: String,
    pub branch: String,
    pub sha: String,
    pub tracking_ref: String,
    pub remote_branch: String,
}

#[derive(Debug, Clone)]
pub struct CiSettings {
    pub failure_cooldown_minutes: i64,
    pub external_blocker_ttl_minutes: i64,
    pub external_blocker_recheck_minutes: i64,
    pub gh_budget_seconds: u64,
}

impl CiSettings {
    pub fn from_env(map: &HashMap<String, String>) -> Self {
        let parse_range = |key: &str, default: i64, min: i64, max: i64| -> i64 {
            map.get(key)
                .and_then(|v| v.trim().parse::<i64>().ok())
                .filter(|&v| v >= min && v <= max)
                .unwrap_or(default)
        };
        let gh_budget = map
            .get("GH_BUDGET_SECONDS")
            .and_then(|v| v.trim().parse::<u64>().ok())
            .filter(|&v| v > 0)
            .unwrap_or(DEFAULT_GH_BUDGET_SECONDS);
        Self {
            failure_cooldown_minutes: parse_range("FAILURE_COOLDOWN_MINUTES", 30, 0, 10080),
            external_blocker_ttl_minutes: parse_range(
                "EXTERNAL_BLOCKER_TTL_MINUTES",
                1440,
                0,
                10080,
            ),
            external_blocker_recheck_minutes: parse_range(
                "EXTERNAL_BLOCKER_RECHECK_MINUTES",
                15,
                0,
                1440,
            ),
            gh_budget_seconds: gh_budget,
        }
    }
}

pub struct CiRuntimeCtx {
    pub deadline: HookDeadline,
    pub budget_exhausted: bool,
    pub api_cache: HashMap<String, Value>,
    pub git_cache: HashMap<String, Vec<String>>,
    pub total_api_bytes: usize,
    api_attempts: usize,
    pub auth_project_key: String,
    pub auth_session_id: String,
    pub state_dir: String,
}

impl CiRuntimeCtx {
    pub fn new(
        budget_seconds: u64,
        state_dir: &str,
        cwd: &str,
        repo_slug: &str,
        input: &HookInput,
    ) -> Self {
        let clamped = budget_seconds.min(300);
        let project_key = short_hash(&format!(
            "{}|{}",
            dotnet_to_lower_invariant(cwd),
            dotnet_to_lower_invariant(repo_slug)
        ));
        Self {
            deadline: HookDeadline::from_timeout_seconds(clamped, 0),
            budget_exhausted: false,
            api_cache: HashMap::new(),
            git_cache: HashMap::new(),
            total_api_bytes: 0,
            api_attempts: 0,
            auth_project_key: project_key,
            auth_session_id: input.session_id_str().to_owned(),
            state_dir: state_dir.to_owned(),
        }
    }

    pub fn remaining_seconds(&self) -> u64 {
        self.deadline.remaining_seconds()
    }

    pub fn run_git(&mut self, cwd: &str, args: &[&str]) -> (bool, i32, Vec<String>) {
        let rem = self.remaining_seconds();
        if rem < 1 {
            return (false, 124, Vec::new());
        }
        let cache_key = format!("{cwd}|{}", args.join("\x1f"));
        if let Some(cached) = self.git_cache.get(&cache_key) {
            return (true, 0, cached.clone());
        }
        let timeout_secs = rem.min(5);
        let (ok, code, lines) = run_command_bounded("git", args, Some(cwd), timeout_secs, &[]);
        if ok && code == 0 && self.git_cache.len() < 256 {
            self.git_cache.insert(cache_key, lines.clone());
        }
        (ok, code, lines)
    }

    pub fn run_git_preserve_empty(&mut self, cwd: &str, args: &[&str]) -> (bool, i32, Vec<String>) {
        let rem = self.remaining_seconds();
        if rem < 1 {
            return (false, 124, Vec::new());
        }
        let timeout_secs = rem.min(5);
        let mut full_args = vec![
            "-c",
            "core.quotePath=false",
            "-c",
            "color.ui=false",
            "-C",
            cwd,
        ];
        full_args.extend_from_slice(args);
        run_command_raw("git", &full_args, None, timeout_secs)
    }

    pub fn run_gh(&mut self, args: &[&str]) -> (bool, i32, String) {
        let rem = self.remaining_seconds();
        if rem < 1 {
            self.budget_exhausted = true;
            return (false, 124, String::new());
        }
        let timeout_secs = rem.min(20);
        let (ok, code, out) = run_command_raw_text("gh", args, None, timeout_secs);
        if !ok && self.remaining_seconds() < 1 {
            self.budget_exhausted = true;
        }
        (ok, code, out)
    }

    pub fn read_gh_api(&mut self, endpoint: &str) -> Option<Value> {
        if !is_valid_ci_batch_endpoint(endpoint) {
            return None;
        }
        if let Some(cached) = self.api_cache.get(endpoint) {
            return Some(cached.clone());
        }
        if self.api_attempts >= 32 || self.remaining_seconds() < 1 {
            self.budget_exhausted = true;
            return None;
        }
        self.api_attempts += 1;
        let (ok, code, text) = self.run_gh(&["api", endpoint]);
        if !ok || code != 0 || text.trim().is_empty() || text.len() > 1_048_576 {
            return None;
        }
        if self.total_api_bytes + text.len() > 4_194_304 {
            return None;
        }
        let val: Value = serde_json::from_str(text.trim()).ok()?;
        self.total_api_bytes += text.len();
        self.api_cache.insert(endpoint.to_owned(), val.clone());
        Some(val)
    }

    pub fn test_gh_authenticated(&mut self) -> bool {
        let cache_path = Path::new(&self.state_dir)
            .join(format!("CiStatusCheck-Auth-{}.json", self.auth_project_key));
        let cacheable = !self.auth_session_id.is_empty() && !self.auth_project_key.is_empty();
        if cacheable
            && cache_path.is_file()
            && let Ok(raw) = std::fs::read_to_string(&cache_path)
            && let Ok(val) = serde_json::from_str::<Value>(&raw)
            && val.get("sessionId").and_then(Value::as_str) == Some(self.auth_session_id.as_str())
            && val.get("ok").and_then(Value::as_bool) == Some(true)
        {
            return true;
        }
        let (ok, code, _) = self.run_gh(&["auth", "status"]);
        let authed = ok && code == 0;
        if authed && cacheable {
            let _ = std::fs::create_dir_all(&self.state_dir);
            let doc = serde_json::json!({
                "schema": 1,
                "sessionId": self.auth_session_id,
                "ok": true,
                "checkedUtc": Utc::now().to_rfc3339(),
            });
            if let Ok(text) = serde_json::to_string(&doc) {
                let _ = std::fs::write(&cache_path, text);
            }
        }
        authed
    }
}

pub fn run_command_bounded(
    program: &str,
    args: &[&str],
    cwd: Option<&str>,
    timeout_secs: u64,
    env_vars: &[(&str, &str)],
) -> (bool, i32, Vec<String>) {
    let mut cmd = Command::new(program);
    if let Some(dir) = cwd {
        cmd.arg("-C").arg(dir);
    }
    cmd.args(args);
    for (k, v) in env_vars {
        cmd.env(k, v);
    }
    let (ok, code, text) = capture_command(&mut cmd, timeout_secs, 1_048_576);
    (ok, code, text.lines().map(str::to_owned).collect())
}

pub fn run_command_raw(
    program: &str,
    args: &[&str],
    cwd: Option<&str>,
    timeout_secs: u64,
) -> (bool, i32, Vec<String>) {
    let (ok, code, text) = run_command_raw_text(program, args, cwd, timeout_secs);
    let trimmed = text
        .strip_suffix('\n')
        .unwrap_or(&text)
        .strip_suffix('\r')
        .unwrap_or_else(|| text.strip_suffix('\n').unwrap_or(&text));
    let lines = trimmed
        .split('\n')
        .map(|s| s.trim_end_matches('\r').to_owned())
        .collect();
    (ok, code, lines)
}

pub fn run_command_raw_text(
    program: &str,
    args: &[&str],
    cwd: Option<&str>,
    timeout_secs: u64,
) -> (bool, i32, String) {
    let mut cmd = Command::new(program);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    cmd.args(args);
    let (ok, code, text) = capture_command(&mut cmd, timeout_secs, 1_048_576);
    (ok, if code == 127 { 1 } else { code }, text)
}

pub fn get_pushed_head_info(cwd: &str) -> Option<PushedHeadInfo> {
    get_pushed_head_info_with_deadline(cwd, HookDeadline::from_timeout_seconds(12, 0))
}

pub(super) fn get_pushed_head_info_with_deadline(
    cwd: &str,
    deadline: HookDeadline,
) -> Option<PushedHeadInfo> {
    let repo = get_git_hub_repository(cwd)?;
    if repo.branch.trim().is_empty() || repo.tracking_ref.trim().is_empty() {
        return None;
    }
    let range = format!("{}..HEAD", repo.tracking_ref);
    let (ok, _, ahead_lines) = run_command_bounded(
        "git",
        &["rev-list", "--count", &range],
        Some(cwd),
        deadline.clamp_timeout_seconds(5)?,
        &[],
    );
    if !ok {
        return None;
    }
    let ahead: i64 = ahead_lines
        .first()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(1);
    if ahead > 0 {
        return None;
    }
    let (sha_ok, _, sha_lines) = run_command_bounded(
        "git",
        &["rev-parse", "HEAD"],
        Some(cwd),
        deadline.clamp_timeout_seconds(5)?,
        &[],
    );
    if !sha_ok {
        return None;
    }
    let sha = sha_lines
        .first()
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    if sha.is_empty() {
        return None;
    }
    let prefix = format!("{}/", repo.remote);
    let remote_branch = repo.tracking_ref.strip_prefix(&prefix)?.to_owned();
    Some(PushedHeadInfo {
        repo_slug: repo.repository,
        branch: repo.branch,
        sha,
        tracking_ref: repo.tracking_ref,
        remote_branch,
    })
}

pub fn is_valid_ci_batch_endpoint(endpoint: &str) -> bool {
    if endpoint.trim().is_empty() || endpoint.len() > 2048 {
        return false;
    }
    let parts: Vec<&str> = endpoint.split('?').collect();
    if parts.len() > 2 {
        return false;
    }
    if !RE_ENDPOINT_PATH
        .as_ref()
        .is_some_and(|re| re.is_match(parts[0]))
    {
        return false;
    }
    for segment in parts[0].split('/') {
        if RE_DOT_SEG.as_ref().is_some_and(|re| re.is_match(segment)) || segment.contains('%') {
            return false;
        }
    }
    if parts.len() == 2 {
        let mut keys = HashSet::new();
        for pair in parts[1].split('&') {
            let Some(caps) = RE_KV_PAIR.as_ref().and_then(|re| re.captures(pair)) else {
                return false;
            };
            if !keys.insert(caps[1].to_owned()) {
                return false;
            }
        }
    }
    true
}

pub fn read_ci_workload_collection(
    ctx: &mut CiRuntimeCtx,
    endpoint: &str,
    field: &str,
    identity_field: &str,
    expected_sha: &str,
) -> Option<Value> {
    if !is_valid_ci_batch_endpoint(endpoint) {
        return None;
    }
    let (_, query) = endpoint.split_once('?')?;
    let mut per_page = None;
    for pair in query.split('&') {
        match pair.split_once('=')? {
            ("page", _) => return None,
            ("per_page", "50") => per_page = Some(50),
            ("per_page", "100") => per_page = Some(100),
            ("per_page", _) => return None,
            _ => {}
        }
    }
    let per_page = per_page?;
    let mut first: Option<Value> = None;
    let mut total: i64 = -1;
    let mut rows: Vec<Value> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for page in 1..=32 {
        let url = if page == 1 {
            endpoint.to_owned()
        } else {
            format!("{endpoint}&page={page}")
        };
        let doc = ctx.read_gh_api(&url)?;
        let count = doc.get("total_count").and_then(Value::as_i64)?;
        if count < 0 || count > (32 * per_page) as i64 {
            return None;
        }
        if page == 1 {
            total = count;
            first = Some(doc.clone());
        } else if count != total {
            return None;
        }
        if !expected_sha.is_empty() && doc.get("sha").and_then(Value::as_str) != Some(expected_sha)
        {
            return None;
        }
        let items = doc.get(field)?.as_array()?;
        let expected_len = per_page.min((total as usize).saturating_sub(rows.len()));
        if items.len() != expected_len {
            return None;
        }
        for item in items {
            if item.is_null() {
                return None;
            }
            let key = json_id_or_str(item.get(identity_field));
            if key.trim().is_empty()
                || (identity_field == "id" && !is_pos_int(&key))
                || !seen.insert(key)
            {
                return None;
            }
            rows.push(item.clone());
        }
        if rows.len() == total as usize {
            let mut out = first?;
            if let Some(obj) = out.as_object_mut() {
                obj.insert(field.to_owned(), Value::Array(rows));
            }
            return Some(out);
        }
    }
    None
}

pub fn test_ci_billing_blocked(ctx: &mut CiRuntimeCtx, repo_slug: &str, sha: &str) -> bool {
    billing_checks(ctx, repo_slug, sha, None)
}

pub(super) fn test_ci_billing_blocked_for_runs(
    ctx: &mut CiRuntimeCtx,
    repo_slug: &str,
    sha: &str,
    runs: &[Value],
) -> bool {
    let failed: Vec<_> = runs
        .iter()
        .filter(|run| {
            matches!(
                json_str(run.get("conclusion")).as_str(),
                "failure" | "startup_failure"
            )
        })
        .collect();
    let suites: HashSet<String> = failed
        .iter()
        .map(|run| json_id_or_str(run.get("check_suite_id")))
        .collect();
    if suites.len() != failed.len() || suites.iter().any(|id| !is_pos_int(id)) {
        return false;
    }
    billing_checks(ctx, repo_slug, sha, Some(&suites))
}

fn billing_checks(
    ctx: &mut CiRuntimeCtx,
    repo_slug: &str,
    sha: &str,
    expected_suites: Option<&HashSet<String>>,
) -> bool {
    const MAX_PAGES: usize = 20;
    const PER_PAGE: usize = 100;
    let mut check_runs: Vec<Value> = Vec::new();
    let mut seen = HashSet::new();
    let mut total_count: i64 = -1;
    for page in 1..=MAX_PAGES {
        let ep =
            format!("repos/{repo_slug}/commits/{sha}/check-runs?per_page={PER_PAGE}&page={page}");
        let Some(parsed) = ctx.read_gh_api(&ep) else {
            return false;
        };
        let Some(tc) = parsed.get("total_count").and_then(Value::as_i64) else {
            return false;
        };
        let Some(runs) = parsed.get("check_runs").and_then(Value::as_array) else {
            return false;
        };
        if page == 1 {
            total_count = tc;
            if total_count < 0 || total_count > (MAX_PAGES * PER_PAGE) as i64 {
                return false;
            }
        }
        if tc != total_count
            || runs.len() != PER_PAGE.min((total_count as usize).saturating_sub(check_runs.len()))
        {
            return false;
        }
        for cr in runs {
            let id = json_id_or_str(cr.get("id"));
            if !is_pos_int(&id) || !seen.insert(id) {
                return false;
            }
            check_runs.push(cr.clone());
        }
        if check_runs.len() as i64 >= total_count || runs.is_empty() {
            break;
        }
    }
    if total_count < 0 || check_runs.len() as i64 != total_count {
        return false;
    }
    let mut failing_ids = Vec::new();
    let mut seen_suites = HashSet::new();
    for cr in &check_runs {
        let concl = json_str(cr.get("conclusion")).to_ascii_lowercase();
        if !matches!(concl.as_str(), "success" | "skipped" | "neutral") {
            if !matches!(concl.as_str(), "failure" | "startup_failure") {
                return false;
            }
            let id = json_id_or_str(cr.get("id"));
            let count = cr
                .get("output")
                .and_then(|out| out.get("annotations_count"))
                .and_then(Value::as_u64);
            if let Some(suites) = expected_suites {
                let suite = json_id_or_str(cr.get("check_suite").and_then(|s| s.get("id")));
                if !suites.contains(&suite)
                    || cr.get("head_sha").and_then(Value::as_str) != Some(sha)
                    || count.is_none()
                {
                    return false;
                }
                seen_suites.insert(suite);
            }
            failing_ids.push((id, count));
        }
    }
    if failing_ids.is_empty() {
        return false;
    }
    if expected_suites.is_some_and(|expected| *expected != seen_suites) {
        return false;
    }
    failing_ids.iter().all(|(id, count)| {
        check_run_billing_verdict(ctx, repo_slug, id, MAX_PAGES, PER_PAGE, *count) == "billing"
    })
}

fn check_run_billing_verdict(
    ctx: &mut CiRuntimeCtx,
    repo_slug: &str,
    check_run_id: &str,
    max_pages: usize,
    per_page: usize,
    expected_count: Option<u64>,
) -> &'static str {
    let mut saw_billing = false;
    let mut total = 0u64;
    let mut seen_pages = HashSet::new();
    for page in 1..=max_pages {
        let ep = format!(
            "repos/{repo_slug}/check-runs/{check_run_id}/annotations?per_page={per_page}&page={page}"
        );
        let Some(val) = ctx.read_gh_api(&ep) else {
            return "unverifiable";
        };
        let Some(anns) = val.as_array() else {
            return "unverifiable";
        };
        if !anns.is_empty() && !seen_pages.insert(repo_identity_hash(&val.to_string())) {
            return "unverifiable";
        }
        if anns.len() > per_page {
            return "unverifiable";
        }
        total += anns.len() as u64;
        if expected_count.is_some_and(|count| total > count) {
            return "unverifiable";
        }
        for ann in anns {
            let level = json_str(ann.get("annotation_level")).to_ascii_lowercase();
            let msg = json_str(ann.get("message"));
            if level == "failure" && RE_BILLING.as_ref().is_some_and(|re| re.is_match(&msg)) {
                saw_billing = true;
            } else if level == "failure" || level.is_empty() {
                return "other";
            }
        }
        if anns.len() < per_page || expected_count == Some(total) {
            if expected_count.is_some_and(|count| count != total) {
                return "unverifiable";
            }
            return if saw_billing { "billing" } else { "none" };
        }
    }
    "unverifiable"
}

pub fn json_str(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => if *b { "True" } else { "False" }.to_owned(),
        _ => String::new(),
    }
}

pub fn json_id_or_str(v: Option<&Value>) -> String {
    match v {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        _ => String::new(),
    }
}

pub fn is_pos_int(s: &str) -> bool {
    !s.is_empty()
        && s.as_bytes()[0].is_ascii_digit()
        && s.as_bytes()[0] != b'0'
        && s.bytes().all(|b| b.is_ascii_digit())
}

pub fn dotnet_to_lower_invariant(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\u{0130}' | '\u{017F}' => out.push(ch),
            _ => out.extend(ch.to_lowercase()),
        }
    }
    out
}

pub fn parse_utc_time(val: Option<&Value>) -> Option<Utc> {
    let s = val?.as_str()?;
    convert_to_ci_utc_time(s)
}

pub fn match_github_url_slug(url: &str, expected_slug: &str) -> bool {
    RE_GH_URL
        .as_ref()
        .and_then(|re| re.captures(url.trim()))
        .is_some_and(|c| format!("{}/{}", &c[1], &c[2]).eq_ignore_ascii_case(expected_slug))
}

pub fn is_sha_hex(s: &str) -> bool {
    RE_SHA_HEX.as_ref().is_some_and(|re| re.is_match(s))
}

pub fn repo_identity_hash(text: &str) -> String {
    sha256_hex(text.as_bytes())
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/ci_api.rs"]
mod coverage_ci_api;
