use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use nhm_core::manual_workflow::get_workflow_top_triggers;
use regex::Regex;
use serde_json::{Value, json};

use super::api::{CiRuntimeCtx, is_pos_int, json_str, parse_utc_time, repo_identity_hash};
use super::literal::get_ci_literal_workflow;

static RE_GITLEAKS: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"(?i)gitleaks").ok());
static RE_WF_PATH: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml$").ok());
static RE_TINY_JOB: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"  ([A-Za-z0-9_-]+):\n    runs-on: [A-Za-z0-9_.-]+\n    steps:\n(?:      - name: [A-Za-z0-9 _./()-]+\n        run: [^\r\n{}|>&*!]+\n)+",
    )
    .ok()
});
static RE_TINY_STEP: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?m)^      - name: ([A-Za-z0-9 _./()-]+)$").ok());
static RE_TINY_ALL: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"\Aon: \[(?:workflow_dispatch|push)\]\njobs:\n(?:  [A-Za-z0-9_-]+:\n    runs-on: [A-Za-z0-9_.-]+\n    steps:\n(?:      - name: [A-Za-z0-9 _./()-]+\n        run: [^\r\n{}|>&*!]+\n)+)+\z",
    )
    .ok()
});
static RE_PRE_POST: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^(?:Post|Pre) ").ok());
static RE_AUX_ANALYZE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^Analyze \([A-Za-z0-9_+., /-]+\)$").ok());
static RE_JOBS_TOP: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^jobs\s*:").ok());
static RE_JOB_IF: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^\s+if\s*:").ok());
static RE_PUSH_HDR: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^\s+push\s*:").ok());
static RE_PATH_FILT: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s+(?:paths|paths-ignore)\s*:").ok());
static RE_FLOW_PUSH_PATHS: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s*push\s*:\s*\{.*paths").ok());

pub fn test_is_gitleaks_check(name: &str) -> bool {
    RE_GITLEAKS.as_ref().is_some_and(|re| re.is_match(name))
}

pub fn get_gitleaks_workflow_skip_defects(project_root: &str) -> Vec<String> {
    let dir = Path::new(project_root).join(".github").join("workflows");
    if !dir.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut defects = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !path.is_file() {
            continue;
        }
        let fname = entry.file_name().to_string_lossy().into_owned();
        if !RE_GITLEAKS.as_ref().is_some_and(|re| re.is_match(&fname)) {
            continue;
        }
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if ext != "yml" && ext != "yaml" {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let label = format!(".github/workflows/{fname}");
        let mut in_jobs = false;
        let mut in_push = false;
        let mut job_if = false;
        let mut path_filter = false;
        let mut job_key_indent: isize = -1;
        let mut job_prop_indent: isize = -1;
        for line in raw.lines().take(600) {
            let t = line.trim();
            if t.is_empty() || t.starts_with('#') {
                continue;
            }
            let indent = (line.len() - line.trim_start().len()) as isize;
            if indent == 0 {
                in_jobs = RE_JOBS_TOP.as_ref().is_some_and(|re| re.is_match(line));
                in_push = false;
                job_key_indent = -1;
                job_prop_indent = -1;
                continue;
            }
            if in_jobs {
                if job_key_indent < 0 {
                    job_key_indent = indent;
                } else if indent > job_key_indent && job_prop_indent < 0 {
                    job_prop_indent = indent;
                }
                if indent == job_prop_indent
                    && RE_JOB_IF.as_ref().is_some_and(|re| re.is_match(line))
                {
                    job_if = true;
                }
            }
            if indent <= 2 {
                in_push = RE_PUSH_HDR.as_ref().is_some_and(|re| re.is_match(line));
            } else if in_push && RE_PATH_FILT.as_ref().is_some_and(|re| re.is_match(line)) {
                path_filter = true;
            }
            if RE_FLOW_PUSH_PATHS
                .as_ref()
                .is_some_and(|re| re.is_match(line))
            {
                path_filter = true;
            }
        }
        if job_if {
            defects.push(format!(
                "{label} job-level if: can skip the push scan (Gitleaks secret scan (push) must run green, never skipped); remove it"
            ));
        }
        if path_filter {
            defects.push(format!(
                "{label} push paths:/paths-ignore: filter can skip the push scan (must run green, never skipped); remove it"
            ));
        }
    }
    defects
}

pub fn test_ci_literal_job_steps(expected: &Value, job: &Value) -> bool {
    let mut actual: Vec<&Value> = job
        .get("steps")
        .and_then(Value::as_array)
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    actual.sort_by_key(|s| {
        s.get("number")
            .and_then(|v| {
                v.as_i64()
                    .or_else(|| v.as_str().and_then(|t| t.parse().ok()))
            })
            .unwrap_or(0)
    });
    let main_steps = expected
        .get("MainSteps")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let mut allowed = HashSet::new();
    for step in main_steps {
        let uses = json_str(step.get("Uses"));
        if !uses.is_empty() {
            allowed.insert(format!("Post {}", json_str(step.get("Name"))));
        }
    }
    let mut index = 0usize;
    let mut setup_seen = false;
    let mut complete_seen = false;
    for step in actual {
        let sname = json_str(step.get("name"));
        let sstatus = json_str(step.get("status"));
        let sconcl = json_str(step.get("conclusion"));
        if index < main_steps.len() && sname == json_str(main_steps[index].get("Name")) {
            let req = main_steps[index]
                .get("Required")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let want = if req { "success" } else { "skipped" };
            if sstatus != "completed" || sconcl != want {
                return false;
            }
            index += 1;
            continue;
        }
        let setup = index == 0 && !setup_seen && sname == "Set up job";
        let complete = index == main_steps.len() && !complete_seen && sname == "Complete job";
        let cleanup = index == main_steps.len() && !complete_seen && allowed.remove(&sname);
        if (!setup && !cleanup && !complete) || sstatus != "completed" || sconcl != "success" {
            return false;
        }
        if setup {
            setup_seen = true;
        }
        if complete {
            complete_seen = true;
        }
    }
    index == main_steps.len()
}

pub fn parse_tiny_literal_workflow(text: &str, path: &str, branch: &str) -> Option<Value> {
    let normalized = format!("{}\n", text.replace("\r\n", "\n").trim_end_matches('\n'));
    if !RE_TINY_ALL
        .as_ref()
        .is_some_and(|re| re.is_match(&normalized))
    {
        return get_ci_literal_workflow(text, path, branch);
    }
    let triggers = get_workflow_top_triggers(text);
    let on_lines: Vec<&str> = text.lines().filter(|l| l.starts_with("on:")).collect();
    if on_lines.len() != 1
        || !matches!(
            on_lines[0].trim_end_matches('\r'),
            "on: [workflow_dispatch]" | "on: [push]"
        )
        || (triggers.len() == 1 && triggers[0] == "workflow_call")
        || triggers.len() != 1
        || triggers
            .iter()
            .any(|t| !matches!(t.as_str(), "workflow_dispatch" | "push"))
    {
        return None;
    }
    let mut jobs = Vec::new();
    let mut names = HashSet::new();
    let job_re = RE_TINY_JOB.as_ref()?;
    let step_re = RE_TINY_STEP.as_ref()?;
    for caps in job_re.captures_iter(&normalized) {
        let name = caps[1].to_owned();
        if !names.insert(name.clone()) {
            return None;
        }
        let mut steps = Vec::new();
        let mut uniq = HashSet::new();
        for sc in step_re.captures_iter(&caps[0]) {
            let sname = sc[1].to_owned();
            if matches!(sname.as_str(), "Set up job" | "Complete job")
                || RE_PRE_POST.as_ref().is_some_and(|re| re.is_match(&sname))
                || !uniq.insert(sname.clone())
            {
                return None;
            }
            steps.push(Value::String(sname));
        }
        jobs.push(json!({ "Name": name, "Steps": steps }));
    }
    let event = if triggers.iter().any(|t| t == "workflow_dispatch") {
        "workflow_dispatch"
    } else if triggers.iter().any(|t| t == "push") {
        "push"
    } else {
        "pull_request"
    };
    Some(json!({
        "Path": path,
        "Id": "",
        "Event": event,
        "Branch": branch,
        "Jobs": jobs,
    }))
}

pub fn get_ci_auxiliary_skipped_checks(
    ctx: &mut CiRuntimeCtx,
    runs: &[Value],
    checks: &[Value],
    repo_slug: &str,
    sha: &str,
    validated_check_ids: &mut HashSet<String>,
) -> Option<HashSet<String>> {
    let mut allowed = HashSet::new();
    let mut seen_suites = HashSet::new();
    let prefix = format!("https://api.github.com/repos/{repo_slug}/check-runs/");
    let now = nhm_core::clock::Utc::now();

    for run in runs {
        if json_str(run.get("path")) != "dynamic/github-code-scanning/codeql"
            || json_str(run.get("event")) != "dynamic"
            || json_str(run.get("status")) != "completed"
            || json_str(run.get("conclusion")) != "success"
        {
            continue;
        }
        let suite = json_str(run.get("check_suite_id"));
        if !is_pos_int(&suite) {
            continue;
        }
        let suite_checks: Vec<&Value> = checks
            .iter()
            .filter(|c| json_str(c.get("check_suite").and_then(|cs| cs.get("id"))) == suite)
            .collect();
        if !suite_checks
            .iter()
            .any(|c| json_str(c.get("conclusion")) == "skipped")
        {
            continue;
        }
        if !seen_suites.insert(suite) {
            return None;
        }
        let repo_full = json_str(run.get("repository").and_then(|r| r.get("full_name")));
        let head_repo_full = json_str(run.get("head_repository").and_then(|r| r.get("full_name")));
        if json_str(run.get("head_sha")) != sha
            || !repo_full.eq_ignore_ascii_case(repo_slug)
            || !head_repo_full.eq_ignore_ascii_case(repo_slug)
        {
            return None;
        }
        let run_id = json_str(run.get("id"));
        let attempt = json_str(run.get("run_attempt"));
        if !is_pos_int(&run_id) || !is_pos_int(&attempt) {
            return None;
        }
        let ep =
            format!("repos/{repo_slug}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100");
        let jobs_doc = super::api::read_ci_workload_collection(ctx, &ep, "jobs", "id", "")?;
        let jobs = jobs_doc.get("jobs").and_then(Value::as_array)?;
        if jobs.len() < 2 || jobs.len() != suite_checks.len() {
            return None;
        }
        let mut job_names = HashSet::new();
        let mut check_ids = HashSet::new();
        let mut analysis_count = 0usize;
        let mut config_count = 0usize;

        for job in jobs {
            let name = json_str(job.get("name"));
            if !job_names.insert(name.clone())
                || json_str(job.get("run_id")) != run_id
                || json_str(job.get("run_attempt")) != attempt
                || json_str(job.get("head_sha")) != sha
                || json_str(job.get("status")) != "completed"
            {
                return None;
            }
            let url = json_str(job.get("check_run_url"));
            let id = url.strip_prefix(&prefix)?;
            if !is_pos_int(id)
                || !check_ids.insert(id.to_owned())
                || validated_check_ids.contains(id)
            {
                return None;
            }
            let matched: Vec<&&Value> = suite_checks
                .iter()
                .filter(|c| json_str(c.get("id")) == id)
                .collect();
            if matched.len() != 1 {
                return None;
            }
            let check = *matched[0];
            let app = check.get("app");
            if json_str(check.get("url")) != url
                || json_str(check.get("name")) != name
                || json_str(check.get("head_sha")) != sha
                || json_str(check.get("status")) != "completed"
                || json_str(check.get("conclusion")) != json_str(job.get("conclusion"))
                || json_str(app.and_then(|a| a.get("slug"))) != "github-actions"
                || json_str(
                    app.and_then(|a| a.get("owner"))
                        .and_then(|o| o.get("login")),
                ) != "github"
            {
                return None;
            }
            let end = parse_utc_time(job.get("completed_at"))?;
            if end > now {
                return None;
            }
            let steps = job.get("steps").and_then(Value::as_array)?;
            if name == "Adjust Configuration" {
                let start = parse_utc_time(job.get("started_at"))?;
                if json_str(job.get("conclusion")) != "skipped" || !steps.is_empty() || start > now
                {
                    return None;
                }
                config_count += 1;
                allowed.insert(id.to_owned());
            } else if RE_AUX_ANALYZE.as_ref().is_some_and(|re| re.is_match(&name)) {
                if json_str(job.get("conclusion")) != "success" || steps.is_empty() {
                    return None;
                }
                let mut numbers = HashSet::new();
                for step in steps {
                    let num = json_str(step.get("number"));
                    if !is_pos_int(&num)
                        || !numbers.insert(num)
                        || json_str(step.get("status")) != "completed"
                        || !matches!(
                            json_str(step.get("conclusion")).as_str(),
                            "success" | "skipped"
                        )
                    {
                        return None;
                    }
                }
                let analysis: Vec<&Value> = steps
                    .iter()
                    .filter(|s| json_str(s.get("name")) == "Perform CodeQL Analysis")
                    .collect();
                if analysis.len() != 1 || json_str(analysis[0].get("conclusion")) != "success" {
                    return None;
                }
                let analysis_end = parse_utc_time(analysis[0].get("completed_at"))?;
                if analysis_end > end {
                    return None;
                }
                analysis_count += 1;
            } else {
                return None;
            }
        }
        if config_count != 1 || analysis_count < 1 {
            return None;
        }
        validated_check_ids.extend(check_ids);
    }
    Some(allowed)
}

pub fn check_workflow_path_valid(path: &str) -> bool {
    RE_WF_PATH.as_ref().is_some_and(|re| re.is_match(path))
}

pub fn hash_literal_sources(sources: &[String]) -> String {
    repo_identity_hash(&sources.join("\n"))
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/ci_gitleaks_aux.rs"]
mod coverage_ci_gitleaks_aux;
