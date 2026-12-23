//! Bounded local GitHub workflow inspection (`hooks/_manualworkflow.ps1` & `hooks/_scope.ps1`).
//!
//! Bounded local heuristic, not a YAML/expression evaluator or successful-CI proof.
//! Unknown conditions, unsupported structure, and incomplete reads never establish CI.

use std::collections::{BTreeMap, HashSet, VecDeque};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::repo_trust::is_reparse_or_symlink;

const MAX_WORKFLOW_BYTES: u64 = 262_144;
const MAX_WORKFLOW_FILES: usize = 50;

static RE_JOBS_HEADER: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)^jobs:\s*(?:#.*)?$").ok());
static RE_JOB_KEY: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)^ +[A-Za-z0-9_-]+:\s*(?:#.*)?$").ok());
static RE_STEP_START: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^ +-\s+\S").ok());
static RE_VALIDATION_KEYWORD: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(test|lint|typecheck|type-check|build|verify|check)\b").ok()
});
static RE_STEP_CONDITIONAL: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"(?im)^\s*(?:-\s*)?["']?(?:if|continue-on-error)["']?\s*:"#).ok()
});
static RE_STEP_RUN_OR_USES: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?P<indent> *)(?:-\s*)?(?P<kind>run|uses):\s*(?P<rest>.*)$").ok()
});
static RE_BLOCK_SCALAR: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[|>][+-]?\d*\s*$").ok());
static RE_ON_TOP: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?i)^["']?on["']?\s*:\s*(?P<rest>.*)$"#).ok());
static RE_INLINE_COMMENT: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"\s+#.*$").ok());
static RE_TRIGGER_NAME: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z_]+$").ok());
static RE_TRIGGER_CHILD_A: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"^\s*-?\s*["']?([A-Za-z_]+)["']?\s*:?\s*(?:#.*)?$"#).ok());
static RE_TRIGGER_CHILD_B: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"^\s*["']?([A-Za-z_]+)["']?\s*:"#).ok());
static RE_RUNS_ON: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)^(?P<indent>\s*)runs-on\s*:\s*(?P<rest>.*)$").ok());
static RE_SELF_HOSTED: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\bself-hosted\b").ok());
static RE_UNSUPPORTED_YAML: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?m)^\t|^ *<<:|^ *[A-Za-z0-9_-]+:\s*[&*][A-Za-z0-9_-]+\s*(?:#.*)?$").ok()
});
static RE_LOCAL_WORKFLOW_CALL: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"^['"]?\./\.github/workflows/([A-Za-z0-9_.-]+\.ya?ml)['"]?\s*(?:#.*)?$"#).ok()
});

static RE_SEC_BASE: LazyLock<Option<Regex>> =
    LazyLock::new(|| build_security_workflow_regex(false));
static RE_SEC_PR: LazyLock<Option<Regex>> = LazyLock::new(|| build_security_workflow_regex(true));
static RE_SEC_PR_HEADER: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"\A(?:name: [A-Za-z0-9 ._-]+\n)?on: (?:pull_request|\[ *pull_request *\])\n").ok()
});
static RE_SEC_ON_INLINE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?m)^on: (.+)$").ok());
static RE_SEC_ON_MAP: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?m)^  (push|pull_request|workflow_dispatch|schedule):$").ok());

/// One job block extracted from a workflow's `jobs:` section.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ManualWorkflowJob {
    pub indent: isize,
    pub lines: Vec<String>,
}

/// Summary of an automatically triggered non-security workflow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct AutomaticWorkflow {
    pub name: String,
    pub triggers: Vec<String>,
}

/// Overall manual-CI compliance assessment for `.github/workflows`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ManualWorkflowState {
    pub compliant: bool,
    pub has_validation: bool,
    pub complete: bool,
    pub security_only: bool,
    pub automatic_workflows: Vec<AutomaticWorkflow>,
    pub problems: Vec<String>,
}

/// Per-workflow runner and trigger facts from `hooks/_scope.ps1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct WorkflowRunnerFact {
    pub name: String,
    pub self_hosted: bool,
    pub triggers: Vec<String>,
}

fn build_security_workflow_regex(include_dep_review: bool) -> Option<Regex> {
    let event = r"(?:push|pull_request|workflow_dispatch)";
    let events = format!(r"(?:{event}|\[ *{event}(?: *, *{event})* *\])");
    let cron_body = r"(?:\*|[0-5]?[0-9]) (?:\*|[01]?[0-9]|2[0-3]) (?:\*|[1-9]|[12][0-9]|3[01]) (?:\*|[1-9]|1[0-2]) (?:\*|[0-6])";
    let cron = format!(r#"(?:'{cron_body}'|"{cron_body}")"#);
    let trigger =
        format!(r"(?:on: {events}\n|on:\n(?:  {event}:\n|  schedule:\n    - cron: {cron}\n)+)");
    let pin = r"(?:v[34]|[a-f0-9]{40})";
    let checkout = r"      - uses: actions/checkout@(?:v[4-7]|[a-f0-9]{40})\n";
    let languages =
        r"(?:javascript-typescript|python|ruby)(?:, *(?:javascript-typescript|python|ruby))*";
    let codeql = format!(
        r"      - uses: github/codeql-action/init@{pin}\n        with:\n          languages: {languages}\n          build-mode: none\n      - uses: github/codeql-action/analyze@{pin}\n"
    );
    let dep_review = r"      - uses: actions/dependency-review-action@(?:v4|[a-f0-9]{40})\n";
    let job_start = r"  [A-Za-z0-9_-]+:\n    runs-on: (?:ubuntu|windows|macos)-latest\n    timeout-minutes: (?:[1-9]|[12][0-9]|30)\n    permissions:\n      contents: read\n";
    let codeql_job =
        format!(r"{job_start}      security-events: write\n    steps:\n{checkout}{codeql}");
    let job = if include_dep_review {
        format!(r"(?:{codeql_job}|{job_start}    steps:\n{checkout}{dep_review})")
    } else {
        codeql_job
    };
    Regex::new(&format!(
        r"\A(?:name: [A-Za-z0-9 ._-]+\n)?{trigger}permissions: \{{}}\njobs:\n(?:{job})+\z"
    ))
    .ok()
}

fn split_crlf_lines(text: &str) -> Vec<String> {
    text.split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l).to_string())
        .collect()
}

fn leading_space_count(line: &str) -> usize {
    line.len() - line.trim_start_matches(' ').len()
}

/// Extracts top-level job blocks under `jobs:` from workflow lines.
pub fn get_manual_workflow_jobs(lines: &[String]) -> Vec<ManualWorkflowJob> {
    let (Some(re_jobs), Some(re_job_key)) = (RE_JOBS_HEADER.as_ref(), RE_JOB_KEY.as_ref()) else {
        return Vec::new();
    };
    let mut jobs = Vec::new();
    let mut in_jobs = false;
    let mut indent: isize = -1;
    let mut body: Vec<String> = Vec::new();

    for line in lines
        .iter()
        .map(String::as_str)
        .chain(std::iter::once("END_OF_WORKFLOW"))
    {
        if re_jobs.is_match(line) {
            in_jobs = true;
            continue;
        }
        if line.trim().is_empty() || line.trim_start().starts_with('#') {
            continue;
        }
        let depth = leading_space_count(line) as isize;
        let next = in_jobs && re_job_key.is_match(line) && (indent < 0 || depth == indent);
        if !body.is_empty() && (next || depth == 0) {
            jobs.push(ManualWorkflowJob {
                indent,
                lines: std::mem::take(&mut body),
            });
        }
        if depth == 0 {
            in_jobs = false;
        }
        if next {
            indent = depth;
            body = vec![line.to_string()];
        } else if in_jobs && !body.is_empty() {
            body.push(line.to_string());
        }
    }
    jobs
}

/// Checks whether a job's lines contain at least one unconditional validation step (`test`/`lint`/`build`/etc.).
pub fn test_manual_workflow_validation(lines: &[String]) -> bool {
    let (Some(re_step_start), Some(re_keyword), Some(re_cond), Some(re_run_uses), Some(re_block)) = (
        RE_STEP_START.as_ref(),
        RE_VALIDATION_KEYWORD.as_ref(),
        RE_STEP_CONDITIONAL.as_ref(),
        RE_STEP_RUN_OR_USES.as_ref(),
        RE_BLOCK_SCALAR.as_ref(),
    ) else {
        return false;
    };

    let mut step_indent: isize = -1;
    let mut step: Vec<String> = Vec::new();
    let mut steps: Vec<Vec<String>> = Vec::new();

    for line in lines
        .iter()
        .map(String::as_str)
        .chain(std::iter::once("END_OF_STEPS"))
    {
        let depth = leading_space_count(line) as isize;
        let next = re_step_start.is_match(line) && (step_indent < 0 || depth == step_indent);
        if !step.is_empty() && (next || depth == 0) {
            steps.push(std::mem::take(&mut step));
        }
        if next {
            step_indent = depth;
            step = vec![line.to_string()];
        } else if !step.is_empty() {
            step.push(line.to_string());
        }
    }
    let Ok(step_indent_usize) = usize::try_from(step_indent) else {
        return false;
    };

    for entry in steps {
        if re_cond.is_match(&entry.join("\n")) {
            continue;
        }
        for i in 0..entry.len() {
            let Some(caps) = re_run_uses.captures(&entry[i]) else {
                continue;
            };
            let depth = caps.name("indent").map_or(0, |m| m.as_str().len());
            if depth != step_indent_usize && depth != step_indent_usize + 2 {
                continue;
            }
            let kind = caps.name("kind").map_or("", |m| m.as_str());
            let rest = caps.name("rest").map_or("", |m| m.as_str()).trim();
            if rest.starts_with('#')
                || (kind.eq_ignore_ascii_case("uses")
                    && rest.to_lowercase().contains(".github/workflows/"))
            {
                continue;
            }
            if !re_block.is_match(rest) {
                if re_keyword.is_match(rest) {
                    return true;
                }
                continue;
            }
            for next_line in &entry[(i + 1)..(i + 40).min(entry.len())] {
                if next_line.trim().is_empty() {
                    continue;
                }
                if leading_space_count(next_line) <= step_indent_usize + 2 {
                    break;
                }
                if !next_line.trim_start().starts_with('#') && re_keyword.is_match(next_line) {
                    return true;
                }
            }
        }
    }
    false
}

/// Checks whether `text` matches the bounded, least-privilege hosted security workflow subset.
pub fn test_dedicated_security_workflow(text: &str) -> bool {
    if text.len() > MAX_WORKFLOW_BYTES as usize {
        return false;
    }
    let lines: Vec<String> = split_crlf_lines(text)
        .into_iter()
        .filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'))
        .collect();
    let source = format!("{}\n", lines.join("\n"));

    let is_pr = RE_SEC_PR_HEADER
        .as_ref()
        .is_some_and(|re| re.is_match(&source));
    let Some(re) = (if is_pr {
        RE_SEC_PR.as_ref()
    } else {
        RE_SEC_BASE.as_ref()
    }) else {
        return false;
    };
    if !re.is_match(&source) {
        return false;
    }

    // The anchored grammar alone permits duplicate YAML keys; treat duplicates as unknown.
    let event_keys: Vec<String> =
        if let Some(caps) = RE_SEC_ON_INLINE.as_ref().and_then(|r| r.captures(&source)) {
            caps[1]
                .trim_matches(['[', ']'])
                .split(',')
                .map(|s| s.trim().to_string())
                .collect()
        } else if let Some(r_map) = RE_SEC_ON_MAP.as_ref() {
            r_map
                .captures_iter(&source)
                .map(|c| c[1].to_string())
                .collect()
        } else {
            return false;
        };

    let job_keys: Vec<String> = get_manual_workflow_jobs(&lines)
        .into_iter()
        .filter_map(|j| {
            j.lines
                .first()
                .map(|l| l.trim().trim_end_matches(':').to_string())
        })
        .collect();

    has_all_unique(&event_keys) && has_all_unique(&job_keys)
}

fn has_all_unique(items: &[String]) -> bool {
    let mut seen = HashSet::with_capacity(items.len());
    items.iter().all(|item| seen.insert(item.as_str()))
}

/// Extracts unique top-level workflow `on:` trigger names (`hooks/_scope.ps1:290`).
pub fn get_workflow_top_triggers(text: &str) -> Vec<String> {
    let (Some(re_on), Some(re_comment), Some(re_name), Some(re_child_a), Some(re_child_b)) = (
        RE_ON_TOP.as_ref(),
        RE_INLINE_COMMENT.as_ref(),
        RE_TRIGGER_NAME.as_ref(),
        RE_TRIGGER_CHILD_A.as_ref(),
        RE_TRIGGER_CHILD_B.as_ref(),
    ) else {
        return Vec::new();
    };

    let lines = split_crlf_lines(text);
    let mut found = Vec::new();
    for i in 0..lines.len() {
        let Some(caps) = re_on.captures(&lines[i]) else {
            continue;
        };
        let raw_rest = caps.name("rest").map_or("", |m| m.as_str());
        let rest = re_comment.replace(raw_rest, "").trim().to_string();
        if !rest.is_empty() {
            for item in rest.trim_matches(['[', ']']).split(',') {
                let name = item.trim().trim_matches(['"', '\'']);
                if re_name.is_match(name) {
                    found.push(name.to_string());
                }
            }
            continue;
        }
        let mut child_indent: isize = -1;
        for next in &lines[(i + 1)..] {
            if next.trim().is_empty() || next.trim().starts_with('#') {
                continue;
            }
            let next_indent = leading_space_count(next) as isize;
            if next_indent == 0 {
                break;
            }
            if child_indent < 0 {
                child_indent = next_indent;
            }
            if next_indent == child_indent
                && let Some(c) = re_child_a
                    .captures(next)
                    .or_else(|| re_child_b.captures(next))
            {
                found.push(c[1].to_string());
            }
        }
    }
    found.sort();
    found.dedup();
    found
}

/// Checks whether any `runs-on:` block in `text` specifies `self-hosted` (`hooks/_scope.ps1:318`).
pub fn test_workflow_self_hosted(text: &str) -> bool {
    let (Some(re_runs_on), Some(re_self), Some(re_comment)) = (
        RE_RUNS_ON.as_ref(),
        RE_SELF_HOSTED.as_ref(),
        RE_INLINE_COMMENT.as_ref(),
    ) else {
        return false;
    };
    let lines = split_crlf_lines(text);
    for i in 0..lines.len() {
        let Some(caps) = re_runs_on.captures(&lines[i]) else {
            continue;
        };
        let rest = caps.name("rest").map_or("", |m| m.as_str());
        if re_self.is_match(rest) {
            return true;
        }
        if !re_comment.replace(rest, "").trim().is_empty() {
            continue;
        }
        let indent = caps.name("indent").map_or(0, |m| m.as_str().len());
        for next in &lines[(i + 1)..] {
            if next.trim().is_empty() {
                continue;
            }
            if leading_space_count(next) <= indent {
                break;
            }
            if re_self.is_match(next) {
                return true;
            }
        }
    }
    false
}

/// Inspects up to 50 `.yml`/`.yaml` workflows under `<project_root>/.github/workflows`.
pub fn get_workflow_runner_facts(project_root: &str) -> Vec<WorkflowRunnerFact> {
    let dir = Path::new(project_root).join(".github").join("workflows");
    if !dir.is_dir() {
        return Vec::new();
    }
    let Ok(entries) = fs::read_dir(&dir) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            fs::symlink_metadata(p).is_ok_and(|m| !is_reparse_or_symlink(&m) && m.is_file())
                && is_yaml_path(p)
        })
        .collect();
    files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));
    files.truncate(MAX_WORKFLOW_FILES);

    files
        .into_iter()
        .filter_map(|path| {
            let text = read_workflow_utf8(&path).ok()?;
            let name = path.file_name()?.to_string_lossy().into_owned();
            Some(WorkflowRunnerFact {
                name,
                self_hosted: test_workflow_self_hosted(&text),
                triggers: get_workflow_top_triggers(&text),
            })
        })
        .collect()
}

/// Returns `true` when at least one workflow uses `self-hosted` and all triggers are manual (`hooks/_scope.ps1:355`).
pub fn test_manual_self_hosted_repo(project_root: &str) -> bool {
    let facts = get_workflow_runner_facts(project_root);
    facts.iter().any(|f| f.self_hosted)
        && !facts.iter().any(|f| {
            f.triggers
                .iter()
                .any(|t| t != "workflow_dispatch" && t != "workflow_call")
        })
}

struct WorkflowNode {
    triggers: Vec<String>,
    calls: Vec<String>,
    validation: bool,
    security_only: bool,
}

/// Evaluates the `.github/workflows` manual-CI graph under `project_root`.
pub fn get_manual_workflow_state(project_root: &str) -> ManualWorkflowState {
    let mut answer = ManualWorkflowState {
        compliant: false,
        has_validation: false,
        complete: true,
        security_only: false,
        automatic_workflows: Vec::new(),
        problems: Vec::new(),
    };
    let dir = Path::new(project_root).join(".github").join("workflows");
    if !dir.is_dir() {
        return answer;
    }

    let mut nodes: BTreeMap<String, WorkflowNode> = BTreeMap::new();
    let mut automatic = false;
    scan_workflow_dir(&dir, &mut answer, &mut nodes, &mut automatic);

    if automatic {
        answer
            .problems
            .push("Automatic CI/unknown; manual validation or reviewed security-only.".to_string());
    }
    answer.security_only =
        answer.complete && !nodes.is_empty() && nodes.values().all(|n| n.security_only);

    let roots: Vec<String> = nodes
        .iter()
        .filter(|(_, n)| !n.security_only && n.triggers.iter().any(|t| t == "workflow_dispatch"))
        .map(|(k, _)| k.clone())
        .collect();

    let mut seen: HashSet<String> = HashSet::new();
    let mut queue: VecDeque<String> = roots.iter().cloned().collect();
    while let Some(key) = queue.pop_front() {
        if !seen.insert(key.clone()) {
            continue;
        }
        let Some(node) = nodes.get(&key) else {
            continue;
        };
        if node.validation {
            answer.has_validation = true;
        }
        for child in &node.calls {
            if nodes
                .get(child)
                .is_some_and(|n| n.triggers.iter().any(|t| t == "workflow_call"))
            {
                queue.push_back(child.clone());
            } else {
                answer.complete = false;
            }
        }
    }

    // Remove leaves iteratively: any reachable remainder indicates a cycle.
    let mut pending: HashSet<String> = seen;
    for _ in 0..MAX_WORKFLOW_FILES {
        if pending.is_empty() {
            break;
        }
        let leaves: Vec<String> = pending
            .iter()
            .filter(|name| {
                nodes
                    .get(*name)
                    .is_none_or(|n| !n.calls.iter().any(|c| pending.contains(c)))
            })
            .cloned()
            .collect();
        if leaves.is_empty() {
            answer.complete = false;
            break;
        }
        for leaf in leaves {
            pending.remove(&leaf);
        }
    }

    if !answer.complete {
        answer
            .problems
            .push("Manual graph UNKNOWN: read/limit/shape/cycle; inspect workflows.".to_string());
    }
    answer.compliant = answer.complete && !automatic && !roots.is_empty() && answer.has_validation;
    answer
}

fn scan_workflow_dir(
    dir: &Path,
    answer: &mut ManualWorkflowState,
    nodes: &mut BTreeMap<String, WorkflowNode>,
    automatic: &mut bool,
) {
    let Ok(dir_meta) = fs::symlink_metadata(dir) else {
        answer.complete = false;
        return;
    };
    if is_reparse_or_symlink(&dir_meta) {
        answer.complete = false;
        return;
    }
    let Ok(read_dir) = fs::read_dir(dir) else {
        answer.complete = false;
        return;
    };
    let mut files: Vec<PathBuf> = Vec::new();
    for entry in read_dir {
        let Ok(entry) = entry else {
            answer.complete = false;
            return;
        };
        let path = entry.path();
        if is_yaml_path(&path) && fs::symlink_metadata(&path).is_ok_and(|m| !m.is_dir()) {
            files.push(path);
            if files.len() > MAX_WORKFLOW_FILES {
                answer.complete = false;
                return;
            }
        }
    }
    files.sort_by(|a, b| a.file_name().cmp(&b.file_name()));

    for file in files {
        let Ok(meta) = fs::symlink_metadata(&file) else {
            answer.complete = false;
            continue;
        };
        if is_reparse_or_symlink(&meta) || !meta.is_file() {
            answer.complete = false;
            continue;
        }
        let Ok(text) = read_workflow_utf8(&file) else {
            answer.complete = false;
            continue;
        };
        let Some(file_name) = file.file_name().map(|n| n.to_string_lossy().into_owned()) else {
            answer.complete = false;
            continue;
        };

        let triggers = get_workflow_top_triggers(&text);
        if triggers.is_empty()
            || RE_UNSUPPORTED_YAML
                .as_ref()
                .is_some_and(|re| re.is_match(&text))
        {
            answer.complete = false;
        }
        let security_only = test_dedicated_security_workflow(&text);
        if triggers
            .iter()
            .any(|t| t != "workflow_dispatch" && t != "workflow_call")
            && !security_only
        {
            *automatic = true;
            answer.automatic_workflows.push(AutomaticWorkflow {
                name: file_name.clone(),
                triggers: triggers.clone(),
            });
        }

        let mut calls = Vec::new();
        let mut valid = false;
        let jobs = get_manual_workflow_jobs(&split_crlf_lines(&text));
        if jobs.is_empty() {
            answer.complete = false;
        }
        for job in jobs {
            let body = job.lines.join("\n");
            let prop_indent = usize::try_from(job.indent + 2).unwrap_or(2);
            let has_cond = body.lines().any(|line| {
                let spaces = line.bytes().take_while(|&b| b == b' ').count();
                if spaces != prop_indent {
                    return false;
                }
                let rest = line[spaces..].trim_start();
                let unq = rest
                    .strip_prefix('"')
                    .or_else(|| rest.strip_prefix('\''))
                    .unwrap_or(rest);
                for key in ["if", "needs", "continue-on-error"] {
                    if let Some(after) = unq
                        .get(..key.len())
                        .filter(|k| k.eq_ignore_ascii_case(key))
                        .and_then(|_| unq.get(key.len()..))
                    {
                        let trimmed = after
                            .strip_prefix('"')
                            .or_else(|| after.strip_prefix('\''))
                            .unwrap_or(after)
                            .trim_start();
                        if trimmed.starts_with(':') {
                            return true;
                        }
                    }
                }
                false
            });
            if has_cond {
                continue;
            }
            let uses_value = body.lines().find_map(|line| {
                let spaces = line.bytes().take_while(|&b| b == b' ').count();
                if spaces != prop_indent {
                    return None;
                }
                line[spaces..]
                    .strip_prefix("uses:")
                    .map(str::trim_start)
                    .filter(|v| !v.is_empty())
            });
            if let Some(value) = uses_value {
                if let Some(call_caps) = RE_LOCAL_WORKFLOW_CALL
                    .as_ref()
                    .and_then(|re| re.captures(value))
                {
                    calls.push(call_caps[1].to_string());
                } else {
                    answer.complete = false;
                }
            } else if !security_only && test_manual_workflow_validation(&job.lines) {
                valid = true;
            }
        }
        nodes.insert(
            file_name,
            WorkflowNode {
                triggers,
                calls,
                validation: valid,
                security_only,
            },
        );
    }
}

/// Returns `true` when `project_root` satisfies manual-CI workflow validation requirements.
pub fn test_manual_ci_repository(project_root: &str) -> bool {
    get_manual_workflow_state(project_root).compliant
}

fn is_yaml_path(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("yml") || ext.eq_ignore_ascii_case("yaml"))
}

fn read_workflow_utf8(path: &Path) -> Result<String, ()> {
    let meta = fs::symlink_metadata(path).map_err(|_| ())?;
    if is_reparse_or_symlink(&meta) || !meta.is_file() || meta.len() > MAX_WORKFLOW_BYTES {
        return Err(());
    }
    let file = File::open(path).map_err(|_| ())?;
    let mut buf = Vec::new();
    file.take(MAX_WORKFLOW_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| ())?;
    if buf.len() as u64 > MAX_WORKFLOW_BYTES {
        return Err(());
    }
    let text = std::str::from_utf8(&buf).map_err(|_| ())?;
    Ok(text.trim_start_matches('\u{FEFF}').to_string())
}
