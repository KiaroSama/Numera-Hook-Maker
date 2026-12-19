use std::collections::HashSet;

use regex::Regex;
use serde_json::Value;
use std::sync::LazyLock;

use super::api::{CiRuntimeCtx, json_str, repo_identity_hash};

static RE_DOT_SEG: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"(^|/)\.\.?(/|$)").ok());
static RE_LS_TREE_L: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^(100644|100755) blob ([a-f0-9]{40}|[a-f0-9]{64})\s+([0-9]+)\t([^\x00-\x1f]+)$")
        .ok()
});
static RE_SHA40: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^[a-f0-9]{40}$").ok());
static RE_SHA64: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^[a-f0-9]{64}$").ok());
static RE_BRANCH_LIST: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_./-]+$").ok());
static RE_DOC_PATH: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_./-]+\.(md|txt)$").ok());
static RE_PROSE_BAD: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"```|~~~|^(?: {4}|\t)|[<>]|\{\{|\{%|(?i)\b(?:include|doctest|mdx|import|export|require)\b",
    )
    .ok()
});
static RE_FENCE_OPEN: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(```|~~~)[A-Za-z0-9_+-]*$").ok());
static RE_INLINE_CODE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[^`]*(?:`[^`]+`[^`]*)+$").ok());
static RE_MARKUP_LINE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"^\s|^[-+*]|^[0-9]+[.)]\s|[^\p{L}\p{N} .,;:!?()\-/'"]"#).ok());

pub struct ClosureCheck<'a> {
    pub project_root: &'a str,
    pub repo_slug: &'a str,
    pub sha: &'a str,
    pub policy: &'a Value,
    pub files: &'a [String],
    pub candidates: &'a [Value],
    pub branch: &'a str,
    pub ancestor: &'a str,
}

struct ClosureInventory {
    fingerprint: String,
    count: usize,
}

fn get_closure_inventory(
    ctx: &mut CiRuntimeCtx,
    project_root: &str,
    sha: &str,
    documents: &[String],
) -> Option<ClosureInventory> {
    let (ok, code, rows) = ctx.run_git(project_root, &["ls-tree", "-r", "-l", sha]);
    if !ok || code != 0 || rows.is_empty() {
        return None;
    }
    let re = RE_LS_TREE_L.as_ref()?;
    let mut seen = HashSet::new();
    let mut parts = Vec::new();
    for row in &rows {
        let caps = re.captures(row)?;
        let mode = caps[1].to_owned();
        let blob = caps[2].to_owned();
        let bytes: i64 = caps[3].parse().ok()?;
        let path = caps[4].to_owned();
        if path.starts_with('/')
            || path.contains('\\')
            || RE_DOT_SEG.as_ref().is_some_and(|r| r.is_match(&path))
            || !seen.insert(path.clone())
        {
            return None;
        }
        if !documents.contains(&path) {
            parts.push(format!("{mode}|{blob}|{bytes}|{path}"));
        }
    }
    parts.sort();
    Some(ClosureInventory {
        fingerprint: repo_identity_hash(&parts.join("\n")),
        count: parts.len(),
    })
}

pub fn get_docs_protected_projection(lines: &[String]) -> Option<String> {
    let text = lines.join("\n");
    if text.len() > 262_144 {
        return None;
    }
    let mut parts = Vec::new();
    let mut fence = String::new();
    for line in lines {
        if !fence.is_empty() {
            if line == &fence {
                parts.push(format!("fence:{line}"));
                fence.clear();
                continue;
            }
            if line.contains("```") || line.contains("~~~") {
                return None;
            }
            parts.push(format!("code:{line}"));
            continue;
        }
        if let Some(caps) = RE_FENCE_OPEN.as_ref().and_then(|re| re.captures(line)) {
            fence = caps[1].to_owned();
            parts.push(format!("fence:{line}"));
            continue;
        }
        if RE_PROSE_BAD.as_ref().is_some_and(|re| re.is_match(line)) {
            return None;
        }
        if line.contains('`') {
            if !RE_INLINE_CODE.as_ref().is_some_and(|re| re.is_match(line)) {
                return None;
            }
            parts.push(format!("inline:{line}"));
            continue;
        }
        if line.is_empty() || RE_MARKUP_LINE.as_ref().is_some_and(|re| re.is_match(line)) {
            parts.push(format!("markup:{line}"));
        }
    }
    if !fence.is_empty() {
        return None;
    }
    Some(repo_identity_hash(&parts.join("\n")))
}

fn check_closure_doc(
    ctx: &mut CiRuntimeCtx,
    project_root: &str,
    sha: &str,
    path: &str,
    policy: &Value,
) -> bool {
    let spec = format!("{sha}:{path}");
    if policy.get("schema").and_then(Value::as_i64) != Some(3) {
        let (ok, code, lines) = ctx.run_git(project_root, &["show", &spec]);
        if !ok || code != 0 {
            return false;
        }
        let text = lines.join("\n");
        return text.len() <= 262_144
            && !RE_PROSE_BAD.as_ref().is_some_and(|re| re.is_match(&text));
    }
    let Some(contracts) = policy.get("documentContracts").and_then(Value::as_array) else {
        return false;
    };
    let doc_count = policy
        .get("documents")
        .and_then(Value::as_array)
        .map(Vec::len)
        .unwrap_or(0);
    if contracts.len() != doc_count {
        return false;
    }
    let binding: Vec<&Value> = contracts
        .iter()
        .filter(|c| json_str(c.get("path")) == path)
        .collect();
    if binding.len() != 1 {
        return false;
    }
    let (ok, code, lines) = ctx.run_git_preserve_empty(project_root, &["show", &spec]);
    if !ok || code != 0 {
        return false;
    }
    get_docs_protected_projection(&lines).as_deref()
        == Some(json_str(binding[0].get("sha256")).as_str())
}

pub fn test_ci_reviewed_closure(ctx: &mut CiRuntimeCtx, input: &ClosureCheck<'_>) -> bool {
    let project_root = input.project_root;
    let repo_slug = input.repo_slug;
    let sha = input.sha;
    let policy = input.policy;
    let files = input.files;
    let candidates = input.candidates;
    let branch = input.branch;
    let ancestor = input.ancestor;
    let schema = policy.get("schema").and_then(Value::as_i64).unwrap_or(0);
    if !matches!(schema, 2 | 3)
        || !json_str(policy.get("repository")).eq_ignore_ascii_case(repo_slug)
        || json_str(policy.get("verdict")) != "non-semantic"
        || policy.get("results").is_some()
        || json_str(policy.get("rationale")).trim().is_empty()
    {
        return false;
    }
    for key in ["baseline", "ancestor"] {
        let Some(b) = policy.get(key) else {
            return false;
        };
        let bsha = json_str(b.get("sha"));
        let btree = json_str(b.get("tree"));
        if !RE_SHA40.as_ref().is_some_and(|re| re.is_match(&bsha))
            || !RE_SHA40.as_ref().is_some_and(|re| re.is_match(&btree))
        {
            return false;
        }
        let spec = format!("{bsha}^{{tree}}");
        let (ok, code, lines) = ctx.run_git(project_root, &["rev-parse", &spec]);
        if !ok || code != 0 || lines.join("").trim() != btree {
            return false;
        }
    }
    if !ancestor.is_empty()
        && ancestor != json_str(policy.get("ancestor").and_then(|a| a.get("sha")))
    {
        return false;
    }
    for prop in ["sourceBranches", "destinationBranches"] {
        let Some(arr) = policy.get(prop).and_then(Value::as_array) else {
            return false;
        };
        if arr.is_empty() || arr.len() > 32 {
            return false;
        }
        let mut uniq = HashSet::new();
        for item in arr {
            let Some(s) = item.as_str() else {
                return false;
            };
            if !RE_BRANCH_LIST.as_ref().is_some_and(|re| re.is_match(s)) || !uniq.insert(s) {
                return false;
            }
        }
    }
    let dst_ok = policy
        .get("destinationBranches")
        .and_then(Value::as_array)
        .is_some_and(|a| a.iter().any(|v| v.as_str() == Some(branch)));
    if !dst_ok {
        return false;
    }
    let Some(docs_arr) = policy.get("documents").and_then(Value::as_array) else {
        return false;
    };
    if docs_arr.is_empty() || docs_arr.len() > 16 || files.is_empty() {
        return false;
    }
    let mut doc_paths = HashSet::new();
    let mut documents = Vec::new();
    for d in docs_arr {
        let Some(ds) = d.as_str() else {
            return false;
        };
        if !RE_DOC_PATH.as_ref().is_some_and(|re| re.is_match(ds))
            || RE_DOT_SEG.as_ref().is_some_and(|re| re.is_match(ds))
            || !doc_paths.insert(ds.to_owned())
        {
            return false;
        }
        documents.push(ds.to_owned());
    }
    if files.iter().any(|f| !doc_paths.contains(f)) {
        return false;
    }
    let base_sha = json_str(policy.get("baseline").and_then(|b| b.get("sha")));
    let anc_sha = json_str(policy.get("ancestor").and_then(|a| a.get("sha")));
    let Some(baseline) = get_closure_inventory(ctx, project_root, &base_sha, &documents) else {
        return false;
    };
    let Some(current) = get_closure_inventory(ctx, project_root, sha, &documents) else {
        return false;
    };
    let Some(prior) = get_closure_inventory(ctx, project_root, &anc_sha, &documents) else {
        return false;
    };
    let inv_sha = json_str(policy.get("inventory").and_then(|i| i.get("sha256")));
    let inv_cnt = policy
        .get("inventory")
        .and_then(|i| i.get("count"))
        .and_then(Value::as_i64)
        .unwrap_or(-1);
    if !RE_SHA64.as_ref().is_some_and(|re| re.is_match(&inv_sha))
        || baseline.fingerprint != inv_sha
        || baseline.count as i64 != inv_cnt
        || current.fingerprint != baseline.fingerprint
        || prior.fingerprint != baseline.fingerprint
    {
        return false;
    }
    for doc in &documents {
        if !check_closure_doc(ctx, project_root, &base_sha, doc, policy)
            || !check_closure_doc(ctx, project_root, sha, doc, policy)
            || !check_closure_doc(ctx, project_root, &anc_sha, doc, policy)
        {
            return false;
        }
    }
    let _ = candidates;
    true
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/ci_closure.rs"]
mod coverage_ci_closure;
