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

pub(super) fn verified_document_version(
    ctx: &mut CiRuntimeCtx,
    root: &str,
    sha: &str,
    path: &str,
    contract: &Value,
) -> Option<String> {
    let before = contract.get("beforeBlob")?.as_str()?;
    let after = contract.get("afterBlob")?.as_str()?;
    if !super::api::is_sha_hex(before) || !super::api::is_sha_hex(after) {
        return None;
    }
    let (ok, _, rows) = ctx.run_git(root, &["rev-parse", &format!("{sha}:{path}")]);
    if !ok || rows.len() != 1 || !matches!(rows[0].as_str(), v if v == before || v == after) {
        return None;
    }
    Some(rows[0].clone())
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
    if policy.get("candidatePages").is_some() {
        let Some(blob) = verified_document_version(ctx, project_root, sha, path, binding[0]) else {
            return false;
        };
        let baseline_or_ancestor = ["baseline", "ancestor"].iter().any(|key| {
            policy
                .get(key)
                .and_then(|v| v.get("sha"))
                .and_then(Value::as_str)
                == Some(sha)
        });
        if baseline_or_ancestor
            && binding[0].get("beforeBlob").and_then(Value::as_str) != Some(blob.as_str())
        {
            return false;
        }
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
    let declared = if let Some(pages) = policy.get("candidatePages").and_then(Value::as_array) {
        if schema != 3 || policy.get("candidates").is_some() || pages.is_empty() || pages.len() > 16
        {
            return false;
        }
        let mut rows = Vec::new();
        for page in pages {
            let Some(items) = page.get("candidates").and_then(Value::as_array) else {
                return false;
            };
            if items.is_empty()
                || items.len() > 100
                || items
                    .iter()
                    .try_fold(0u64, |sum, row| {
                        sum.checked_add(row.get("bytes")?.as_u64()?)
                    })
                    .is_none_or(|sum| sum > 1_048_576)
            {
                return false;
            }
            rows.extend(items.iter().cloned());
        }
        rows
    } else if let Some(items) = policy.get("candidates").and_then(Value::as_array) {
        items.clone()
    } else {
        return false;
    };
    let bounded = if schema == 3 { 256 } else { 100 };
    if candidates.len() > bounded || declared.len() != candidates.len() {
        return false;
    }
    let normalize = |rows: &[Value]| -> Option<Vec<String>> {
        let mut paths = HashSet::new();
        let mut normalized = Vec::new();
        let mut bytes = 0u64;
        for row in rows {
            let path = row.get("path")?.as_str()?;
            let blob = row.get("blob")?.as_str()?;
            let size = row.get("bytes")?.as_u64()?;
            let ops = row.get("operations")?.as_array()?;
            if !paths.insert(path) || ops.is_empty() || !super::api::is_sha_hex(blob) {
                return None;
            }
            let mut roles = ops.iter().map(Value::as_str).collect::<Option<Vec<_>>>()?;
            roles.sort_unstable();
            if roles.windows(2).any(|pair| pair[0] == pair[1]) {
                return None;
            }
            bytes = bytes.checked_add(size)?;
            normalized.push(format!("{path}|{blob}|{size}|{}", roles.join(",")));
        }
        if bytes
            > if schema == 3 {
                16 * 1_048_576
            } else {
                1_048_576
            }
        {
            return None;
        }
        normalized.sort_unstable();
        Some(normalized)
    };
    match (normalize(candidates), normalize(&declared)) {
        (Some(actual), Some(expected)) => actual == expected,
        _ => false,
    }
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/ci_closure.rs"]
mod coverage_ci_closure;
