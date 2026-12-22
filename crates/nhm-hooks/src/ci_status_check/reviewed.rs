use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use nhm_core::paths::normalize_path;
use nhm_core::repo_trust::get_repository_physical_root;
use nhm_protocol::scope::is_reparse_or_symlink;
use regex::Regex;
use serde_json::{Value, json};

use super::api::{CiRuntimeCtx, is_sha_hex, json_str, match_github_url_slug, repo_identity_hash};
use super::closure::{ClosureCheck, test_ci_reviewed_closure};
use super::private_infra::test_ci_private_workload_review;

static RE_REMOTE_NAME: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_.-]+$").ok());
static RE_MERGE_REF: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^refs/heads/[^\r\n]+$").ok());
static RE_SOURCE_PATH: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_. /-]+$").ok());
static RE_DOT_SEG: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"(^|/)\.\.?(/|$)").ok());
static RE_LS_TREE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^([0-7]{6}) blob ([a-f0-9]{40}|[a-f0-9]{64})\t(.+)$").ok());
static RE_SHA64: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^[a-f0-9]{64}$").ok());
static RE_WF_PATH: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml$").ok());
static RE_POS_INT: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^[1-9][0-9]*$").ok());
static RE_POLICY_LINE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\t\.hookmaker-ci-policy\.json$").ok());

#[derive(Debug, Clone)]
pub struct ReviewedExpectation {
    pub source_fingerprint: String,
    pub workflows: Vec<Value>,
    pub private_workload: Option<Value>,
}

pub fn get_ci_reviewed_expectation(
    ctx: &mut CiRuntimeCtx,
    project_root: &str,
    repo_slug: &str,
    sha: &str,
    branch: &str,
    review_present: &mut bool,
    runtime_policy_path: &Path,
) -> Option<ReviewedExpectation> {
    *review_present = false;
    let is_runtime = runtime_policy_path.exists();
    let raw = if is_runtime {
        *review_present = true;
        if runtime_policy_path.is_dir() || is_reparse_or_symlink(runtime_policy_path) {
            return None;
        }
        let meta = fs::metadata(runtime_policy_path).ok()?;
        if meta.len() > 65_536 {
            return None;
        }
        fs::read_to_string(runtime_policy_path).ok()?
    } else {
        let spec = format!("{sha}:.hookmaker-ci-policy.json");
        let (ok, code, lines) = ctx.run_git(project_root, &["show", &spec]);
        if !ok || code != 0 {
            return None;
        }
        *review_present = true;
        lines.join("\n")
    };
    convert_from_ci_reviewed_policy(ctx, &raw, project_root, repo_slug, sha, branch, is_runtime)
}

pub fn convert_from_ci_reviewed_policy(
    ctx: &mut CiRuntimeCtx,
    raw: &str,
    project_root: &str,
    repo_slug: &str,
    sha: &str,
    branch: &str,
    runtime_review: bool,
) -> Option<ReviewedExpectation> {
    if raw.len() > 65_536 {
        return None;
    }
    let policy: Value = serde_json::from_str(raw).ok()?;
    let schema = policy.get("schema").and_then(Value::as_i64)?;
    if !matches!(schema, 1..=3)
        || !json_str(policy.get("repository")).eq_ignore_ascii_case(repo_slug)
        || policy.get("results").is_some()
        || json_str(policy.get("rationale")).trim().is_empty()
    {
        return None;
    }
    if schema == 3
        && (!runtime_review || !test_ci_reviewed_tree_binding(ctx, project_root, sha, &policy))
    {
        return None;
    }
    if let Some(enrollment) = policy.get("enrollment")
        && (!runtime_review
            || !test_ci_enrollment_binding(ctx, enrollment, project_root, repo_slug, sha, branch)
            || json_str(enrollment.get("reviewFingerprint"))
                != get_ci_reviewed_input_fingerprint(&policy)?)
    {
        return None;
    }
    let closure = policy.get("sources").and_then(Value::as_array)?;
    if closure.is_empty() || closure.len() > 100 {
        return None;
    }
    let mut seen = HashSet::new();
    let mut source_parts = Vec::new();
    let mut literal_paths = Vec::new();
    for src in closure {
        let p = src.get("path").and_then(Value::as_str)?;
        let blob = json_str(src.get("blob"));
        if !RE_SOURCE_PATH.as_ref().is_some_and(|re| re.is_match(p))
            || RE_DOT_SEG.as_ref().is_some_and(|re| re.is_match(p))
            || p.starts_with('/')
            || !is_sha_hex(&blob)
            || !seen.insert(p.to_owned())
        {
            return None;
        }
        literal_paths.push(format!(":(literal){p}"));
    }

    let mut tree_args: Vec<String> = vec!["ls-tree".into(), "-r".into(), sha.into()];
    if schema == 2 || schema == 3 {
        tree_args.push("--".into());
        tree_args.extend(literal_paths);
    }
    let arg_refs: Vec<&str> = tree_args.iter().map(String::as_str).collect();
    let (ok, code, source_tree) = ctx.run_git(project_root, &arg_refs);
    let tree_joined = source_tree.join("\n");
    if !ok || code != 0 || tree_joined.len() > 1_048_576 {
        return None;
    }
    let mut blobs = HashMap::new();
    let mut modes = HashMap::new();
    let ls_re = RE_LS_TREE.as_ref()?;
    for row in &source_tree {
        let Some(caps) = ls_re.captures(row) else {
            if schema == 1 {
                continue;
            }
            return None;
        };
        let mode = caps[1].to_owned();
        let blob = caps[2].to_owned();
        let sp = caps[3].to_owned();
        if blobs.contains_key(&sp) {
            return None;
        }
        blobs.insert(sp.clone(), blob);
        modes.insert(sp, mode);
    }
    if (schema == 2 || schema == 3) && blobs.len() != closure.len() {
        return None;
    }
    for src in closure {
        let p = src.get("path").and_then(Value::as_str)?;
        let blob = json_str(src.get("blob"));
        if blobs.get(p).map(String::as_str) != Some(blob.as_str()) {
            return None;
        }
        if schema == 3 {
            let mode = json_str(src.get("mode"));
            if !matches!(mode.as_str(), "100644" | "100755")
                || modes.get(p).map(String::as_str) != Some(mode.as_str())
            {
                return None;
            }
        }
        source_parts.push(format!("{p}|{blob}"));
    }

    let (wf_ok, wf_code, wf_paths) = ctx.run_git(
        project_root,
        &[
            "ls-tree",
            "-r",
            "--name-only",
            sha,
            "--",
            ".github/workflows",
        ],
    );
    if !wf_ok || wf_code != 0 || wf_paths.len() > 50 {
        return None;
    }
    if wf_paths.iter().any(|p| !seen.contains(p)) {
        return None;
    }

    if schema == 2 || schema == 3 && policy.get("closure").is_some() {
        let cl_obj = policy.get("closure")?;
        if !matches!(cl_obj.get("schema").and_then(Value::as_i64), Some(2 | 3)) {
            return None;
        }
        let docs: Vec<String> = cl_obj
            .get("documents")
            .and_then(Value::as_array)?
            .iter()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        let cands = super::docs_carryover::collect_reviewed_reader_candidates(
            ctx,
            project_root,
            sha,
            &docs,
        )?;
        if !test_ci_reviewed_closure(
            ctx,
            &ClosureCheck {
                project_root,
                repo_slug,
                sha,
                policy: cl_obj,
                files: &docs,
                candidates: &cands,
                branch,
                ancestor: "",
            },
        ) {
            return None;
        }
    } else if schema == 1 {
        let tfp = json_str(policy.get("treeFingerprint"));
        if !RE_SHA64.as_ref().is_some_and(|re| re.is_match(&tfp)) {
            return None;
        }
        let bound: Vec<&str> = source_tree
            .iter()
            .map(String::as_str)
            .filter(|r| !RE_POLICY_LINE.as_ref().is_some_and(|re| re.is_match(r)))
            .collect();
        if repo_identity_hash(&bound.join("\n")) != tfp {
            return None;
        }
    }

    let workflows = policy.get("workflows").and_then(Value::as_array)?.clone();
    if workflows.is_empty() || workflows.len() > 50 {
        return None;
    }
    let mut keys = HashSet::new();
    for wf in &workflows {
        let wpath = json_str(wf.get("path"));
        let wid = json_str(wf.get("id"));
        let wevent = json_str(wf.get("event"));
        let wbranch = json_str(wf.get("branch"));
        if !seen.contains(&wpath)
            || !RE_WF_PATH.as_ref().is_some_and(|re| re.is_match(&wpath))
            || !RE_POS_INT.as_ref().is_some_and(|re| re.is_match(&wid))
            || !matches!(
                wevent.as_str(),
                "workflow_dispatch" | "push" | "pull_request"
            )
            || !keys.insert(format!("{wpath}|{wevent}"))
        {
            return None;
        }
        if schema == 2 {
            let cl = policy.get("closure")?;
            let src_branches = cl.get("sourceBranches").and_then(Value::as_array)?;
            let dst_branches = cl.get("destinationBranches").and_then(Value::as_array)?;
            if !src_branches.iter().any(|b| b.as_str() == Some(&wbranch))
                || !dst_branches.iter().any(|b| b.as_str() == Some(branch))
            {
                return None;
            }
        }
        if wbranch != branch {
            let eq = wf.get("branchEquivalent").and_then(Value::as_bool) == Some(true);
            let rationale_ok = !json_str(wf.get("branchRationale")).trim().is_empty();
            let eq_count = wf
                .get("equivalentTo")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter(|v| v.as_str() == Some(branch)).count())
                .unwrap_or(0);
            if !eq || !rationale_ok || eq_count != 1 {
                return None;
            }
        }
        let jobs = wf.get("jobs").and_then(Value::as_array)?;
        if jobs.is_empty() || jobs.len() > 100 {
            return None;
        }
        let mut jnames = HashSet::new();
        let mut req_count = 0usize;
        for job in jobs {
            let jname = job.get("name").and_then(Value::as_str)?;
            if jname.trim().is_empty() || !jnames.insert(jname.to_owned()) {
                return None;
            }
            if let Some(disp) = job.get("disposition") {
                let d_ok = disp.as_str() == Some("skipped");
                let rat = job.get("rationale").and_then(Value::as_str)?;
                let steps = job.get("steps").and_then(Value::as_array)?;
                if !d_ok || rat.trim().is_empty() || rat.len() > 4096 || !steps.is_empty() {
                    return None;
                }
                continue;
            }
            let steps = job.get("steps").and_then(Value::as_array)?;
            if steps.is_empty() || steps.len() > 100 {
                return None;
            }
            let mut snames = HashSet::new();
            for st in steps {
                let s = st.as_str()?;
                if s.trim().is_empty() || !snames.insert(s.to_owned()) {
                    return None;
                }
            }
            req_count += 1;
        }
        if req_count == 0 {
            return None;
        }
    }

    let private_workload = policy.get("privateWorkload").cloned();
    if let Some(ref pw) = private_workload
        && (!runtime_review
            || policy.get("enrollment").is_none()
            || !test_ci_private_workload_review(pw, &workflows, branch))
    {
        return None;
    }
    source_parts.sort();
    let fp = repo_identity_hash(&format!("{}|{raw}", source_parts.join("\n")));
    Some(ReviewedExpectation {
        source_fingerprint: fp,
        workflows,
        private_workload,
    })
}

fn test_ci_reviewed_tree_binding(
    ctx: &mut CiRuntimeCtx,
    project_root: &str,
    sha: &str,
    policy: &Value,
) -> bool {
    if policy.get("schema").and_then(Value::as_i64) != Some(3) || policy.get("results").is_some() {
        return false;
    }
    let obj_fmt = json_str(policy.get("objectFormat"));
    let hex_len = match obj_fmt.as_str() {
        "sha1" => 40,
        "sha256" => 64,
        _ => return false,
    };
    let is_exact_hex =
        |s: &str| s.len() == hex_len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    let ptree = json_str(policy.get("tree"));
    if !is_exact_hex(sha) || !is_exact_hex(&ptree) {
        return false;
    }
    let (fok, _, flines) =
        ctx.run_git(project_root, &["rev-parse", "--show-object-format=storage"]);
    if !fok || flines.len() != 1 || flines[0] != obj_fmt {
        return false;
    }
    let tree_spec = format!("{sha}^{{tree}}");
    let (tok, _, tlines) = ctx.run_git(
        project_root,
        &["rev-parse", "--verify", "--end-of-options", &tree_spec],
    );
    if !tok || tlines.len() != 1 || tlines[0] != ptree {
        return false;
    }
    let Some(cr) = policy.get("contextReview").and_then(Value::as_object) else {
        return false;
    };
    const DIMS: &[&str] = &[
        "conditions",
        "checkout",
        "scripts",
        "envInputs",
        "permissionsSecrets",
        "artifactsCache",
        "concurrency",
        "dependencies",
    ];
    DIMS.iter().all(|d| {
        cr.get(*d)
            .and_then(Value::as_str)
            .is_some_and(|s| !s.trim().is_empty() && s.len() <= 4096)
    })
}

fn get_ci_enrollment_context(
    ctx: &mut CiRuntimeCtx,
    project_root: &str,
    repo_slug: &str,
    sha: &str,
    branch: &str,
    remote: &str,
) -> Option<Value> {
    let root = get_repository_physical_root(project_root).ok()?;
    let (ok, _, id_lines) = ctx.run_git(
        &root,
        &[
            "rev-parse",
            "--show-toplevel",
            "HEAD",
            "--abbrev-ref",
            "HEAD",
        ],
    );
    if !ok || id_lines.len() != 3 {
        return None;
    }
    if !normalize_path(&id_lines[0]).eq_ignore_ascii_case(&normalize_path(&root))
        || id_lines[1] != sha
        || id_lines[2] != branch
    {
        return None;
    }
    if !RE_REMOTE_NAME
        .as_ref()
        .is_some_and(|re| re.is_match(remote))
    {
        return None;
    }
    let (uok, _, ulines) = ctx.run_git(&root, &["remote", "get-url", remote]);
    if !uok || ulines.len() != 1 || !match_github_url_slug(&ulines[0], repo_slug) {
        return None;
    }
    let rem_cfg = format!("branch.{branch}.remote");
    let (cok, _, clines) = ctx.run_git(&root, &["config", "--get", &rem_cfg]);
    if !cok || clines.len() != 1 || clines[0] != remote {
        return None;
    }
    let merge_cfg = format!("branch.{branch}.merge");
    let (mok, _, mlines) = ctx.run_git(&root, &["config", "--get", &merge_cfg]);
    if !mok
        || mlines.len() != 1
        || !RE_MERGE_REF
            .as_ref()
            .is_some_and(|re| re.is_match(&mlines[0]))
    {
        return None;
    }
    Some(json!({
        "version": 1,
        "root": root,
        "repository": repo_slug,
        "commit": sha,
        "branch": branch,
        "remote": remote,
        "remoteFingerprint": repo_identity_hash(&format!("{}|{}", ulines[0], mlines[0])),
    }))
}

fn get_ci_reviewed_input_fingerprint(policy: &Value) -> Option<String> {
    let mut copy = policy.clone();
    if let Some(obj) = copy.as_object_mut() {
        obj.remove("enrollment");
    }
    let compact = serde_json::to_string(&copy).ok()?;
    Some(repo_identity_hash(&compact))
}

fn test_ci_enrollment_binding(
    ctx: &mut CiRuntimeCtx,
    enrollment: &Value,
    project_root: &str,
    repo_slug: &str,
    sha: &str,
    branch: &str,
) -> bool {
    if enrollment.get("version").and_then(Value::as_i64) != Some(1)
        || !json_str(enrollment.get("repository")).eq_ignore_ascii_case(repo_slug)
        || json_str(enrollment.get("commit")) != sha
        || json_str(enrollment.get("branch")) != branch
    {
        return false;
    }
    let remote = json_str(enrollment.get("remote"));
    let Some(actual) =
        get_ci_enrollment_context(ctx, project_root, repo_slug, sha, branch, &remote)
    else {
        return false;
    };
    json_str(actual.get("root")) == json_str(enrollment.get("root"))
        && json_str(actual.get("remoteFingerprint"))
            == json_str(enrollment.get("remoteFingerprint"))
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/ci_reviewed.rs"]
mod coverage_ci_reviewed;
