//! Workload expectation discovery and commit check-run / status verification helpers.

use std::collections::HashSet;
use std::path::Path;

use chrono::{DateTime, Utc};
use serde_json::Value;

use super::api::{
    CiRuntimeCtx, is_pos_int, json_id_or_str, json_str, read_ci_workload_collection,
    repo_identity_hash,
};
use super::gitleaks_aux::{
    check_workflow_path_valid, get_ci_auxiliary_skipped_checks, hash_literal_sources,
    parse_tiny_literal_workflow, test_is_gitleaks_check,
};
use super::private_infra::{CircleState, get_ci_circle_observation};
use super::reviewed::get_ci_reviewed_expectation;

#[derive(Debug, Clone)]
pub struct WorkloadExpectation {
    pub source_fingerprint: String,
    pub workflows: Vec<Value>,
    pub private_workload: Option<Value>,
}

#[derive(Debug, Clone)]
pub struct CiRunSnapshot {
    pub runs: Vec<Value>,
    pub auxiliary_runs: Vec<Value>,
    pub pending_runs: Vec<String>,
    pub approval_runs: Vec<String>,
    pub failed_runs: Vec<String>,
    pub infra_runs: Vec<String>,
    pub billing_runs: Vec<String>,
    pub fingerprint: String,
    pub all_success: bool,
    pub provenance: Option<Value>,
    pub checks_complete: bool,
    pub commit_checks_safe: bool,
    pub workload_reason: String,
    pub private_dual_proof: bool,
}

pub struct CommitCheckInputs<'a> {
    pub repo_slug: &'a str,
    pub sha: &'a str,
    pub private_ready: bool,
    pub private_wf: Option<&'a Value>,
    pub auxiliary: &'a [Value],
    pub required_check_ids: &'a HashSet<String>,
}

pub struct CommitCheckState {
    pub validated_check_ids: HashSet<String>,
    pub skipped_check_ids: HashSet<String>,
    pub proven: bool,
    pub pending: Vec<String>,
    pub approval: Vec<String>,
    pub gitleaks_defects: Vec<String>,
    pub circle_proven: bool,
    pub circle_state: CircleState,
    pub oldest: Option<DateTime<Utc>>,
    pub workload_reason: String,
    pub checks_complete: bool,
    pub commit_checks_safe: bool,
    pub check_fingerprint: String,
}

pub fn get_ci_workload_expectation(
    ctx: &mut CiRuntimeCtx,
    project_root: &str,
    repo_slug: &str,
    sha: &str,
    branch: &str,
    runtime_policy_path: &Path,
) -> (Option<WorkloadExpectation>, String) {
    let mut review_present = false;
    if let Some(reviewed) = get_ci_reviewed_expectation(
        ctx,
        project_root,
        repo_slug,
        sha,
        branch,
        &mut review_present,
        runtime_policy_path,
    ) {
        return (
            Some(WorkloadExpectation {
                source_fingerprint: reviewed.source_fingerprint,
                workflows: reviewed.workflows,
                private_workload: reviewed.private_workload,
            }),
            String::new(),
        );
    }
    let reason = format!(
        "Workload UNPROVEN; review committed workflow/inputs: scripts/Set-CiWorkloadReview.ps1 record/client. Input={}. No duplicate CI or seeded success.",
        runtime_policy_path.display()
    );
    if runtime_policy_path.exists() || review_present {
        return (None, reason);
    }
    let (ok, code, paths) = ctx.run_git(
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
    if !ok || code != 0 || paths.len() > 50 {
        return (None, reason);
    }
    let mut workflows = Vec::new();
    let mut sources = Vec::new();
    for path in paths {
        if !check_workflow_path_valid(&path) {
            return (None, reason);
        }
        let spec = format!("{sha}:{path}");
        let (sok, scode, slines) = ctx.run_git(project_root, &["show", &spec]);
        let text = slines.join("\n");
        if !sok || scode != 0 || text.len() > 262_144 {
            return (None, reason);
        }
        let Some(wf) = parse_tiny_literal_workflow(&text, &path, branch) else {
            return (None, reason);
        };
        workflows.push(wf);
        sources.push(format!("{path}|{text}"));
    }
    if workflows.is_empty() {
        return (None, reason);
    }
    (
        Some(WorkloadExpectation {
            source_fingerprint: hash_literal_sources(&sources),
            workflows,
            private_workload: None,
        }),
        String::new(),
    )
}

pub fn eval_commit_checks(
    ctx: &mut CiRuntimeCtx,
    inputs: &CommitCheckInputs<'_>,
    st: &mut CommitCheckState,
) {
    let checks_ep = format!(
        "repos/{}/commits/{}/check-runs?filter=latest&per_page=100",
        inputs.repo_slug, inputs.sha
    );
    let status_ep = format!(
        "repos/{}/commits/{}/status?per_page=100",
        inputs.repo_slug, inputs.sha
    );
    let checks_doc = read_ci_workload_collection(ctx, &checks_ep, "check_runs", "id", "");
    let status_doc =
        read_ci_workload_collection(ctx, &status_ep, "statuses", "context", inputs.sha);

    let (Some(cd), Some(sd)) = (checks_doc, status_doc) else {
        st.proven = false;
        return;
    };
    let (Some(ctc), Some(cr), Some(stc), Some(statuses)) = (
        cd.get("total_count").and_then(Value::as_i64),
        cd.get("check_runs").and_then(Value::as_array),
        sd.get("total_count").and_then(Value::as_i64),
        sd.get("statuses").and_then(Value::as_array),
    ) else {
        st.proven = false;
        return;
    };
    if json_str(sd.get("sha")) != inputs.sha {
        st.proven = false;
        return;
    }

    st.checks_complete = cr.len() as i64 == ctc && statuses.len() as i64 == stc;
    st.commit_checks_safe = st.checks_complete;
    if let Some(aux_skip) = get_ci_auxiliary_skipped_checks(
        ctx,
        inputs.auxiliary,
        cr,
        inputs.repo_slug,
        inputs.sha,
        &mut st.validated_check_ids,
    ) {
        st.skipped_check_ids.extend(aux_skip);
    } else {
        st.proven = false;
        st.commit_checks_safe = false;
    }

    let mut check_ids = HashSet::new();
    let mut check_parts = Vec::new();
    for check in cr {
        let cid = json_id_or_str(check.get("id"));
        if !is_pos_int(&cid)
            || !check_ids.insert(cid.clone())
            || json_str(check.get("head_sha")) != inputs.sha
        {
            st.checks_complete = false;
            st.commit_checks_safe = false;
        }
        let cconcl = json_str(check.get("conclusion"));
        let cname = json_str(check.get("name"));
        if cconcl == "skipped" && test_is_gitleaks_check(&cname) {
            st.skipped_check_ids.remove(&cid);
            st.gitleaks_defects.push(format!(
                "Gitleaks / {cname} (push) skipped (workflow defect: must execute green on push, never skipped)"
            ));
        }
        let expected_concl = if st.skipped_check_ids.contains(&cid) {
            "skipped"
        } else {
            "success"
        };
        let cstat = json_str(check.get("status"));
        if matches!(cstat.as_str(), "waiting" | "action_required") || cconcl == "action_required" {
            st.approval.push(format!("check {cid}"));
        }
        if matches!(
            cstat.as_str(),
            "queued" | "in_progress" | "requested" | "pending"
        ) {
            st.pending.push(format!("check {cid}"));
        }
        if cstat != "completed" || cconcl != expected_concl {
            st.commit_checks_safe = false;
        }
        check_parts.push(format!("check|{cid}|{cstat}|{cconcl}"));
    }
    if inputs
        .required_check_ids
        .iter()
        .any(|r| !check_ids.contains(r))
    {
        st.proven = false;
    }

    let mut contexts = HashSet::new();
    for state in statuses {
        let ctx_name = json_str(state.get("context"));
        if ctx_name.trim().is_empty() || !contexts.insert(ctx_name.clone()) {
            st.checks_complete = false;
            st.commit_checks_safe = false;
        }
        let s_val = json_str(state.get("state"));
        if s_val == "pending" {
            st.pending.push("commit status".to_owned());
        }
        if s_val != "success" {
            st.commit_checks_safe = false;
        }
        check_parts.push(format!("status|{ctx_name}|{s_val}"));
    }
    check_parts.sort();
    st.check_fingerprint = repo_identity_hash(&check_parts.join("\n"));
    if !st.commit_checks_safe || cr.is_empty() {
        st.proven = false;
    }
    if inputs.private_ready
        && st.checks_complete
        && let Some(pw) = inputs.private_wf
    {
        st.circle_state = get_ci_circle_observation(pw, cr, statuses, inputs.sha);
        match st.circle_state {
            CircleState::Pending => {
                st.pending.push("CircleCI Windows".to_owned());
                st.proven = false;
            }
            CircleState::Unverified => {
                st.workload_reason =
                    "CircleCI Windows UNVERIFIED: check/status issuer or result does not match the reviewed binding."
                        .to_owned();
                st.proven = false;
            }
            CircleState::Success(t) => {
                st.circle_proven = true;
                st.oldest = Some(match st.oldest {
                    Some(prev) if prev <= t => prev,
                    _ => t,
                });
            }
            CircleState::Failed => {}
        }
    }
}

pub fn wf_prop(val: &Value, pascal: &str, camel: &str) -> String {
    let s = json_str(val.get(pascal));
    if !s.is_empty() {
        s
    } else {
        json_str(val.get(camel))
    }
}

pub fn wf_prop_id(val: &Value, pascal: &str, camel: &str) -> String {
    let s = json_id_or_str(val.get(pascal));
    if !s.is_empty() {
        s
    } else {
        json_id_or_str(val.get(camel))
    }
}

pub fn strip_prefix_ignore_ascii_case<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    s.get(..prefix.len())
        .filter(|head| head.eq_ignore_ascii_case(prefix))
        .map(|_| &s[prefix.len()..])
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/ci_workload_eval.rs"]
mod coverage_ci_workload_eval;
