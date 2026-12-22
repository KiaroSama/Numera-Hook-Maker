use std::collections::HashSet;
use std::path::Path;
use std::sync::LazyLock;

use nhm_core::clock::Utc;
use regex::Regex;
use serde_json::{Value, json};

use super::api::{
    CiRuntimeCtx, is_pos_int, json_id_or_str, json_str, parse_utc_time,
    read_ci_workload_collection, repo_identity_hash, test_ci_billing_blocked_for_runs,
};
use super::gitleaks_aux::{
    check_workflow_path_valid, test_ci_literal_job_steps, test_is_gitleaks_check,
};
use super::private_infra::{
    CircleState, get_ci_remote_tip, get_ci_repository_visibility, test_ci_sengi_job,
};
use super::workload_eval::{
    CiRunSnapshot, CommitCheckInputs, CommitCheckState, WorkloadExpectation, eval_commit_checks,
    get_ci_workload_expectation, strip_prefix_ignore_ascii_case, wf_prop, wf_prop_id,
};

static RE_SEC_TEXT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)gitleaks|codeql|semgrep|security scan|dependabot|dependency review").ok()
});
static RE_GITLEAKS_WF: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\.github/workflows/gitleaks\.ya?ml$").ok());

pub fn get_ci_run_snapshot(
    ctx: &mut CiRuntimeCtx,
    repo_slug: &str,
    sha: &str,
    project_root: &str,
    branch: &str,
    remote_branch: &str,
    runtime_policy_path: &Path,
) -> Option<CiRunSnapshot> {
    if !ctx.test_gh_authenticated() {
        return None;
    }
    let run_ep = format!("repos/{repo_slug}/actions/runs?head_sha={sha}&per_page=50");
    let doc = read_ci_workload_collection(ctx, &run_ep, "workflow_runs", "id", "")?;
    let _tc = doc.get("total_count").and_then(Value::as_i64)?;
    let all_arr = doc.get("workflow_runs")?.as_array()?;
    if all_arr.len() as i64 != _tc {
        return None;
    }
    let mut seen_runs = HashSet::new();
    let mut all = Vec::with_capacity(all_arr.len());
    for run in all_arr {
        if run.is_null() {
            return None;
        }
        let rid = json_id_or_str(run.get("id"));
        let wfid = json_id_or_str(run.get("workflow_id"));
        let att = json_id_or_str(run.get("run_attempt"));
        let hsha = json_str(run.get("head_sha"));
        let hrepo = json_str(run.get("head_repository").and_then(|r| r.get("full_name")));
        let rrepo = json_str(run.get("repository").and_then(|r| r.get("full_name")));
        let path = json_str(run.get("path"));
        let ev = json_str(run.get("event"));
        let hb = json_str(run.get("head_branch"));
        if !is_pos_int(&rid)
            || !seen_runs.insert(rid)
            || !is_pos_int(&wfid)
            || !is_pos_int(&att)
            || hsha != sha
            || !hrepo.eq_ignore_ascii_case(repo_slug)
            || !rrepo.eq_ignore_ascii_case(repo_slug)
            || path.trim().is_empty()
            || ev.trim().is_empty()
            || hb.trim().is_empty()
        {
            return None;
        }
        all.push(run.clone());
    }

    let mut project = Vec::new();
    let mut auxiliary = Vec::new();
    let mut pending = Vec::new();
    let mut failed = Vec::new();
    let mut approval = Vec::new();
    let mut gitleaks_defects = Vec::new();
    let mut infra = Vec::new();
    let mut parts = Vec::new();

    for run in &all {
        let rid = json_id_or_str(run.get("id"));
        let att = json_id_or_str(run.get("run_attempt"));
        let path = json_str(run.get("path"));
        let status = json_str(run.get("status"));
        let concl = json_str(run.get("conclusion"));
        let rname = json_str(run.get("name"));
        if check_workflow_path_valid(&path) {
            project.push(run.clone());
        } else {
            auxiliary.push(run.clone());
        }
        let entry = format!("run {rid}");
        parts.push(format!("{rid}|{att}|{path}|{status}|{concl}"));
        if matches!(status.as_str(), "waiting" | "action_required") || concl == "action_required" {
            approval.push(entry.clone());
        }
        if status != "completed" {
            pending.push(entry);
        } else if concl == "skipped" && test_is_gitleaks_check(&format!("{path} {rname}")) {
            gitleaks_defects.push(format!(
                "Gitleaks / Gitleaks secret scan (push) skipped ({entry}; workflow defect: must execute green on push, never skipped)"
            ));
        } else if matches!(concl.as_str(), "failure" | "startup_failure") {
            failed.push(entry);
        } else if concl != "success" {
            infra.push(format!("{entry} [{concl}]"));
        }
    }

    let mut expected: Option<WorkloadExpectation> = None;
    let mut workload_reason = String::new();
    if !project.is_empty() {
        let (exp, rsn) = get_ci_workload_expectation(
            ctx,
            project_root,
            repo_slug,
            sha,
            branch,
            runtime_policy_path,
        );
        expected = exp;
        if expected.is_none() {
            workload_reason = rsn;
        }
    }

    let mut proven = expected.is_some();
    let private_wf = expected.as_ref().and_then(|e| e.private_workload.clone());
    let mut private_ready = false;
    let mut sengi_proven = false;
    let mut push_scan_proven = false;
    let mut circle_proven = false;
    let mut circle_state = CircleState::Pending;
    let mut main_proven = false;
    let scan_expected = expected.as_ref().is_some_and(|e| {
        e.workflows.iter().any(|w| {
            RE_GITLEAKS_WF
                .as_ref()
                .is_some_and(|re| re.is_match(&wf_prop(w, "Path", "path")))
        })
    });

    if private_wf.is_some() {
        private_ready = remote_branch == branch
            && get_ci_repository_visibility(ctx, repo_slug) == "private"
            && get_ci_remote_tip(ctx, repo_slug, remote_branch, false) == sha;
        if !private_ready {
            proven = false;
            workload_reason =
                "Private CI UNVERIFIED: repository visibility or current remote tip does not match the reviewed binding."
                    .to_owned();
        }
    }

    let mut required_check_ids = HashSet::new();
    let mut skipped_check_ids = HashSet::new();
    let mut validated_check_ids = HashSet::new();
    let mut proof_runs = Vec::new();
    let mut oldest: Option<Utc> = None;
    let now = Utc::now();

    if proven && let Some(ref exp) = expected {
        for workflow in &exp.workflows {
            let wf_path = wf_prop(workflow, "Path", "path");
            let wf_event = wf_prop(workflow, "Event", "event");
            let wf_branch = wf_prop(workflow, "Branch", "branch");
            let wf_id = wf_prop_id(workflow, "Id", "id");
            let wf_equiv = workflow
                .get("branchEquivalent")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let wf_rationale_ok = !json_str(workflow.get("branchRationale")).trim().is_empty();
            let wf_equiv_to: Vec<String> = workflow
                .get("equivalentTo")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();

            let mut matching: Vec<&Value> = project
                .iter()
                .filter(|r| {
                    let hb = json_str(r.get("head_branch"));
                    let branch_ok = hb == wf_branch
                        || (wf_equiv && wf_rationale_ok && wf_equiv_to.iter().any(|b| b == &hb));
                    let id_ok = wf_id.is_empty() || json_id_or_str(r.get("workflow_id")) == wf_id;
                    json_str(r.get("path")) == wf_path
                        && json_str(r.get("event")) == wf_event
                        && branch_ok
                        && id_ok
                })
                .collect();
            matching.sort_by(|a, b| {
                let ai = json_id_or_str(a.get("id")).parse::<i64>().unwrap_or(0);
                let bi = json_id_or_str(b.get("id")).parse::<i64>().unwrap_or(0);
                bi.cmp(&ai)
            });

            let current: Vec<&&Value> = matching
                .iter()
                .filter(|r| json_str(r.get("head_branch")) == wf_branch)
                .collect();
            if current.is_empty() {
                proven = false;
                if private_ready && wf_branch == branch {
                    pending.push(format!("expected workflow {wf_path}"));
                }
                continue;
            }
            let latest_id = json_id_or_str(current[0].get("id"));
            for run in matching {
                let run_id = json_id_or_str(run.get("id"));
                let latest = run_id == latest_id;
                if json_str(run.get("status")) != "completed"
                    || json_str(run.get("conclusion")) != "success"
                {
                    proven = false;
                    continue;
                }
                let run_att = json_id_or_str(run.get("run_attempt"));
                let j_ep = format!(
                    "repos/{repo_slug}/actions/runs/{run_id}/attempts/{run_att}/jobs?per_page=100"
                );
                let Some(jobs_doc) = read_ci_workload_collection(ctx, &j_ep, "jobs", "id", "")
                else {
                    proven = false;
                    continue;
                };
                let Some(j_tc) = jobs_doc.get("total_count").and_then(Value::as_i64) else {
                    proven = false;
                    continue;
                };
                let Some(jobs) = jobs_doc.get("jobs").and_then(Value::as_array) else {
                    proven = false;
                    continue;
                };
                let wf_jobs = workflow
                    .get("Jobs")
                    .or_else(|| workflow.get("jobs"))
                    .and_then(Value::as_array)
                    .map(Vec::as_slice)
                    .unwrap_or(&[]);
                if jobs.is_empty() || jobs.len() as i64 != j_tc || jobs.len() != wf_jobs.len() {
                    proven = false;
                    continue;
                }

                let mut job_ids = HashSet::new();
                let mut job_names = HashSet::new();
                let mut leg_keys = HashSet::new();
                let mut run_end: Option<Utc> = None;

                for job in jobs {
                    let jname = json_str(job.get("name"));
                    let jid = json_id_or_str(job.get("id"));
                    let required: Vec<&Value> = wf_jobs
                        .iter()
                        .filter(|wj| {
                            if wj.get("MainSteps").is_some() {
                                let jl = job.get("labels").and_then(Value::as_array);
                                let wl = wj.get("Labels").and_then(Value::as_array);
                                jl.is_some_and(|a| a.len() == 1)
                                    && wl.is_some_and(|b| b.len() == 1)
                                    && jl.and_then(|a| a.first()) == wl.and_then(|b| b.first())
                            } else {
                                wf_prop(wj, "Name", "name") == jname
                            }
                        })
                        .collect();
                    if required.len() != 1
                        || !job_names.insert(jname.clone())
                        || !is_pos_int(&jid)
                        || !job_ids.insert(jid)
                        || json_id_or_str(job.get("run_id")) != run_id
                        || json_id_or_str(job.get("run_attempt")) != run_att
                        || json_str(job.get("head_sha")) != sha
                        || json_str(job.get("status")) != "completed"
                    {
                        proven = false;
                        continue;
                    }
                    let req_job = required[0];
                    let skip = json_str(req_job.get("disposition")) == "skipped";
                    let jconcl = json_str(job.get("conclusion"));
                    let jsteps = job.get("steps").and_then(Value::as_array);
                    if (skip && (jconcl != "skipped" || !jsteps.is_some_and(Vec::is_empty)))
                        || (!skip && jconcl != "success")
                    {
                        proven = false;
                        continue;
                    }
                    if latest && req_job.get("MainSteps").is_some() {
                        let lbl_key = req_job
                            .get("Labels")
                            .and_then(Value::as_array)
                            .map(|a| {
                                a.iter()
                                    .filter_map(Value::as_str)
                                    .collect::<Vec<_>>()
                                    .join("|")
                            })
                            .unwrap_or_default();
                        if !leg_keys.insert(lbl_key) || !test_ci_literal_job_steps(req_job, job) {
                            proven = false;
                            continue;
                        }
                    }
                    let check_url = json_str(job.get("check_run_url"));
                    let check_prefix =
                        format!("https://api.github.com/repos/{repo_slug}/check-runs/");
                    let Some(cid) = strip_prefix_ignore_ascii_case(&check_url, &check_prefix)
                    else {
                        proven = false;
                        continue;
                    };
                    if !is_pos_int(cid) || !validated_check_ids.insert(cid.to_owned()) {
                        proven = false;
                        continue;
                    }
                    if latest && !required_check_ids.insert(cid.to_owned()) {
                        proven = false;
                        continue;
                    }
                    let Some(end) = parse_utc_time(job.get("completed_at")) else {
                        proven = false;
                        continue;
                    };
                    if end > now {
                        proven = false;
                        continue;
                    }
                    if skip {
                        skipped_check_ids.insert(cid.to_owned());
                        continue;
                    }
                    run_end = Some(match run_end {
                        Some(prev) if prev <= end => prev,
                        _ => end,
                    });
                    let Some(steps) = jsteps else {
                        proven = false;
                        continue;
                    };
                    if steps.is_empty() {
                        proven = false;
                        continue;
                    }
                    let mut step_nums = HashSet::new();
                    for st in steps {
                        let snum = json_id_or_str(st.get("number"));
                        if !is_pos_int(&snum)
                            || !step_nums.insert(snum)
                            || json_str(st.get("status")) != "completed"
                            || !matches!(
                                json_str(st.get("conclusion")).as_str(),
                                "success" | "skipped"
                            )
                        {
                            proven = false;
                        }
                    }
                    if !latest {
                        continue;
                    }
                    let req_steps = req_job
                        .get("Steps")
                        .or_else(|| req_job.get("steps"))
                        .and_then(Value::as_array)
                        .map(Vec::as_slice)
                        .unwrap_or(&[]);
                    if !req_steps.iter().any(|step| {
                        step.as_str().is_some_and(|name| {
                            !matches!(name, "Set up job" | "Complete job" | "Checkout")
                                && !name.starts_with("Post ")
                        })
                    }) {
                        proven = false;
                        continue;
                    }
                    for req_s in req_steps {
                        let Some(rs_name) = req_s.as_str() else {
                            continue;
                        };
                        let actual: Vec<&Value> = steps
                            .iter()
                            .filter(|s| json_str(s.get("name")) == rs_name)
                            .collect();
                        if actual.len() != 1
                            || json_str(actual[0].get("status")) != "completed"
                            || json_str(actual[0].get("conclusion")) != "success"
                        {
                            proven = false;
                            continue;
                        }
                        let Some(step_end) = parse_utc_time(actual[0].get("completed_at")) else {
                            proven = false;
                            continue;
                        };
                        if step_end > end {
                            proven = false;
                            continue;
                        }
                        run_end = Some(match run_end {
                            Some(prev) if prev <= step_end => prev,
                            _ => step_end,
                        });
                    }
                    let branch_matched = wf_branch == branch
                        || branch.trim().is_empty()
                        || (wf_equiv && wf_equiv_to.iter().any(|b| b == branch));
                    if branch_matched {
                        let scan = RE_GITLEAKS_WF
                            .as_ref()
                            .is_some_and(|re| re.is_match(&wf_path));
                        if scan
                            && wf_event == "push"
                            && jname == "Gitleaks secret scan"
                            && (private_wf.is_none() || (private_ready && wf_branch == branch))
                        {
                            push_scan_proven = true;
                        }
                        let combined = format!("{wf_path} {} {jname}", json_str(run.get("name")));
                        if !scan
                            && !RE_SEC_TEXT
                                .as_ref()
                                .is_some_and(|re| re.is_match(&combined))
                        {
                            main_proven = true;
                        }
                        if let Some(ref pw) = private_wf
                            && private_ready
                            && wf_branch == branch
                            && wf_path == json_str(pw.get("linuxWorkflow"))
                            && jname == json_str(pw.get("linuxJob"))
                        {
                            sengi_proven = test_ci_sengi_job(pw, job);
                        }
                    }
                }
                let Some(rend) = run_end else {
                    proven = false;
                    continue;
                };
                if latest {
                    oldest = Some(match oldest {
                        Some(prev) if prev <= rend => prev,
                        _ => rend,
                    });
                    proof_runs.push(json!({
                        "id": run_id,
                        "attempt": run_att,
                        "workflowId": json_id_or_str(run.get("workflow_id")),
                        "path": json_str(run.get("path")),
                        "event": json_str(run.get("event")),
                        "branch": json_str(run.get("head_branch")),
                        "completedUtc": rend.to_rfc3339(),
                    }));
                }
            }
        }
    }

    let mut cc_state = CommitCheckState {
        validated_check_ids,
        skipped_check_ids,
        proven,
        pending,
        approval,
        gitleaks_defects,
        circle_proven,
        circle_state,
        oldest,
        workload_reason,
        checks_complete: false,
        commit_checks_safe: false,
        check_fingerprint: String::new(),
    };
    eval_commit_checks(
        ctx,
        &CommitCheckInputs {
            repo_slug,
            sha,
            private_ready,
            private_wf: private_wf.as_ref(),
            auxiliary: &auxiliary,
            required_check_ids: &required_check_ids,
        },
        &mut cc_state,
    );
    proven = cc_state.proven;
    pending = cc_state.pending;
    approval = cc_state.approval;
    gitleaks_defects = cc_state.gitleaks_defects;
    circle_proven = cc_state.circle_proven;
    circle_state = cc_state.circle_state;
    oldest = cc_state.oldest;
    workload_reason = cc_state.workload_reason;
    let checks_complete = cc_state.checks_complete;
    let commit_checks_safe = cc_state.commit_checks_safe;
    let check_fingerprint = cc_state.check_fingerprint;

    if private_wf.is_some() && !(sengi_proven && push_scan_proven && circle_proven) {
        proven = false;
    }
    if !main_proven || !push_scan_proven {
        if !scan_expected && workload_reason.is_empty() {
            workload_reason =
                "Gitleaks push workflow missing; CI completion unverified.".to_owned();
        }
        proven = false;
    }
    let mut billing = Vec::new();
    if !failed.is_empty() && test_ci_billing_blocked_for_runs(ctx, repo_slug, sha, &all) {
        billing = failed.clone();
        failed.clear();
    }
    if private_wf.is_some()
        && private_ready
        && checks_complete
        && circle_state == CircleState::Failed
    {
        failed.push("CircleCI Windows".to_owned());
    }
    for d in gitleaks_defects {
        if !failed.contains(&d) {
            failed.push(d);
        }
    }
    if proven
        && expected
            .as_ref()
            .is_some_and(|e| proof_runs.len() != e.workflows.len())
    {
        proven = false;
    }
    let mut all_success = proven
        && !project.is_empty()
        && pending.is_empty()
        && failed.is_empty()
        && infra.is_empty()
        && billing.is_empty();
    if main_proven && private_wf.is_none() {
        let vis = get_ci_repository_visibility(ctx, repo_slug);
        if vis != "public" {
            all_success = false;
            workload_reason = if vis == "private" {
                "Private CI UNVERIFIED: enroll Sengi Linux and CircleCI Windows with Set-CiWorkloadReview.ps1."
                    .to_owned()
            } else {
                "CI UNVERIFIED: Confirm GitHub repository visibility before choosing a hosted route."
                    .to_owned()
            };
        }
    }
    parts.sort();
    let fingerprint = repo_identity_hash(&format!("{}|{check_fingerprint}", parts.join("\n")));
    let provenance = if all_success {
        let mut obj = json!({
            "schema": 1,
            "repository": repo_slug,
            "sha": sha,
            "outcome": "ci-green",
            "observedUtc": Utc::now().to_rfc3339(),
            "completedUtc": oldest.map(|t| t.to_rfc3339()).unwrap_or_default(),
            "workloadFingerprint": fingerprint,
            "sourceFingerprint": expected.as_ref().map(|e| e.source_fingerprint.as_str()).unwrap_or(""),
            "runs": proof_runs,
        });
        if let CircleState::Success(ct) = circle_state
            && circle_proven
            && let Some(m) = obj.as_object_mut()
        {
            m.insert(
                "circleCiCompletedUtc".to_owned(),
                Value::String(ct.to_rfc3339()),
            );
        }
        Some(obj)
    } else {
        None
    };

    Some(CiRunSnapshot {
        runs: project,
        auxiliary_runs: auxiliary,
        pending_runs: pending,
        approval_runs: approval,
        failed_runs: failed,
        infra_runs: infra,
        billing_runs: billing,
        fingerprint,
        all_success,
        provenance,
        checks_complete,
        commit_checks_safe,
        workload_reason,
        private_dual_proof: all_success && private_ready,
    })
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/ci_workload.rs"]
mod coverage_ci_workload;
