//! Helpers for `git_sync_check`: commit identity, branch disposition, workflow reminders.

use std::process::Command;

use nhm_protocol::client::HookInput;
use regex::Regex;
use serde_json::Value;

const PUBLIC_COMMIT_EMAIL: &str = "Kiaro.Sama.Dev@gmail.com";
const IDENTITY_SCAN_MAX_COMMITS: usize = 5000;
const DISPOSITION_MAX_BRANCHES: usize = 40;

pub struct CommitIdentityReport {
    pub effective_ok: bool,
    pub log_ok: bool,
    pub scanned: usize,
    pub truncated: bool,
    pub other_commits: usize,
    pub other_tags: usize,
}

pub struct BranchDisposition {
    pub base: String,
    pub merged: Vec<String>,
    pub unique: Vec<String>,
    pub partial: Vec<String>,
    pub capped: bool,
}

pub fn git_cmd(repo_path: &str, args: &[&str]) -> (bool, i32, Vec<String>) {
    let Ok(out) = Command::new("git")
        .arg("-C")
        .arg(repo_path)
        .args(args)
        .output()
    else {
        return (false, 1, Vec::new());
    };
    let lines = String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(str::to_owned)
        .collect();
    (out.status.success(), out.status.code().unwrap_or(1), lines)
}

fn test_system_commit_email(email: &str) -> bool {
    let trimmed = email.trim().to_ascii_lowercase();
    trimmed.is_empty() || trimmed.contains("[bot]") || trimmed.starts_with("noreply@")
}

fn measure_commit_identity_lines(lines: &[String]) -> usize {
    let Ok(re_angle) = Regex::new(r"<([^<>\s]+@[^<>\s]+)>") else {
        return 0;
    };
    let Ok(re_plain) = Regex::new(r"^[^\s<>]+@[^\s<>]+$") else {
        return 0;
    };
    let mut other = 0usize;
    for line in lines {
        if line.trim().is_empty() {
            continue;
        }
        let mut line_has_other = false;
        for field in line.split('\t') {
            let f = field.trim();
            if f.is_empty() {
                continue;
            }
            let (email, bot_prefix) = if let Some(cap) = re_angle.captures(f)
                && let Some(m) = cap.get(0)
                && let Some(em) = cap.get(1)
            {
                (em.as_str(), f[..m.start()].contains("[bot]"))
            } else if re_plain.is_match(f) {
                (f, false)
            } else {
                continue;
            };
            if bot_prefix
                || email.eq_ignore_ascii_case(PUBLIC_COMMIT_EMAIL)
                || test_system_commit_email(email)
            {
                continue;
            }
            line_has_other = true;
        }
        if line_has_other {
            other += 1;
        }
    }
    other
}

pub fn get_commit_identity_report(repo_path: &str, range: &str) -> CommitIdentityReport {
    let (eff_ok, _, eff_out) = git_cmd(repo_path, &["config", "--get", "user.email"]);
    let effective_ok = eff_ok
        && eff_out
            .first()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case(PUBLIC_COMMIT_EMAIL));

    let limit_str = IDENTITY_SCAN_MAX_COMMITS.to_string();
    let format_arg = "--format=%ae%x09%ce%x09%(trailers:key=Co-authored-by,key=Signed-off-by,valueonly,separator=%x09)";
    let target = if range.is_empty() { "--all" } else { range };
    let (log_ok, _, log_out) = git_cmd(repo_path, &["log", "-n", &limit_str, format_arg, target]);
    let non_empty: Vec<String> = log_out
        .into_iter()
        .filter(|l| !l.trim().is_empty())
        .collect();
    let scanned = if log_ok { non_empty.len() } else { 0 };
    let other_commits = if log_ok {
        measure_commit_identity_lines(&non_empty)
    } else {
        0
    };
    let mut other_tags = 0usize;
    if range.is_empty() {
        let (tok, _, tout) = git_cmd(
            repo_path,
            &["for-each-ref", "refs/tags", "--format=%(taggeremail)"],
        );
        if tok {
            other_tags = measure_commit_identity_lines(&tout);
        }
    }
    CommitIdentityReport {
        effective_ok,
        log_ok,
        scanned,
        truncated: scanned >= IDENTITY_SCAN_MAX_COMMITS,
        other_commits,
        other_tags,
    }
}

pub fn get_commit_identity_reminder(report: &CommitIdentityReport, scope: &str) -> String {
    let what = if scope == "history" {
        "repository commits/tags, old+new"
    } else {
        "session commits"
    };
    let mut lines = vec![format!(
        "COMMIT IDENTITY: {what}: owner fields ONLY {PUBLIC_COMMIT_EMAIL}. BEFORE create/repair: global-repository-rules.md Git and identity FULL."
    )];
    if !report.log_ok {
        lines.push("- Log unreadable; count UNKNOWN.".to_owned());
    } else {
        let sc = if report.truncated {
            format!("in newest {} commits (capped)", report.scanned)
        } else {
            format!("across {} commit(s)", report.scanned)
        };
        lines.push(format!(
            "- {} commit(s) {sc} other addresses (excl. bots/noreply@); hidden. Fix locally.",
            report.other_commits
        ));
        if report.other_tags > 0 {
            lines.push(format!(
                "- {} tag(s) have another tagger.",
                report.other_tags
            ));
        }
    }
    if !report.effective_ok {
        lines.push(format!(
            "- Nonpublic user.email; before commit: git config --local user.email {PUBLIC_COMMIT_EMAIL}"
        ));
    }
    lines.push("- user.email/.mailmap NEVER repair history.".to_owned());
    lines.join("\n")
}

pub fn get_git_workflow_reminder(input: &HookInput) -> String {
    let cmd = input
        .tool_input
        .as_ref()
        .and_then(|v| v.get("command"))
        .and_then(Value::as_str)
        .unwrap_or("");
    let kind = classify_git_workflow_command(cmd);
    if kind == "branch" {
        return "Git-Sync-Check: advisory default branch; side branch/worktree/PR needs user request or reported forcing reason; one task branch/PR. Rule: global-repository-rules.md.".to_owned();
    }
    if kind == "push" {
        let cwd = input.cwd.as_deref().unwrap_or("").trim();
        let scan_note = "Pre-push scan (V109): run BOTH Snyk (snyk_code_scan/snyk_sca_scan/snyk_secret_scan) AND Semgrep (semgrep_scan) on the current diff/commit and fix EVERY valid finding before push (respect disabled-MCP policy; never stage scan artifacts).";
        if cwd.is_empty() {
            return format!("Git-Sync-Check: {scan_note}");
        }
        let (ok, _, out) = git_cmd(cwd, &["status", "--porcelain", "--untracked-files=no"]);
        let count = out.into_iter().filter(|l| !l.trim().is_empty()).count();
        if !ok || count == 0 {
            return format!("Git-Sync-Check: {scan_note}");
        }
        return format!(
            "Git-Sync-Check: task has {count} uncommitted change(s). Pushes ONCE; manual workflow_dispatch exact-SHA batch. {scan_note} Rule: global-repository-rules.md."
        );
    }
    String::new()
}

fn classify_git_workflow_command(cmd: &str) -> &'static str {
    if cmd.trim().is_empty() || cmd.len() > 8192 {
        return "";
    }
    let Ok(re_split) = Regex::new(r"&&|\|\||;|\r?\n|\|") else {
        return "";
    };
    let Ok(re_gh) = Regex::new(r"^gh\s+pr\s+create\b") else {
        return "";
    };
    let Ok(re_git) = Regex::new(r#"^git(?:\s+-C\s+("[^"]*"|'[^']*'|\S+))?\s+(.*)$"#) else {
        return "";
    };
    let Ok(re_co) =
        Regex::new(r"^(?:checkout\s+-[bB]|switch\s+(?:-[cC]|--create|--force-create))\b")
    else {
        return "";
    };
    let Ok(re_wt) = Regex::new(r"^worktree\s+add\b") else {
        return "";
    };
    let Ok(re_br) = Regex::new(r"^branch\s+([^\s-]+[^\s]*)\s*(?:\S+\s*)?$") else {
        return "";
    };
    let Ok(re_push) = Regex::new(r"^push\b") else {
        return "";
    };
    for part in re_split.split(cmd) {
        let t = part.trim();
        if re_gh.is_match(t) {
            return "branch";
        }
        let Some(cap) = re_git.captures(t) else {
            continue;
        };
        let rest = cap.get(2).map(|m| m.as_str()).unwrap_or("");
        if re_co.is_match(rest) || re_wt.is_match(rest) || re_br.is_match(rest) {
            return "branch";
        }
        if re_push.is_match(rest) {
            return "push";
        }
    }
    ""
}

pub fn get_branch_disposition(
    repo_path: &str,
    fallback: &str,
    fetch_ok: bool,
) -> BranchDisposition {
    let mut partial = Vec::new();
    let base = resolve_disposition_base(repo_path, fallback);
    if base.is_empty() {
        partial.push("base UNKNOWN: no origin/HEAD/session branch/main/master".to_owned());
        return BranchDisposition {
            base: String::new(),
            merged: Vec::new(),
            unique: Vec::new(),
            partial,
            capped: false,
        };
    }
    let (rok, _, rout) = git_cmd(repo_path, &["remote"]);
    if !rok || rout.iter().all(|l| l.trim().is_empty()) {
        partial.push("no remote; local branches only".to_owned());
    } else if !fetch_ok {
        partial.push("fetch failed; remote refs from last successful fetch".to_owned());
    }
    let (hok, _, _) = git_cmd(repo_path, &["symbolic-ref", "--quiet", "HEAD"]);
    if !hok {
        partial.push("HEAD is detached".to_owned());
    }
    let base_short = base.strip_prefix("origin/").unwrap_or(&base);
    let keep = |raw: &str| -> Option<String> {
        let n = raw.trim();
        if n.is_empty()
            || n.ends_with("/HEAD")
            || n == "HEAD"
            || n == base
            || n == base_short
            || n == format!("origin/{base_short}")
        {
            None
        } else {
            Some(n.to_owned())
        }
    };
    let merged_arg = format!("--merged={base}");
    let unique_arg = format!("--no-merged={base}");
    let (mok, _, mout) = git_cmd(
        repo_path,
        &[
            "for-each-ref",
            &merged_arg,
            "--format=%(refname:short)",
            "refs/heads",
            "refs/remotes",
        ],
    );
    let (uok, _, uout) = git_cmd(
        repo_path,
        &[
            "for-each-ref",
            &unique_arg,
            "--format=%(refname:short)",
            "refs/heads",
            "refs/remotes",
        ],
    );
    if !mok || !uok {
        partial.push(format!("the branch listing against {base} failed"));
    }
    let merged_names: Vec<String> = mout.iter().filter_map(|s| keep(s)).collect();
    let unique_names: Vec<String> = uout.iter().filter_map(|s| keep(s)).collect();
    let capped = merged_names.len() + unique_names.len() > DISPOSITION_MAX_BRANCHES;
    BranchDisposition {
        base,
        merged: merged_names
            .into_iter()
            .take(DISPOSITION_MAX_BRANCHES)
            .collect(),
        unique: unique_names
            .into_iter()
            .take(DISPOSITION_MAX_BRANCHES)
            .collect(),
        partial,
        capped,
    }
}

fn resolve_disposition_base(repo_path: &str, fallback: &str) -> String {
    let (ok, _, out) = git_cmd(
        repo_path,
        &[
            "symbolic-ref",
            "--quiet",
            "--short",
            "refs/remotes/origin/HEAD",
        ],
    );
    if ok
        && let Some(first) = out.first()
        && !first.trim().is_empty()
    {
        return first.trim().to_owned();
    }
    if !fallback.is_empty() {
        return fallback.to_owned();
    }
    for cand in ["main", "master"] {
        let ref_name = format!("refs/heads/{cand}");
        let (pok, _, _) = git_cmd(repo_path, &["rev-parse", "--verify", "--quiet", &ref_name]);
        if pok {
            return cand.to_owned();
        }
    }
    String::new()
}

pub fn format_branch_disposition_instruction(disp: &BranchDisposition) -> String {
    let mut lines = vec![
        "Branches: ONLY proven carried/worthless -> merge/delete or close/delete; else survivor+reason. Preserve unique/protected/unknown/others' work; unverifiable -> report, NEVER delete.".to_owned(),
    ];
    if !disp.base.is_empty() {
        if !disp.merged.is_empty() {
            lines.push(format!(
                "- merged into {} (confirm before delete): {}",
                disp.base,
                disp.merged.join(", ")
            ));
        }
        if !disp.unique.is_empty() {
            lines.push(format!(
                "- commits absent from {} (merge/survivor reason):{}",
                disp.base,
                disp.unique.join(", ")
            ));
        }
        if disp.merged.is_empty() && disp.unique.is_empty() {
            lines.push(format!("- no branch besides {}.", disp.base));
        }
        if disp.capped {
            lines.push(format!(
                "- capped at {DISPOSITION_MAX_BRANCHES}/kind; more exist."
            ));
        }
    }
    for p in &disp.partial {
        lines.push(format!("- partial coverage: {p}."));
    }
    lines.join("\n")
}

pub fn get_open_pull_request_line(repo_path: &str) -> String {
    let Ok(out) = Command::new("gh")
        .current_dir(repo_path)
        .args([
            "pr",
            "list",
            "--state",
            "open",
            "--limit",
            "20",
            "--json",
            "number,headRefName",
        ])
        .output()
    else {
        return "Open PRs: UNCHECKED (gh missing).".to_owned();
    };
    if !out.status.success() {
        return "Open PRs: UNCHECKED (gh failed).".to_owned();
    }
    let Ok(prs) = serde_json::from_slice::<Vec<Value>>(&out.stdout) else {
        return "Open PRs: UNCHECKED (unreadable).".to_owned();
    };
    if prs.is_empty() {
        return "Open PRs: none.".to_owned();
    }
    let names: Vec<String> = prs
        .iter()
        .map(|pr| {
            let num = pr.get("number").and_then(Value::as_i64).unwrap_or(0);
            let branch = pr.get("headRefName").and_then(Value::as_str).unwrap_or("");
            format!("#{num} ({branch})")
        })
        .collect();
    format!(
        "Open PRs: {} - merge/close or report survivor+reason.",
        names.join(", ")
    )
}
