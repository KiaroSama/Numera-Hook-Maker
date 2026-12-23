//! Port of `hooks/Github-Baseline-Check/Github-Baseline-Check.ps1` and sibling helpers.

mod badges;
mod release_matrix;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_core::clock::Utc;
use nhm_core::git_meta::get_git_hub_repository;
use nhm_core::hash::short_hash;
use nhm_core::manual_workflow::{get_manual_workflow_state, get_workflow_top_triggers};
use nhm_core::paths::normalize_path;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use nhm_protocol::scope::{
    AdvisoryWalkOptions, get_advisory_project_files, get_hook_excluded_dirs,
};
use regex::Regex;
use serde_json::Value;

use crate::common::{hookmaker_state_dir, message_output, read_hook_env_for, silent_output};

use badges::{get_readme_badge_note, get_readme_badge_state};
use release_matrix::{SOURCE_EXTENSIONS, get_release_matrix_note, has_validation_command};

pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let raw_cwd = input.cwd.as_deref().unwrap_or("").trim();
    if raw_cwd.is_empty() || !Path::new(raw_cwd).is_dir() {
        return silent_output("SessionStart", client);
    }
    let cwd = normalize_path(raw_cwd);
    let session_id = input.session_id.as_deref().unwrap_or("");
    let event_name = input
        .hook_event_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("SessionStart");
    if matches!(event_name, "Stop" | "SubagentStop") {
        return silent_output(event_name, client);
    }
    if !is_git_work_tree(&cwd) {
        return silent_output(event_name, client);
    }

    let state_dir = hookmaker_state_dir();
    let mut badge_note = String::new();
    let badge_state = get_readme_badge_state(Path::new(&cwd));
    let badge_key = short_hash(&format!(
        "{session_id}|{}|{}|{}|{}|{}|{}|{}",
        badge_state.found,
        badge_state.readable,
        badge_state.count,
        badge_state.donate_badge,
        badge_state.donate_section,
        badge_state.centred,
        badge_state.format.join(",")
    ));
    if let Some(ref sd) = state_dir {
        let bp = sd.join(format!(
            "GithubBaselineCheck-badges-{}.txt",
            short_hash(&cwd.to_lowercase())
        ));
        let seen = fs::read_to_string(&bp).unwrap_or_default();
        if seen.trim() != badge_key {
            badge_note = get_readme_badge_note(&badge_state);
            let _ = fs::create_dir_all(sd);
            let _ = fs::write(&bp, &badge_key);
        }
    }

    let matrix_note = get_release_matrix_note(&cwd, state_dir.as_deref());
    if !matrix_note.is_empty() {
        if badge_note.trim().is_empty() {
            badge_note = matrix_note;
        } else {
            badge_note.push_str("\n\n");
            badge_note.push_str(&matrix_note);
        }
    }

    let manual_state = get_manual_workflow_state(&cwd);
    let self_hosted_lines: Vec<String> = manual_state
        .automatic_workflows
        .iter()
        .map(|w| {
            let triggers: Vec<&str> = w
                .triggers
                .iter()
                .map(String::as_str)
                .filter(|t| !matches!(*t, "workflow_dispatch" | "workflow_call"))
                .collect();
            format!(
                "- {}: automatic project/unknown trigger: {}",
                w.name,
                triggers.join(", ")
            )
        })
        .collect();
    if !self_hosted_lines.is_empty()
        && let Some(ref sd) = state_dir
    {
        let shp = sd.join(format!(
            "GithubBaselineCheck-selfhosted-{}.txt",
            short_hash(&cwd.to_lowercase())
        ));
        let shk = short_hash(&format!("{session_id}|{}", self_hosted_lines.join("|")));
        let seen = fs::read_to_string(&shp).unwrap_or_default();
        if seen.trim() != shk {
            let sh_note = format!(
                "MANUAL CI, all hosts; security-only UNKNOWN: source review.\n{}",
                self_hosted_lines.join("\n")
            );
            if badge_note.trim().is_empty() {
                badge_note = sh_note;
            } else {
                badge_note.push_str("\n\n");
                badge_note.push_str(&sh_note);
            }
            let _ = fs::create_dir_all(sd);
            let _ = fs::write(&shp, &shk);
        }
    }

    let exit_with_badge = |note: &str| -> HookOutput {
        if note.trim().is_empty() {
            silent_output(event_name, client)
        } else {
            message_output(
                event_name,
                HookResultKind::Context,
                "Github-Baseline-Check",
                note.to_owned(),
                client,
            )
        }
    };

    let Some(repo) = get_git_hub_repository(&cwd) else {
        return exit_with_badge(&badge_note);
    };
    let repo_slug = repo.repository;
    let security_key = format!("security-v104|{session_id}|{repo_slug}");
    if let Some(ref sd) = state_dir {
        let sp = sd.join(format!(
            "GithubBaselineCheck-security-{}.txt",
            short_hash(&cwd.to_lowercase())
        ));
        let seen = fs::read_to_string(&sp).unwrap_or_default();
        if seen != security_key {
            let msg = "SECURITY: global-github-automation-rules.md Sec12 FULL first: owner/visibility/plan. Public: dependabot[bot], github-advanced-security[bot] (CodeQL), socket-security[bot], semgrep-code-kiarosama, coderabbitai[bot], Gitleaks workflow. Private: dependabot[bot], socket-security[bot], Gitleaks workflow; hosted Semgrep only on Sec12's nine repos. vercel[bot] and cloudflare-workers-and-pages are deploy apps, not security coverage. Graph/alerts/malware/update PRs distinct. Latest run!=rate-limit/stale/skip. Dispose all bots; CodeRabbit uncovered head only; no duplicates/auto-merge. Free-first, financial consent, privacy. Info-only: no actions.";
            badge_note.push('\n');
            badge_note.push_str(msg);
            let _ = fs::create_dir_all(sd);
            let _ = fs::write(&sp, &security_key);
        }
    }

    let config = read_hook_env_for("Github-Baseline-Check");
    let cooldown_minutes: i64 = config
        .get("COOLDOWN_MINUTES")
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|&v| (0..=10080).contains(&v))
        .unwrap_or(240);

    let (ecosystems, source_count, discovery_complete, discovery_reasons) =
        inspect_structure(Path::new(&cwd));
    let wf_dir = Path::new(&cwd).join(".github").join("workflows");
    let wf_files = collect_workflow_files(&wf_dir);
    let dependabot_path = find_dependabot_path(Path::new(&cwd));

    let mut required: BTreeMap<String, bool> = BTreeMap::new();
    for key in ecosystems.keys() {
        required.insert(key.clone(), true);
    }
    if !wf_files.is_empty() {
        required.insert("github-actions|/".to_owned(), true);
    }

    let mut covered: HashSet<String> = HashSet::new();
    let mut dependabot_malformed = false;
    if let Some(ref dp) = dependabot_path
        && let Ok(text) = fs::read_to_string(dp)
    {
        parse_dependabot_coverage(&text, &mut covered, &mut dependabot_malformed);
    }

    let mut findings: Vec<String> = Vec::new();
    if !discovery_complete {
        findings.push(format!(
            "- Discovery PARTIAL: {}; unvisited ecosystems UNKNOWN.",
            discovery_reasons.join(", ")
        ));
    }
    let has_code = !ecosystems.is_empty() || source_count >= 3;

    let mut workflow_problems: Vec<String> = Vec::new();
    let mut has_unsafe_risk = false;
    if let (Ok(re_coe), Ok(re_co), Ok(re_head)) = (
        Regex::new(r#"(?im)^\s*continue-on-error:\s*["']?true["']?\s*$"#),
        Regex::new(r"actions/checkout"),
        Regex::new(r"(?i)(github\.event\.pull_request\.head|head\.sha)"),
    ) {
        let re_gl = Regex::new(r"(?i)\bgitleaks\b").ok();
        let re_gl_if = Regex::new(r"(?m)^ {4}if\s*:").ok();
        let re_gl_paths = Regex::new(
            r"(?ms)^ {2}push\s*:[^\n]*\n(?: {3,}[^\n]*\n|[ \t\r]*\n)*? {3,}paths(?:-ignore)?\s*:",
        )
        .ok();
        let re_actionlint = Regex::new(r"(?i)\bactionlint\b").ok();
        let re_zizmor = Regex::new(r"(?i)\bzizmor\b").ok();
        let mut has_gitleaks_workflow = false;
        let mut has_actionlint = false;
        let mut has_zizmor = false;
        for wf in &wf_files {
            let Ok(meta) = fs::metadata(wf) else {
                continue;
            };
            if meta.len() > 262_144 {
                continue;
            }
            let Ok(text) = fs::read_to_string(wf) else {
                continue;
            };
            let name = wf.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let has_validation = has_validation_command(&text);
            if re_coe.is_match(&text) && has_validation {
                workflow_problems.push(format!("{name} nonblocking: continue-on-error"));
            }
            let triggers = get_workflow_top_triggers(&text);
            if triggers.iter().any(|t| t == "pull_request_target")
                && re_co.is_match(&text)
                && re_head.is_match(&text)
            {
                workflow_problems.push(format!("{name} pull_request_target + untrusted checkout"));
                has_unsafe_risk = true;
            }
            let is_gl = name.to_ascii_lowercase().contains("gitleaks")
                || re_gl.as_ref().is_some_and(|r| r.is_match(&text));
            if is_gl {
                has_gitleaks_workflow = true;
            }
            if is_gl
                && (re_gl_if.as_ref().is_some_and(|r| r.is_match(&text))
                    || re_gl_paths.as_ref().is_some_and(|r| r.is_match(&text)))
            {
                workflow_problems.push(format!(
                    "{name} push-skip defect: Gitleaks secret scan (push) must run green, never skipped (remove push if:/paths:)"
                ));
            }
            if re_actionlint.as_ref().is_some_and(|r| r.is_match(&text)) {
                has_actionlint = true;
            }
            if re_zizmor.as_ref().is_some_and(|r| r.is_match(&text)) {
                has_zizmor = true;
            }
        }
        if !has_gitleaks_workflow && (has_code || !wf_files.is_empty()) {
            workflow_problems.push(
                "missing .github/workflows/gitleaks.yml: configure Gitleaks secret scan (push) to run green on every push (never skipped), and place it at README Badge #3"
                    .to_owned(),
            );
        }
        if !wf_files.is_empty() {
            let mut missing_linters = Vec::new();
            if !has_actionlint {
                missing_linters.push("actionlint");
            }
            if !has_zizmor {
                missing_linters.push("zizmor");
            }
            if !missing_linters.is_empty() {
                findings.push(format!(
                    "- Workflow linters missing ({}): add both actionlint and zizmor checks whenever .github/workflows/ exists.",
                    missing_linters.join(", ")
                ));
            }
        }
    }
    for p in manual_state.problems {
        workflow_problems.push(p);
    }
    if !manual_state.compliant && has_code {
        let mut detected: Vec<String> = ecosystems.keys().map(|k| k.replace('|', " at ")).collect();
        detected.sort();
        let detected_text = if detected.is_empty() {
            "source files only".to_owned()
        } else {
            detected.join(", ")
        };
        let prefix = if wf_files.is_empty() {
            "No CI workflow"
        } else {
            "Workflow files exist, but none provides blocking project validation"
        };
        findings.push(format!(
            "- {prefix}: {detected_text}. Need blocking workflow_dispatch/workflow_call lint/tests/types/build; least privilege."
        ));
    }
    for problem in workflow_problems {
        findings.push(format!("- Unsafe/non-blocking: {problem}."));
    }

    if dependabot_path.is_none() {
        if !required.is_empty() {
            let needed: Vec<String> = required.keys().map(|k| k.replace('|', " at ")).collect();
            findings.push(format!(
                "- No .github/dependabot.yml. Need: {}.",
                needed.join(", ")
            ));
        }
    } else {
        if dependabot_malformed {
            findings.push(
                "- dependabot.yml version:2/updates missing or bad; coverage UNKNOWN.".to_owned(),
            );
        }
        let missing: Vec<String> = required
            .keys()
            .filter(|k| !covered.contains(*k))
            .map(|k| k.replace('|', " at "))
            .collect();
        if !missing.is_empty() {
            findings.push(format!(
                "- dependabot.yml lacks: {}; preserve existing.",
                missing.join(", ")
            ));
        }
    }

    let metadata = if config.get("GITHUB_BASELINE_SKIP_GH").map(String::as_str) != Some("1") {
        get_github_repo_metadata(&repo_slug)
    } else {
        None
    };
    if let Some(about_gap) = metadata
        .as_ref()
        .and_then(|val| get_github_about_gap(&repo_slug, val))
    {
        findings.push(about_gap);
    }
    if badge_state.raw_coverage_endpoint
        && let Some(gap) = raw_coverage_endpoint_gap(metadata.as_ref())
    {
        findings.push(gap.to_owned());
    }

    if findings.is_empty() {
        return exit_with_badge(&badge_note);
    }

    let fp = short_hash(&findings.join("~"));
    if let Some(ref sd) = state_dir {
        let state_path = sd.join(format!(
            "GithubBaselineCheck-{}.txt",
            short_hash(&format!(
                "{}|{}",
                cwd.to_lowercase(),
                repo_slug.to_lowercase()
            ))
        ));
        if let Ok(raw) = fs::read_to_string(&state_path) {
            let mut lines = raw.lines();
            if let (Some(prev_fp), Some(prev_ts)) = (lines.next(), lines.next())
                && prev_fp.trim() == fp
                && let Ok(dt) = Utc::parse_from_rfc3339(prev_ts.trim())
                && (Utc::now() - dt).as_mins() < cooldown_minutes
            {
                return exit_with_badge(&badge_note);
            }
        }
        let _ = fs::create_dir_all(sd);
        let _ = fs::write(&state_path, format!("{fp}\n{}\n", Utc::now().to_rfc3339()));
    }

    let scope_note = if has_unsafe_risk {
        "Urgent: pull_request_target + untrusted checkout; fix confirmed scope only."
    } else {
        "Owned dev/closure: standing scope; info-only: no actions."
    };
    let mut message = format!(
        "GITHUB BASELINE CHECK ({repo_slug}): gaps:\n{}\n{scope_note} BEFORE repair: global-github-automation-rules.md FULL; preserve existing.",
        findings.join("\n")
    );
    if !badge_note.trim().is_empty() {
        message.push_str("\n\n");
        message.push_str(&badge_note);
    }
    message_output(
        event_name,
        HookResultKind::Context,
        "Github-Baseline-Check",
        message,
        client,
    )
}

fn is_git_work_tree(cwd: &str) -> bool {
    crate::common::run_git_bytes_bounded(
        Path::new(cwd),
        &["rev-parse", "--is-inside-work-tree"],
        10,
    )
    .is_some_and(|(code, out)| code == 0 && String::from_utf8_lossy(&out).trim() == "true")
}

fn inspect_structure(root: &Path) -> (HashMap<String, String>, usize, bool, Vec<String>) {
    let manifest_map: HashMap<&str, &str> = HashMap::from([
        ("package.json", "npm"),
        ("requirements.txt", "pip"),
        ("Pipfile", "pip"),
        ("go.mod", "gomod"),
        ("Cargo.toml", "cargo"),
        ("composer.json", "composer"),
        ("Gemfile", "bundler"),
        ("Dockerfile", "docker"),
        ("pom.xml", "maven"),
        ("build.gradle", "gradle"),
        ("build.gradle.kts", "gradle"),
        ("packages.config", "nuget"),
    ]);
    let excluded = get_hook_excluded_dirs(&["logs", ".cross-project-sync", ".github"]);
    let excluded_refs: Vec<&str> = excluded.iter().map(String::as_str).collect();
    let discovery =
        get_advisory_project_files(root, &excluded_refs, AdvisoryWalkOptions::default());
    let root_norm = normalize_path(&root.to_string_lossy());
    let mut ecosystems = HashMap::new();
    let mut source_count = 0usize;
    for file in discovery.files {
        let file_name = file.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let dir_str = normalize_path(
            &file
                .parent()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
        );
        let rel_raw = dir_str
            .strip_prefix(&root_norm)
            .unwrap_or("")
            .trim_start_matches(['\\', '/'])
            .replace('\\', "/");
        let rel_dir = if rel_raw.is_empty() {
            "/".to_owned()
        } else {
            format!("/{rel_raw}")
        };
        if file_name == "pyproject.toml" {
            let py_eco = if file.parent().is_some_and(|p| p.join("uv.lock").is_file()) {
                "uv"
            } else {
                "pip"
            };
            ecosystems.insert(format!("{py_eco}|{rel_dir}"), file_name.to_owned());
        } else if let Some(eco) = manifest_map.get(file_name) {
            ecosystems.insert(format!("{eco}|{rel_dir}"), file_name.to_owned());
        } else if file
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| {
                matches!(
                    format!(".{}", ext.to_ascii_lowercase()).as_str(),
                    ".csproj" | ".fsproj" | ".vbproj" | ".sln"
                )
            })
        {
            ecosystems.insert(format!("nuget|{rel_dir}"), file_name.to_owned());
        } else if file
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|ext| {
                SOURCE_EXTENSIONS.contains(&format!(".{}", ext.to_ascii_lowercase()).as_str())
            })
        {
            source_count += 1;
        }
    }
    (
        ecosystems,
        source_count,
        discovery.complete,
        discovery.reasons,
    )
}

pub(super) fn collect_workflow_files(dir: &Path) -> Vec<std::path::PathBuf> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Vec::new();
    };
    rd.filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|ext| matches!(ext, "yml" | "yaml"))
        })
        .collect()
}

fn find_dependabot_path(root: &Path) -> Option<std::path::PathBuf> {
    let a = root.join(".github").join("dependabot.yml");
    if a.is_file() {
        return Some(a);
    }
    let b = root.join(".github").join("dependabot.yaml");
    if b.is_file() {
        return Some(b);
    }
    None
}

fn parse_dependabot_coverage(text: &str, covered: &mut HashSet<String>, malformed: &mut bool) {
    let ok_ver =
        Regex::new(r#"(?m)^\s*version:\s*["']?2["']?\s*(?:#.*)?$"#).is_ok_and(|r| r.is_match(text));
    let ok_upd = Regex::new(r"(?m)^\s*updates:\s*(?:#.*)?$").is_ok_and(|r| r.is_match(text));
    if !ok_ver || !ok_upd {
        *malformed = true;
    }
    let Ok(re_split) = Regex::new(r"(?m)^\s*-\s+package-ecosystem:") else {
        return;
    };
    let Ok(re_eco) = Regex::new(r#"^\s*["']?([a-z-]+)"#) else {
        return;
    };
    let Ok(re_dir) = Regex::new(r#"(?m)^\s*directory:\s*["']?([^"'#\r\n]+)"#) else {
        return;
    };
    let Ok(re_dirs_inline) = Regex::new(r"(?m)^\s*directories:\s*\[([^\]]*)\]") else {
        return;
    };
    let Ok(re_dirs_hdr) = Regex::new(r"^(\s*)directories:\s*(?:#.*)?$") else {
        return;
    };

    for block in re_split.split(text).skip(1) {
        let eco = re_eco
            .captures(block)
            .and_then(|c| c.get(1))
            .map(|m| m.as_str())
            .unwrap_or("");
        let mut dirs: Vec<String> = Vec::new();
        if let Some(d) = re_dir.captures(block).and_then(|c| c.get(1)) {
            dirs.push(d.as_str().trim().to_owned());
        }
        if let Some(inl) = re_dirs_inline.captures(block).and_then(|c| c.get(1)) {
            for item in inl.as_str().split(',') {
                let d = item.trim().trim_matches(['"', '\'']);
                if !d.is_empty() {
                    dirs.push(d.to_owned());
                }
            }
        }
        let mut list_indent: Option<usize> = None;
        for line in block.lines() {
            if let Some(hdr_ind) = list_indent {
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.starts_with('#') {
                    continue;
                }
                let ind = line.bytes().take_while(|&b| b == b' ').count();
                if ind < hdr_ind || !trimmed.starts_with('-') {
                    list_indent = None;
                } else {
                    let val = trimmed[1..]
                        .split('#')
                        .next()
                        .unwrap_or("")
                        .trim()
                        .trim_matches(['"', '\'']);
                    if !val.is_empty() {
                        dirs.push(val.to_owned());
                    }
                    continue;
                }
            }
            if let Some(caps) = re_dirs_hdr.captures(line) {
                list_indent = Some(caps.get(1).map_or(0, |m| m.as_str().len()));
            }
        }
        if dirs.is_empty() {
            dirs.push("/".to_owned());
        }
        if !eco.is_empty() && !*malformed {
            for d in dirs {
                let norm = if d == "/" {
                    "/".to_owned()
                } else {
                    format!("/{}", d.trim_matches('/'))
                };
                covered.insert(format!("{eco}|{norm}"));
            }
        }
    }
}

fn get_github_repo_metadata(repository: &str) -> Option<Value> {
    if std::env::var("GITHUB_BASELINE_SKIP_GH").ok().as_deref() == Some("1") {
        return None;
    }
    let Ok(re_repo) = Regex::new(r"^[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+$") else {
        return None;
    };
    if !re_repo.is_match(repository) {
        return None;
    }
    let mut cmd = Command::new("gh");
    cmd.args([
        "repo",
        "view",
        repository,
        "--json",
        "description,homepageUrl,isPrivate",
    ])
    .env("GH_HOST", "github.com");
    let (code, stdout) = crate::common::run_cmd_bytes_bounded(cmd, 15, 1024 * 1024)?;
    if code != 0 {
        return None;
    }
    serde_json::from_slice(&stdout).ok()
}

fn raw_coverage_endpoint_gap(metadata: Option<&Value>) -> Option<&'static str> {
    match metadata
        .and_then(|val| val.get("isPrivate"))
        .and_then(Value::as_bool)
    {
        Some(false) => None,
        Some(true) => Some(
            "- Badge #2 private repository uses a raw.githubusercontent.com Shields endpoint, which can render invalid/inaccessible. Use public GitHub Pages or CI-updated assets/badges/coverage.svg.",
        ),
        None => Some(
            "- Badge #2 raw.githubusercontent.com Shields endpoint: repository visibility is unknown. If private, use public GitHub Pages or CI-updated assets/badges/coverage.svg.",
        ),
    }
}

fn get_github_about_gap(repository: &str, val: &Value) -> Option<String> {
    let desc = val.get("description")?.as_str().unwrap_or("");
    let home = val.get("homepageUrl")?.as_str().unwrap_or("");
    let expected = format!("https://github.com/{repository}");
    let mut gaps = Vec::new();
    if desc.trim().is_empty() {
        gaps.push("empty description");
    }
    if !home.eq_ignore_ascii_case(&expected) {
        gaps.push("Website must match the repo URL");
    }
    if gaps.is_empty() {
        None
    } else {
        Some(format!(
            "- GitHub About: {}. Run: gh repo edit {repository} --description \"<text>\" --homepage \"{expected}\"",
            gaps.join("; ")
        ))
    }
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/github_baseline.rs"]
mod coverage_github_baseline;
