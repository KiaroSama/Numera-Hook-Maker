use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use nhm_protocol::ci_provenance::{read_ci_carryover, read_ci_provenance};
use regex::Regex;
use serde_json::Value;

use super::api::{CiRuntimeCtx, json_str, match_github_url_slug, repo_identity_hash};
use super::closure::{ClosureCheck, get_docs_protected_projection, test_ci_reviewed_closure};
use super::workload::get_ci_run_snapshot;

static RE_DOT_SEG: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"(^|/)\.\.?(/|$)").ok());
static RE_DOC_TEST_DIR: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(^|/)(tests?|fixtures?|examples?|samples?|testdata)(/|$)").ok());
static RE_DOC_LEAF_TXT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^(readme|changelog|changes|history|notice|authors|contributing)([._-].*)?\.txt$")
        .ok()
});
static RE_SKIP_TRAILER: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?im)^skip-checks:\s*true\s*$").ok());
static RE_DOCS_CFG: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(^|/)(mkdocs\.ya?ml|conf\.py|docusaurus\.config\.[^/]+|book\.toml|\.readthedocs\.ya?ml)$",
    )
    .ok()
});
static RE_DOCS_SEMANTIC: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)(doctest|markdown[-_ ]?doctest|remark-extract|mdx|markdown-loader|md-loader|embed.*\.md|include_str!.*\.md|sphinx|mkdocs|docusaurus|mdbook|long_description|readme\s*=)").ok()
});
static RE_PROSE_MD: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"```|~~~|(?i)(include|doctest|mdx|<script)").ok());
static RE_CARGO_NAME: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"^"[A-Za-z0-9_-]+"$"#).ok());
static RE_CARGO_VER: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"^"[0-9]+\.[0-9]+\.[0-9]+(?:[-+][A-Za-z0-9.+-]+)?\"$"#).ok());
static RE_CARGO_SHA: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"^"[a-f0-9]{64}"$"#).ok());
static RE_CARGO_QUOTED_LINE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"^"[^"\\\x00-\x1f]*",?$"#).ok());
static RE_CARGO_INLINE_ARR: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r#"^\[\s*(?:"[^"\\\x00-\x1f]*"\s*,\s*)*(?:"[^"\\\x00-\x1f]*"\s*)?\]$"#).ok()
});
static RE_CARGO_KV: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^(name|version|source|checksum|replace|dependencies) = (.+)$").ok()
});

const DOCS_READER_PATTERN: &str = r"readFile|read_text|read_bytes|ReadAllText|Get-Content|open[[:space:]]*\(|fopen|ifstream|File\.read|File\.Read|rglob[[:space:]]*\(|glob[[:space:]]*\(|include_str!|include_bytes!|read_dir|walkdir|os\.walk|readdir|ls-files|ls-tree|doctest|remark-extract|mdx|markdown-loader|md-loader|long_description|readme[[:space:]]*=|sphinx|mkdocs|docusaurus|mdbook|markdown|docs[/\\]|['\x22]docs['\x22]";

pub fn test_commit_has_skip_marker(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    const MARKERS: &[&str] = &[
        "[skip ci]",
        "[ci skip]",
        "[no ci]",
        "[skip actions]",
        "[actions skip]",
    ];
    MARKERS.iter().any(|m| lower.contains(m))
        || RE_SKIP_TRAILER
            .as_ref()
            .is_some_and(|re| re.is_match(message))
}

pub fn test_documentation_only_path(path: &str) -> bool {
    let p = path.replace('\\', "/").to_lowercase();
    if p.starts_with(".github/")
        || RE_DOC_TEST_DIR.as_ref().is_some_and(|re| re.is_match(&p))
        || p.contains(".example.")
    {
        return false;
    }
    if p.ends_with(".md") {
        return true;
    }
    if !p.ends_with(".txt") {
        return false;
    }
    let leaf = p.rsplit('/').next().unwrap_or(&p);
    p.starts_with("docs/") || RE_DOC_LEAF_TXT.as_ref().is_some_and(|re| re.is_match(leaf))
}

pub fn get_verified_green_base(state_path: &Path) -> String {
    let Ok(raw) = fs::read_to_string(state_path) else {
        return String::new();
    };
    let lines: Vec<String> = raw.lines().map(str::to_owned).collect();
    if let Some(carry) = read_ci_carryover(&lines, "", "", false) {
        return carry.parent;
    }
    if lines.len() == 5
        && let Ok(cand) = serde_json::from_str::<Value>(&lines[4])
        && read_ci_provenance(&lines, &json_str(cand.get("repository")), &lines[0], None).is_some()
    {
        return lines[0].clone();
    }
    String::new()
}

pub fn test_docs_cargo_lock_data(path: &str, lines: &[String]) -> bool {
    if Path::new(path).file_name().and_then(|s| s.to_str()) != Some("Cargo.lock") {
        return false;
    }
    let mut version = false;
    let mut package = false;
    let mut array = false;
    let mut array_last = false;
    let mut count = 0usize;
    let mut fields: HashSet<String> = HashSet::new();

    for raw in lines {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if array {
            if line == "]" {
                array = false;
                continue;
            }
            if array_last
                || !RE_CARGO_QUOTED_LINE
                    .as_ref()
                    .is_some_and(|re| re.is_match(line))
            {
                return false;
            }
            array_last = !line.ends_with(',');
            continue;
        }
        if line == "[[package]]" {
            if !version || (package && (!fields.contains("name") || !fields.contains("version"))) {
                return false;
            }
            package = true;
            count += 1;
            fields.clear();
            continue;
        }
        if !package {
            if version || (line != "version = 3" && line != "version = 4") {
                return false;
            }
            version = true;
            continue;
        }
        let Some(caps) = RE_CARGO_KV.as_ref().and_then(|re| re.captures(line)) else {
            return false;
        };
        let key = caps[1].to_owned();
        let value = &caps[2];
        if !fields.insert(key.clone()) {
            return false;
        }
        if key == "dependencies" {
            if value == "[" {
                array = true;
                array_last = false;
                continue;
            }
            if !RE_CARGO_INLINE_ARR
                .as_ref()
                .is_some_and(|re| re.is_match(value))
            {
                return false;
            }
        } else {
            let quoted_ok = value.starts_with('"')
                && value.ends_with('"')
                && value.len() >= 2
                && !value[1..value.len() - 1]
                    .chars()
                    .any(|c| c == '"' || c == '\\' || (c as u32) < 32);
            if !quoted_ok {
                return false;
            }
            match key.as_str() {
                "name" if !RE_CARGO_NAME.as_ref().is_some_and(|re| re.is_match(value)) => {
                    return false;
                }
                "version" if !RE_CARGO_VER.as_ref().is_some_and(|re| re.is_match(value)) => {
                    return false;
                }
                "checksum" if !RE_CARGO_SHA.as_ref().is_some_and(|re| re.is_match(value)) => {
                    return false;
                }
                _ => {}
            }
        }
    }
    version && count > 0 && !array && fields.contains("name") && fields.contains("version")
}

pub fn get_ci_carryover_destination(
    ctx: &mut CiRuntimeCtx,
    project_root: &str,
    repo_slug: &str,
    sha: &str,
    branch: &str,
) -> String {
    let ref_name = format!("refs/heads/{branch}");
    let (ok, code, rows) = ctx.run_git(
        project_root,
        &[
            "for-each-ref",
            "--format=%(refname:short)|%(upstream:remotename)|%(upstream:remoteref)|%(upstream:short)|%(objectname)",
            &ref_name,
        ],
    );
    if !ok || code != 0 || rows.len() != 1 {
        return String::new();
    }
    let parts: Vec<&str> = rows[0].split('|').collect();
    if parts.len() != 5 || parts[0] != branch || parts[4] != sha {
        return String::new();
    }
    let Some(destination) = parts[2].strip_prefix("refs/heads/") else {
        return String::new();
    };
    if destination != branch || parts[3] != format!("{}/{destination}", parts[1]) {
        return String::new();
    }
    let (uok, ucode, ulines) = ctx.run_git(project_root, &["remote", "get-url", parts[1]]);
    if !uok || ucode != 0 || !match_github_url_slug(&ulines.join(""), repo_slug) {
        return String::new();
    }
    destination.to_owned()
}

pub fn test_no_required_status_checks(
    ctx: &mut CiRuntimeCtx,
    repo_slug: &str,
    branch: &str,
) -> bool {
    let branch_ep = format!("repos/{repo_slug}/branches/{branch}");
    let rules_ep = format!("repos/{repo_slug}/rules/branches/{branch}?per_page=100");
    let Some(bdoc) = ctx.read_gh_api(&branch_ep) else {
        return false;
    };
    if json_str(bdoc.get("name")) != branch {
        return false;
    }
    let Some(protected) = bdoc.get("protected").and_then(Value::as_bool) else {
        return false;
    };
    if protected {
        let Some(checks) = bdoc
            .get("protection")
            .and_then(|p| p.get("required_status_checks"))
        else {
            return false;
        };
        if !checks.is_null() {
            if checks.get("contexts").is_none() || checks.get("enforcement_level").is_none() {
                return false;
            }
            let level = json_str(checks.get("enforcement_level"));
            let ctx_cnt = checks
                .get("contexts")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter(|v| !v.is_null()).count())
                .unwrap_or(0);
            let chk_cnt = checks
                .get("checks")
                .and_then(Value::as_array)
                .map(|a| a.iter().filter(|v| !v.is_null()).count())
                .unwrap_or(0);
            if ctx_cnt > 0 || chk_cnt > 0 || level != "off" {
                return false;
            }
        }
    }
    let Some(rules_val) = ctx.read_gh_api(&rules_ep) else {
        return false;
    };
    let Some(rules) = rules_val.as_array() else {
        return false;
    };
    if rules.len() >= 100 {
        return false;
    }
    for rule in rules {
        let rtype = json_str(rule.get("type"));
        if rtype.is_empty() || matches!(rtype.as_str(), "required_status_checks" | "workflows") {
            return false;
        }
    }
    true
}

pub fn get_docs_only_carryover(
    ctx: &mut CiRuntimeCtx,
    project_root: &str,
    sha: &str,
    branch: &str,
    repo_slug: &str,
    state_path: &Path,
    runtime_policy_path: &Path,
) -> (Option<(String, Vec<String>, String)>, String) {
    let dest = get_ci_carryover_destination(ctx, project_root, repo_slug, sha, branch);
    if dest.is_empty() {
        return (None, "UNKNOWN upstream protection identity".to_owned());
    }
    let (mok, mcode, msg_lines) = ctx.run_git(project_root, &["log", "-1", "--format=%B", sha]);
    if !mok || mcode != 0 {
        return (None, "UNKNOWN final message".to_owned());
    }
    if !test_commit_has_skip_marker(&msg_lines.join("\n")) {
        return (None, String::new());
    }
    let default_reason = "UNKNOWN skipped prose ancestry".to_owned();
    let (cok, ccode, chain) = ctx.run_git(
        project_root,
        &["rev-list", "--first-parent", "--max-count=9", sha],
    );
    if !cok || ccode != 0 || chain.len() < 2 || chain[0] != sha {
        return (None, default_reason);
    }
    let cached = get_verified_green_base(state_path);
    let Some(final_snap) = get_ci_run_snapshot(
        ctx,
        repo_slug,
        sha,
        project_root,
        branch,
        branch,
        runtime_policy_path,
    ) else {
        return (None, default_reason);
    };
    if !final_snap.checks_complete
        || !final_snap.commit_checks_safe
        || !final_snap.pending_runs.is_empty()
        || !final_snap.failed_runs.is_empty()
        || !final_snap.infra_runs.is_empty()
        || !final_snap.billing_runs.is_empty()
    {
        return (None, default_reason);
    }

    let mut files = HashSet::new();
    let mut candidates = Vec::new();
    for i in 0..(chain.len() - 1) {
        let (pok, pcode, p_lines) = ctx.run_git(
            project_root,
            &["rev-list", "--parents", "-n", "1", &chain[i]],
        );
        let parents: Vec<&str> = p_lines
            .first()
            .map(|s| s.split(' ').collect())
            .unwrap_or_default();
        if !pok || pcode != 0 || parents.len() != 2 || parents[1] != chain[i + 1] {
            break;
        }
        let (dok, dcode, delta) = ctx.run_git(
            project_root,
            &[
                "diff",
                "--name-only",
                "--no-renames",
                &chain[i + 1],
                &chain[i],
            ],
        );
        if !dok
            || dcode != 0
            || delta.is_empty()
            || delta.iter().any(|p| !test_documentation_only_path(p))
        {
            break;
        }
        files.extend(delta);
        candidates.push(chain[i + 1].clone());
        if chain[i + 1] == cached {
            break;
        }
    }
    if candidates.is_empty() {
        return (None, default_reason);
    }
    let file_list: Vec<String> = files.into_iter().collect();
    let docs_policy_path = runtime_policy_path.with_file_name("_docs-policy.json");
    let reviewed = if docs_policy_path.exists() {
        if nhm_protocol::scope::is_reparse_or_symlink(&docs_policy_path)
            || fs::metadata(&docs_policy_path)
                .ok()
                .is_none_or(|m| !m.is_file() || m.len() > 65_536)
        {
            return (None, "Invalid installed documentation review".to_owned());
        }
        let review = fs::read_to_string(&docs_policy_path)
            .ok()
            .and_then(|text| serde_json::from_str::<Value>(&text).ok());
        let Some(review) = review else {
            return (None, "Invalid installed documentation review".to_owned());
        };
        let documents = review
            .get("documents")
            .and_then(Value::as_array)
            .map(|value| {
                value
                    .iter()
                    .filter_map(Value::as_str)
                    .map(str::to_owned)
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        if review.get("candidatePages").is_some() {
            let Some(contracts) = review.get("documentContracts").and_then(Value::as_array) else {
                return (None, "Missing reviewed documentation contracts".to_owned());
            };
            for contract in contracts {
                let path = json_str(contract.get("path"));
                let actual = super::closure::verified_document_version(
                    ctx,
                    project_root,
                    sha,
                    &path,
                    contract,
                );
                if actual.as_deref() != contract.get("afterBlob").and_then(Value::as_str)
                    || actual.is_none()
                {
                    return (
                        None,
                        "Final reviewed documentation blob mismatch".to_owned(),
                    );
                }
            }
        }
        for commit in std::iter::once(sha).chain(candidates.iter().map(String::as_str)) {
            let Some(readers) =
                collect_reviewed_reader_candidates(ctx, project_root, commit, &documents)
            else {
                return (
                    None,
                    "UNKNOWN reviewed documentation reader evidence".to_owned(),
                );
            };
            if !test_ci_reviewed_closure(
                ctx,
                &ClosureCheck {
                    project_root,
                    repo_slug,
                    sha: commit,
                    policy: &review,
                    files: &file_list,
                    candidates: &readers,
                    branch,
                    ancestor: "",
                },
            ) {
                return (None, "Stale or unsupported documentation review".to_owned());
            }
        }
        Some(review)
    } else {
        if let Some(sem_reason) =
            test_docs_have_semantic_consumers(ctx, project_root, sha, &file_list)
        {
            return (None, sem_reason);
        }
        None
    };
    if !test_no_required_status_checks(ctx, repo_slug, branch) {
        return (
            None,
            "Carryover forbidden: required final-SHA checks".to_owned(),
        );
    }
    for base in candidates {
        if ctx.remaining_seconds() < 1 {
            return (None, "CI ancestor inspection budget exhausted".to_owned());
        }
        if base.len() == 40
            && let Some(snap) = get_ci_run_snapshot(
                ctx,
                repo_slug,
                &base,
                project_root,
                branch,
                branch,
                runtime_policy_path,
            )
        {
            if snap.all_success {
                if reviewed.as_ref().is_some_and(|review| {
                    review
                        .get("ancestor")
                        .and_then(|a| a.get("sha"))
                        .and_then(Value::as_str)
                        != Some(base.as_str())
                }) {
                    return (None, "Reviewed ancestor mismatch".to_owned());
                }
                let (lok, lcode, tree_lines) = ctx.run_git(project_root, &["ls-tree", "-r", sha]);
                let source = tree_lines.join("\n");
                if !lok || lcode != 0 || source.len() > 1_048_576 {
                    return (None, "UNKNOWN/non-success ancestor checks".to_owned());
                }
                let mut sorted_files = file_list;
                sorted_files.sort();
                return (
                    Some((base, sorted_files, repo_identity_hash(&source))),
                    String::new(),
                );
            }
            if !snap.runs.is_empty()
                || !snap.checks_complete
                || !snap.commit_checks_safe
                || !snap.failed_runs.is_empty()
                || !snap.pending_runs.is_empty()
                || !snap.infra_runs.is_empty()
                || !snap.billing_runs.is_empty()
            {
                return (None, "UNKNOWN/non-success ancestor checks".to_owned());
            }
        } else {
            return (None, "UNKNOWN intervening ancestor evidence".to_owned());
        }
    }
    (None, "UNKNOWN/non-success ancestor checks".to_owned())
}

/// The installed review may discharge only the complete immutable reader set.
pub(super) fn collect_reviewed_reader_candidates(
    ctx: &mut CiRuntimeCtx,
    root: &str,
    sha: &str,
    files: &[String],
) -> Option<Vec<Value>> {
    if files.is_empty() || files.len() > 16 {
        return None;
    }
    let mut roles: BTreeMap<String, BTreeSet<&str>> = BTreeMap::new();
    let mut literal = vec![
        "grep".to_owned(),
        "--threads=1".to_owned(),
        "-I".to_owned(),
        "-l".to_owned(),
        "-i".to_owned(),
        "-F".to_owned(),
    ];
    for file in files {
        literal.extend([
            "-e".into(),
            file.clone(),
            "-e".into(),
            Path::new(file).file_name()?.to_str()?.to_owned(),
        ]);
    }
    literal.extend([sha.into(), "--".into()]);
    let refs: Vec<_> = literal.iter().map(String::as_str).collect();
    let (_, code, matched) = ctx.run_git(root, &refs);
    if !matches!(code, 0 | 1) {
        return None;
    }
    let prefix = format!("{sha}:");
    for m in matched {
        let path = m.strip_prefix(&prefix)?;
        if !files.iter().any(|file| file == path) && path != ".hookmaker-docs-policy.json" {
            roles
                .entry(path.to_owned())
                .or_default()
                .insert("literal-reference");
        }
    }
    let (_, code, matched) = ctx.run_git(
        root,
        &[
            "grep",
            "--threads=1",
            "-I",
            "-l",
            "-i",
            "-E",
            "-e",
            DOCS_READER_PATTERN,
            sha,
            "--",
        ],
    );
    if !matches!(code, 0 | 1) {
        return None;
    }
    for m in matched {
        let path = m.strip_prefix(&prefix)?;
        if !files.iter().any(|file| file == path) && path != ".hookmaker-docs-policy.json" {
            roles.entry(path.to_owned()).or_default().insert("reader");
        }
    }
    let (ok, _, tree) = ctx.run_git(root, &["ls-tree", "-r", "-l", sha]);
    if !ok {
        return None;
    }
    let mut rows = BTreeMap::new();
    for row in tree {
        let (meta, path) = row.split_once('\t')?;
        let fields: Vec<_> = meta.split_whitespace().collect();
        if fields.len() != 4 || fields[1] != "blob" || !matches!(fields[0], "100644" | "100755") {
            return None;
        }
        if rows
            .insert(
                path.to_owned(),
                (fields[2].to_owned(), fields[3].parse::<u64>().ok()?),
            )
            .is_some()
        {
            return None;
        }
        if RE_DOCS_CFG.as_ref().is_some_and(|re| re.is_match(path)) {
            roles
                .entry(path.to_owned())
                .or_default()
                .insert("docs-toolchain");
        }
    }
    if roles.len() > 256 {
        return None;
    }
    let mut total = 0u64;
    roles.into_iter().map(|(path, operations)| {
        let (blob, bytes) = rows.get(&path)?;
        total = total.checked_add(*bytes)?;
        if total > 16 * 1_048_576 { return None; }
        Some(serde_json::json!({"path": path, "blob": blob, "bytes": bytes, "operations": operations}))
    }).collect()
}

fn test_docs_have_semantic_consumers(
    ctx: &mut CiRuntimeCtx,
    project_root: &str,
    sha: &str,
    files: &[String],
) -> Option<String> {
    let (ok, code, paths) = ctx.run_git(project_root, &["ls-tree", "-r", "--name-only", sha]);
    if !ok || code != 0 {
        return Some("UNKNOWN docs consumers".to_owned());
    }
    if paths
        .iter()
        .any(|p| RE_DOCS_CFG.as_ref().is_some_and(|re| re.is_match(p)))
    {
        return Some("Semantic doc toolchain".to_owned());
    }
    let mut lit_args: Vec<String> = vec![
        "grep".into(),
        "--threads=1".into(),
        "-I".into(),
        "-l".into(),
        "-i".into(),
        "-F".into(),
    ];
    for f in files {
        lit_args.push("-e".into());
        lit_args.push(f.clone());
        let leaf = Path::new(f)
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or(f)
            .to_owned();
        lit_args.push("-e".into());
        lit_args.push(leaf);
    }
    lit_args.push(sha.into());
    lit_args.push("--".into());
    let lit_refs: Vec<&str> = lit_args.iter().map(String::as_str).collect();
    let (_, lcode, literal) = ctx.run_git(project_root, &lit_refs);
    if !matches!(lcode, 0 | 1) {
        return Some("UNKNOWN docs consumers".to_owned());
    }
    let (_, rcode, readers) = ctx.run_git(
        project_root,
        &[
            "grep",
            "--threads=1",
            "-I",
            "-l",
            "-i",
            "-E",
            "-e",
            DOCS_READER_PATTERN,
            sha,
            "--",
        ],
    );
    if !matches!(rcode, 0 | 1) {
        return Some("UNKNOWN docs consumers".to_owned());
    }
    let policy_tag = format!("{sha}:.hookmaker-docs-policy.json");
    let mut all_matches: Vec<String> = literal
        .iter()
        .chain(readers.iter())
        .filter(|m| *m != &policy_tag)
        .cloned()
        .collect();
    all_matches.sort();
    all_matches.dedup();
    if all_matches.len() > 100 {
        return Some("UNKNOWN >100 reader candidates".to_owned());
    }
    let mut total_bytes = 0usize;
    let lit_set: HashSet<&str> = literal.iter().map(String::as_str).collect();
    let reader_set: HashSet<&str> = readers.iter().map(String::as_str).collect();
    let prefix = format!("{sha}:");
    for m in &all_matches {
        let Some(path) = m.strip_prefix(&prefix) else {
            return Some("UNKNOWN docs consumers".to_owned());
        };
        let (sok, scode, lines) = ctx.run_git(project_root, &["show", m]);
        if !sok || scode != 0 {
            return Some("UNKNOWN docs consumers".to_owned());
        }
        let text = lines.join("\n");
        total_bytes += text.len();
        if total_bytes > 1_048_576 {
            return Some("UNKNOWN consumer >1MiB".to_owned());
        }
        if !lit_set.contains(m.as_str()) && test_docs_cargo_lock_data(path, &lines) {
            continue;
        }
        if (path.ends_with(".md") || path.ends_with(".txt"))
            && !RE_PROSE_MD.as_ref().is_some_and(|re| re.is_match(&text))
        {
            continue;
        }
        if RE_DOCS_SEMANTIC
            .as_ref()
            .is_some_and(|re| re.is_match(&text))
        {
            return Some(format!("Semantic doc build:{path}"));
        }
        if reader_set.contains(m.as_str()) {
            return Some(format!("UNKNOWN reader: {path}"));
        }
        for line in &lines {
            let ll = line.to_ascii_lowercase();
            if (ll.contains("prettier") || ll.contains("markdownlint") || ll.contains("format:"))
                && !ll.contains("--plugin")
                && !ll.contains("--config")
            {
                continue;
            }
            for f in files {
                let leaf = Path::new(f)
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or(f);
                if ll.contains(&f.to_ascii_lowercase()) || ll.contains(&leaf.to_ascii_lowercase()) {
                    return Some(format!("Semantic doc ref:{path}"));
                }
            }
        }
    }
    let _ = (get_docs_protected_projection, RE_DOT_SEG.as_ref());
    None
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/ci_docs_carryover.rs"]
mod coverage_ci_docs_carryover;
