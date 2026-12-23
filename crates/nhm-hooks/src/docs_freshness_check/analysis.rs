//! Impact classification, git push command parsing, doc ranking, and CI provenance
//! checks for `Docs-Freshness-Check`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::LazyLock;

use nhm_core::git_meta::get_git_hub_repository;
use nhm_core::hash::short_hash;
use nhm_core::tokens::{program_name, split_command_segments, tokenize_command};
use nhm_protocol::ci_provenance::read_ci_provenance;
use nhm_protocol::client::HookInput;
use regex::Regex;
use serde_json::Value;
use sha2::{Digest, Sha256};

use super::git_ro::{
    ChangedEntry, GitDirs, diff_commit_vs_worktree, has_real_content_change, list_index_entries,
    rev_parse_head,
};
use super::manifests::{get_bool_config, get_int_config, test_git_tag_creation};

const HARD_EXCLUDE_DIRS: &[&str] = &[
    ".git",
    ".ai",
    ".claude",
    ".codex",
    ".agents",
    ".cross-project-sync",
    "node_modules",
    "vendor",
    "vendors",
    "dist",
    "build",
    "out",
    "target",
    "coverage",
    ".cache",
    "cache",
    "__pycache__",
    ".venv",
    "venv",
    "env",
    "bin",
    "obj",
    "graphify-out",
    "logs",
    ".next",
    ".nuxt",
    ".tox",
    ".ci-runner",
];
const HARD_EXCLUDE_NAME_FRAGMENTS: &[&str] = &["fixture", "snapshot", "golden", "__snapshots__"];

static RE_LEGAL_NAME: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(?i)(LICENSE|NOTICE|COPYING)").ok());

pub(super) struct HookSettings {
    pub doc_extensions: Vec<String>,
    pub max_changed_files: usize,
    pub max_doc_files: usize,
    pub max_findings: usize,
    pub require_ack: bool,
    pub extra_include: Vec<String>,
    pub extra_exclude: Vec<String>,
}

impl HookSettings {
    pub fn from_env(config: &HashMap<String, String>) -> Self {
        let doc_extensions = match config
            .get("DOC_EXTENSIONS")
            .filter(|s| !s.trim().is_empty())
        {
            Some(raw) => raw
                .split(',')
                .map(|s| {
                    let t = s.trim().to_ascii_lowercase();
                    if !t.is_empty() && !t.starts_with('.') {
                        format!(".{t}")
                    } else {
                        t
                    }
                })
                .filter(|s| !s.is_empty() && s != ".")
                .collect(),
            None => vec![".md".to_owned(), ".txt".to_owned()],
        };
        let split_semi = |key: &str| -> Vec<String> {
            config
                .get(key)
                .map(|s| {
                    s.split(';')
                        .map(|p| p.trim().to_owned())
                        .filter(|p| !p.is_empty())
                        .collect()
                })
                .unwrap_or_default()
        };
        Self {
            doc_extensions,
            max_changed_files: get_int_config(config, "MAX_CHANGED_FILES", 100).max(1) as usize,
            max_doc_files: get_int_config(config, "MAX_DOC_FILES", 200).max(1) as usize,
            max_findings: get_int_config(config, "MAX_FINDINGS", 20).max(1) as usize,
            require_ack: get_bool_config(config, "REQUIRE_ACKNOWLEDGEMENT", true),
            extra_include: split_semi("EXTRA_INCLUDE_PATTERNS"),
            extra_exclude: split_semi("EXTRA_EXCLUDE_PATTERNS"),
        }
    }

    pub fn is_hard_excluded(&self, rel_path: &str) -> bool {
        let rel_lower = rel_path.to_ascii_lowercase().replace('\\', "/");
        if rel_lower == "secrets.md"
            || rel_lower
                .split('/')
                .any(|seg| HARD_EXCLUDE_DIRS.contains(&seg))
            || HARD_EXCLUDE_NAME_FRAGMENTS
                .iter()
                .any(|frag| rel_lower.contains(frag))
        {
            return true;
        }
        let leaf = rel_lower.rsplit('/').next().unwrap_or(&rel_lower);
        RE_LEGAL_NAME.as_ref().is_some_and(|re| re.is_match(leaf))
            || self
                .extra_exclude
                .iter()
                .any(|pat| wildcard_match_ci(pat, rel_path))
    }
}

fn wildcard_match_ci(pattern: &str, text: &str) -> bool {
    let text_low = text.to_ascii_lowercase();
    let pat_low = pattern.to_ascii_lowercase();
    let mut ti = 0usize;
    let mut pi = 0usize;
    let mut star_pi: Option<usize> = None;
    let mut star_ti = 0usize;
    let tb = text_low.as_bytes();
    let pb = pat_low.as_bytes();
    while ti < tb.len() {
        if pi < pb.len() && (pb[pi] == b'?' || pb[pi] == tb[ti]) {
            pi += 1;
            ti += 1;
        } else if pi < pb.len() && pb[pi] == b'*' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < pb.len() && pb[pi] == b'*' {
        pi += 1;
    }
    pi == pb.len()
}

pub(super) struct PublishCommand {
    pub directory: String,
    pub kind: String,
}

pub(super) fn get_git_publish_commands(input: &HookInput, cwd: &str) -> Vec<PublishCommand> {
    let mut out = Vec::new();
    let Some(tool_input) = input.tool_input.as_ref() else {
        return out;
    };
    let raw = tool_input.get("command").or_else(|| tool_input.get("cmd"));
    let tokens = match raw {
        Some(Value::String(s)) if s.len() <= 8192 => tokenize_command(s),
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .filter(|s| !s.is_empty())
            .collect(),
        _ => return out,
    };
    let mut split = Vec::with_capacity(tokens.len());
    for tok in tokens {
        if tok.len() > 1 && tok.ends_with(';') {
            split.push(tok.trim_end_matches(';').to_owned());
            split.push(";".to_owned());
        } else {
            split.push(tok);
        }
    }
    for seg in split_command_segments(&split) {
        if seg.len() < 2 || program_name(&seg[0]) != "git" {
            continue;
        }
        let mut dir = cwd.to_owned();
        let mut i = 1usize;
        while i < seg.len() && seg[i].starts_with('-') {
            if matches!(
                seg[i].as_str(),
                "-C" | "-c" | "--git-dir" | "--work-tree" | "--namespace" | "--config-env"
            ) {
                if i + 1 >= seg.len() {
                    i = seg.len();
                    break;
                }
                if seg[i] == "-C" {
                    let val = &seg[i + 1];
                    dir = if Path::new(val).is_absolute() {
                        val.clone()
                    } else {
                        Path::new(&dir).join(val).to_string_lossy().into_owned()
                    };
                }
                i += 2;
                continue;
            }
            i += 1;
        }
        if i < seg.len()
            && (seg[i] == "push" || (seg[i] == "tag" && test_git_tag_creation(&seg[i + 1..])))
        {
            out.push(PublishCommand {
                directory: dir,
                kind: seg[i].clone(),
            });
        }
    }
    out
}

pub(super) fn list_tracked_files(dirs: &GitDirs) -> Vec<String> {
    list_index_entries(dirs)
        .into_iter()
        .map(|e| e.path)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

pub(super) fn file_extension_lower(rel_path: &str) -> String {
    Path::new(rel_path)
        .extension()
        .and_then(|e| e.to_str())
        .map(|e| format!(".{}", e.to_ascii_lowercase()))
        .unwrap_or_default()
}

fn comment_prefix_for_ext(ext: &str) -> Option<&'static str> {
    if matches!(
        ext,
        ".ps1" | ".psm1" | ".py" | ".sh" | ".yml" | ".yaml" | ".rb" | ".pl"
    ) {
        Some("#")
    } else if matches!(
        ext,
        ".js"
            | ".ts"
            | ".jsx"
            | ".tsx"
            | ".go"
            | ".cs"
            | ".java"
            | ".rs"
            | ".c"
            | ".cpp"
            | ".h"
            | ".php"
            | ".swift"
            | ".kt"
    ) {
        Some("//")
    } else {
        None
    }
}

pub(super) fn get_real_impact_files(
    dirs: &GitDirs,
    changed: &[ChangedEntry],
    base_commit: &str,
    target_commit: Option<&str>,
    settings: &HookSettings,
) -> Vec<String> {
    let mut by_path = BTreeMap::new();
    for c in changed {
        by_path
            .entry(c.path.clone())
            .or_insert_with(|| c.status.clone());
    }
    let mut impact = Vec::new();
    for (path, status) in by_path.into_iter().take(settings.max_changed_files) {
        let force_inc = settings
            .extra_include
            .iter()
            .any(|pat| wildcard_match_ci(pat, &path));
        if settings.is_hard_excluded(&path) && !force_inc {
            continue;
        }
        let ext = file_extension_lower(&path);
        if settings.doc_extensions.contains(&ext) {
            continue;
        }
        if status == "A"
            || status == "D"
            || status.starts_with('R')
            || status.starts_with('C')
            || has_real_content_change(
                dirs,
                base_commit,
                &path,
                target_commit,
                comment_prefix_for_ext(&ext),
            )
        {
            impact.push(path);
        }
    }
    impact
}

pub(super) fn get_impact_fingerprint(
    dirs: &GitDirs,
    starting_head: &str,
    files: &[String],
) -> String {
    let mut sorted = files.to_vec();
    sorted.sort();
    sorted.dedup();
    let mut parts = Vec::with_capacity(sorted.len());
    for f in sorted {
        let full = dirs
            .repo_root
            .join(f.replace('/', std::path::MAIN_SEPARATOR_STR));
        let blob_hash = if full.is_file() {
            worktree_hash(&full).unwrap_or_else(|| "unreadable".to_owned())
        } else {
            "deleted".to_owned()
        };
        parts.push(format!("{f}:{blob_hash}"));
    }
    short_hash(&format!("{starting_head}|{}", parts.join(",")))
}

fn worktree_hash(path: &Path) -> Option<String> {
    let mut file = fs::File::open(path).ok()?;
    let before = file.metadata().ok()?;
    const LIMIT: u64 = 256 * 1024 * 1024;
    if before.len() > LIMIT {
        return None;
    }
    let mut reader = (&mut file).take(LIMIT + 1);
    let mut hash = Sha256::new();
    let mut size = 0u64;
    let mut buf = [0u8; 16384];
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        size += n as u64;
        if size > LIMIT {
            return None;
        }
        hash.update(&buf[..n]);
    }
    let after = file.metadata().ok()?;
    if size != before.len()
        || after.len() != before.len()
        || after.modified().ok()? != before.modified().ok()?
    {
        return None;
    }
    Some(hex::encode(hash.finalize()))
}

pub(super) fn get_review_request_lines(
    dirs: &GitDirs,
    root: &str,
    impact_files: &[String],
    fingerprint: &str,
    settings: &HookSettings,
) -> Vec<String> {
    let conventional = [
        "README",
        "CHANGELOG",
        "CONTRIBUTING",
        "SECURITY",
        "FAQ",
        "INSTALL",
        "USAGE",
        "API",
        "CONFIG",
        "MIGRATION",
        "TROUBLESHOOTING",
    ];
    // The legacy report compares proximity case-insensitively. Fold only
    // ranking keys; the displayed and tracked file paths keep their casing.
    let directory_key = |path: &str| {
        Path::new(path)
            .parent()
            .map(|dir| dir.to_string_lossy().to_lowercase())
            .unwrap_or_default()
    };
    let impact_dirs: HashSet<String> = impact_files.iter().map(|p| directory_key(p)).collect();
    let (mut ranked, mut rest) = (Vec::new(), Vec::new());
    for doc in list_tracked_files(dirs)
        .into_iter()
        .filter(|d| {
            settings.doc_extensions.contains(&file_extension_lower(d))
                && !settings.is_hard_excluded(d)
        })
        .take(settings.max_doc_files)
    {
        let stem = Path::new(&doc)
            .file_stem()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_uppercase();
        let doc_dir = directory_key(&doc);
        if conventional.iter().any(|c| stem.starts_with(c)) || impact_dirs.contains(&doc_dir) {
            ranked.push(doc);
        } else {
            rest.push(doc);
        }
    }
    let candidate_docs: Vec<String> = ranked
        .into_iter()
        .chain(rest)
        .take(settings.max_findings)
        .collect();
    let bounded_impact: Vec<&str> = impact_files
        .iter()
        .take(settings.max_findings)
        .map(String::as_str)
        .collect();
    let ack_cmd = format!(
        "\"Numera Hook Maker\" hook docs-freshness-check --acknowledge --project-root \"{root}\" --impact-fingerprint \"{fingerprint}\" --result Updated --files \"<comma-separated relative doc paths>\" --reason \"<concise factual reason>\""
    );
    let mut lines = vec![format!(
        "DOCS FRESHNESS CHECK: {} task changes may stale docs: {}.",
        bounded_impact.len(),
        bounded_impact.join(", ")
    )];
    if candidate_docs.is_empty() {
        lines.push("No tracked .md/.txt docs to review.".to_owned());
    } else {
        lines.push(format!(
            "Ranked tracked-doc candidates: {}.",
            candidate_docs.join(", ")
        ));
    }
    lines.push(
        "BEFORE review: global-hook-rules.md Hook Change Gate/global-repository-rules.md README FULL, all affected contracts."
            .to_owned(),
    );
    lines.push(
        "README: live/tag-linked section-synced badges (public dynamic or private automated sync, zero private-repo leak); ending order: ## Author -> brief ## License -> ## Donate (last)."
            .to_owned(),
    );
    lines.push("Update task-stale tracked public .md/.txt ONLY.".to_owned());
    lines.push("Release assets: signed binaries, SHA256SUMS, .sig.".to_owned());
    lines.push(format!(
        "Acknowledge: {ack_cmd} (none stale: --result NoUpdate --reason \"<reason>\")."
    ));
    lines
}

pub(super) fn get_ci_green_head(
    dirs: &GitDirs,
    root: &str,
    root_keys: &[&str],
    impact_files: &[String],
    state_dir: &Path,
) -> String {
    let Some(repo) = get_git_hub_repository(root) else {
        return String::new();
    };
    if repo.repository.trim().is_empty() {
        return String::new();
    }
    let Some(head) = rev_parse_head(dirs) else {
        return String::new();
    };
    let dirty = diff_commit_vs_worktree(dirs, &head, true).unwrap_or_default();
    if dirty.iter().any(|d| impact_files.contains(&d.path)) {
        return String::new();
    }
    let mut seen_keys = HashSet::new();
    for key in root_keys.iter().copied().filter(|k| !k.is_empty()) {
        if !seen_keys.insert(key) {
            continue;
        }
        let path = state_dir.join(format!(
            "CiStatusCheck-{}.txt",
            short_hash(&format!(
                "{}|{}",
                key.to_ascii_lowercase(),
                repo.repository.to_ascii_lowercase()
            ))
        ));
        if let Ok(raw) = fs::read_to_string(&path) {
            let lines: Vec<String> = raw.lines().map(str::to_owned).collect();
            if read_ci_provenance(&lines, &repo.repository, &head, None).is_some() {
                return head;
            }
        }
    }
    String::new()
}

#[cfg(test)]
#[path = "../../tests/parity_cases/docs_review_ranking.rs"]
mod parity_review_ranking;

#[cfg(test)]
#[path = "../../tests/coverage_cases/docs_impact.rs"]
mod coverage_impact;
