//! Pure-filesystem Git metadata and state inspection (`hooks/_hooklib.ps1`, `_repositoryaccess.ps1`, `_repostate.ps1`).
//!
//! Reads `.git/HEAD`, `.git/config`, `.git/refs/...`, `.git/packed-refs`, `.git/logs/HEAD`,
//! `.git/index`, and worktree modification times directly without spawning `git`.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::UNIX_EPOCH;

use crate::clock::Utc;
use globset::{Glob, GlobSet, GlobSetBuilder};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::repo_trust::{
    RepositoryApprovalIdentity, get_repository_approval_identity, get_repository_identity_hash,
    get_repository_physical_root, is_reparse_or_symlink, normalize_lexical_path,
    test_repository_root_approval,
};

const MAX_GIT_TEXT_BYTES: u64 = 4 * 1024 * 1024;
const MAX_INDEX_BYTES: u64 = 64 * 1024 * 1024;

static RE_GITHUB_URL: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:https?://github\.com/|ssh://git@github\.com/|git@github\.com:)([^/\s]+)/([^/\s]+?)(?:\.git)?/?$").ok()
});
static RE_SECTION_HEADER: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"^\s*\[([^\]]+)\]\s*(?:[#;].*)?$"#).ok());
static RE_OID_HEX: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^(?:[a-f0-9]{40}|[a-f0-9]{64})$").ok());
static RE_REFLOG_TIME: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^([a-f0-9]{40}|[a-f0-9]{64})\s+([a-f0-9]{40}|[a-f0-9]{64})\s+.*\s+(\d+)\s+[+-]\d{4}(?:\t|$)").ok()
});
static RE_DIAG_DUBIOUS: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)dubious ownership|unsafe repository").ok());
static RE_DIAG_NONREPO: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)not a git repository").ok());
static RE_DIAG_PERM: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)Permission denied|Access is denied|Operation not permitted").ok()
});

/// Resolved GitHub remote and tracking metadata (`hooks/_hooklib.ps1:573`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct GitHubRepository {
    pub remote: String,
    pub repository: String,
    pub branch: String,
    pub tracking_ref: String,
}

/// Repository access and state fingerprint snapshot (`hooks/_repostate.ps1:3`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct RepositoryStateEvidence {
    pub project_key: String,
    pub repository_state_fingerprint: String,
    pub state: String,
    pub binding_fingerprint: String,
    pub diagnosis: String,
    pub repository_root: String,
    pub git_environment: BTreeMap<String, String>,
}

pub struct GitDirs {
    repo_root: String,
    pub git_dir: String,
    pub common_dir: String,
}

struct ParsedGitConfig {
    bare: bool,
    remotes: BTreeMap<String, String>,
    branch_remotes: HashMap<String, String>,
    branch_merges: HashMap<String, String>,
}

/// Classifies a captured `git` process failure into a canonical diagnosis string (`hooks/_repositoryaccess.ps1:28`).
pub fn get_repository_git_diagnosis(
    result_json: Option<&serde_json::Value>,
) -> Result<String, String> {
    let Some(val) = result_json else {
        return Ok("gitExecutionUnavailable".to_string());
    };
    if val.is_null() {
        return Ok("gitExecutionUnavailable".to_string());
    }
    let Some(obj) = val.as_object() else {
        return Err("The property 'ExitCode' cannot be found on this object.".to_string());
    };
    if obj.get("$undefined").and_then(serde_json::Value::as_bool) == Some(true) {
        return Ok("gitExecutionUnavailable".to_string());
    }
    let Some(exit_code_val) = obj.get("ExitCode") else {
        return Err("The property 'ExitCode' cannot be found on this object.".to_string());
    };
    if exit_code_val.as_i64() == Some(124) {
        return Ok("gitTimedOut".to_string());
    }
    let error_text = obj
        .get("ErrorOutput")
        .and_then(serde_json::Value::as_str)
        .unwrap_or("");
    if RE_DIAG_DUBIOUS
        .as_ref()
        .is_some_and(|r| r.is_match(error_text))
    {
        return Ok("dubiousOwnership".to_string());
    }
    if RE_DIAG_NONREPO
        .as_ref()
        .is_some_and(|r| r.is_match(error_text))
    {
        return Ok("nonrepository".to_string());
    }
    if RE_DIAG_PERM
        .as_ref()
        .is_some_and(|r| r.is_match(error_text))
    {
        return Ok("permissionDenied".to_string());
    }
    Ok("gitFailed".to_string())
}

/// Resolves the GitHub `owner/repo` and tracking ref from `.git/HEAD`, `.git/config`, and refs.
pub fn get_git_hub_repository(project_root: &str) -> Option<GitHubRepository> {
    let physical = get_repository_physical_root(project_root).ok()?;
    let repo_root = find_git_repo_root(&physical)?;
    let dirs = resolve_git_dirs(&repo_root).ok()?;
    let config = read_git_config(&Path::new(&dirs.common_dir).join("config"))?;
    if config.bare && dirs.git_dir == dirs.common_dir {
        return None;
    }

    let re_url = RE_GITHUB_URL.as_ref()?;
    let mut valid: BTreeMap<String, String> = BTreeMap::new();
    for (name, url) in &config.remotes {
        if let Some(caps) = re_url.captures(url.trim()) {
            valid.insert(name.clone(), format!("{}/{}", &caps[1], &caps[2]));
        }
    }
    if valid.is_empty() {
        return None;
    }

    let head_text = read_git_text(&Path::new(&dirs.git_dir).join("HEAD"))?;
    let branch_name = head_text
        .trim()
        .strip_prefix("ref: refs/heads/")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("")
        .to_string();

    let branch_remote = if branch_name.is_empty() {
        String::new()
    } else {
        config
            .branch_remotes
            .get(&branch_name)
            .cloned()
            .unwrap_or_default()
    };

    let selected = if !branch_remote.is_empty() && valid.contains_key(&branch_remote) {
        branch_remote.clone()
    } else if valid.contains_key("origin") {
        "origin".to_string()
    } else if valid.len() == 1 {
        valid.keys().next()?.clone()
    } else {
        return None;
    };

    let mut tracking_ref = String::new();
    if !branch_name.is_empty() {
        if branch_remote == selected
            && let Some(merge_ref) = config.branch_merges.get(&branch_name)
            && let Some(merge_branch) = merge_ref.trim().strip_prefix("refs/heads/")
            && resolve_git_ref(&dirs, &format!("refs/remotes/{selected}/{merge_branch}")).is_some()
        {
            tracking_ref = format!("{selected}/{merge_branch}");
        }
        if tracking_ref.is_empty()
            && resolve_git_ref(&dirs, &format!("refs/remotes/{selected}/{branch_name}")).is_some()
        {
            tracking_ref = format!("{selected}/{branch_name}");
        }
    }

    let repository = valid.get(&selected)?.clone();
    Some(GitHubRepository {
        remote: selected,
        repository,
        branch: branch_name,
        tracking_ref,
    })
}

/// Computes the deterministic 10-char repository state fingerprint (`hooks/_hooklib.ps1:639`).
pub fn get_repo_state_fingerprint(project_root: &str) -> String {
    get_repository_state_evidence(project_root).repository_state_fingerprint
}

/// Computes the latest commit or dirty-worktree modification timestamp in UTC (`hooks/_hooklib.ps1:644`).
pub fn get_latest_work_time_utc(project_root: &str) -> Option<Utc> {
    let physical = get_repository_physical_root(project_root).ok()?;
    let repo_root = find_git_repo_root(&physical)?;
    let dirs = resolve_git_dirs(&repo_root).ok()?;
    if let Some(cfg) = read_git_config(&Path::new(&dirs.common_dir).join("config"))
        && cfg.bare
        && dirs.git_dir == dirs.common_dir
    {
        return None;
    }

    let mut latest: Option<Utc> = resolve_head_commit_time_utc(&dirs);
    for (_, meta) in walk_worktree_files(Path::new(&dirs.repo_root)) {
        if let Ok(mtime) = meta.modified() {
            let dt: Utc = mtime.into();
            if latest.is_none_or(|cur| dt > cur) {
                latest = Some(dt);
            }
        }
    }
    latest
}

/// Acquires verified repository state evidence (`hooks/_repostate.ps1` & `_repositoryaccess.ps1`).
pub fn get_repository_state_evidence(project_root: &str) -> RepositoryStateEvidence {
    let norm_root = normalize_lexical_path(project_root)
        .unwrap_or_else(|_| project_root.trim_end_matches(['\\', '/']).to_string());
    let key = crate::guarded_identity::normalized_project_key(&norm_root);
    let mut answer = RepositoryStateEvidence {
        project_key: key.clone(),
        repository_state_fingerprint: String::new(),
        state: "unavailable".to_string(),
        binding_fingerprint: String::new(),
        diagnosis: String::new(),
        repository_root: String::new(),
        git_environment: BTreeMap::new(),
    };

    const ROUTING_VARS: &[&str] = &[
        "GIT_DIR",
        "GIT_WORK_TREE",
        "GIT_COMMON_DIR",
        "GIT_INDEX_FILE",
        "GIT_OBJECT_DIRECTORY",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    ];
    if ROUTING_VARS
        .iter()
        .any(|var| std::env::var(var).is_ok_and(|v| !v.trim().is_empty()))
    {
        answer.diagnosis = "repositoryRoutingOverride".to_string();
        return answer;
    }

    let physical = match get_repository_physical_root(&norm_root) {
        Ok(p) => p,
        Err(msg) => {
            answer.diagnosis = if msg.starts_with("Permission denied") {
                "permissionDenied".to_string()
            } else {
                "physicalRootUnproven".to_string()
            };
            return answer;
        }
    };

    let Some(repo_root) = find_git_repo_root(&physical) else {
        answer.state = "nonrepository".to_string();
        answer.binding_fingerprint = key;
        answer.diagnosis = "nonrepository".to_string();
        return answer;
    };

    let Ok(identity) = get_repository_approval_identity(&repo_root) else {
        answer.diagnosis = "repositoryIdentityOrConfigurationInvalid".to_string();
        return answer;
    };
    let Ok(git_env) = build_repository_git_environment(&identity) else {
        answer.diagnosis = "repositoryIdentityOrConfigurationInvalid".to_string();
        return answer;
    };
    answer.git_environment = git_env;
    answer.repository_root = repo_root.clone();

    let Ok(dirs) = resolve_git_dirs(&repo_root) else {
        answer.diagnosis = "gitFailed".to_string();
        return answer;
    };
    if let Some(cfg) = read_git_config(&Path::new(&dirs.common_dir).join("config"))
        && cfg.bare
        && dirs.git_dir == dirs.common_dir
    {
        answer.diagnosis = "nonrepository".to_string();
        return answer;
    }
    let Some(head_oid) = resolve_head_oid(&dirs) else {
        answer.diagnosis = "gitFailed".to_string();
        return answer;
    };

    let fp_payload = compute_worktree_state_payload(&dirs, &head_oid);
    let fingerprint: String = get_repository_identity_hash(&fp_payload)
        .chars()
        .take(10)
        .collect();

    let Ok(identity_after) = get_repository_approval_identity(&repo_root) else {
        answer.diagnosis = "repositoryChanged".to_string();
        return answer;
    };
    if identity.identity != identity_after.identity {
        answer.diagnosis = "repositoryChanged".to_string();
        return answer;
    }
    if !answer.git_environment.is_empty() && !test_repository_root_approval(&identity_after) {
        answer.diagnosis = "approvalChanged".to_string();
        return answer;
    }

    answer.repository_state_fingerprint = fingerprint.clone();
    answer.binding_fingerprint = fingerprint;
    answer.state = "available".to_string();
    answer.diagnosis.clear();
    answer
}

fn build_repository_git_environment(
    identity: &RepositoryApprovalIdentity,
) -> Result<BTreeMap<String, String>, String> {
    let mut values = BTreeMap::new();
    if !test_repository_root_approval(identity) {
        return Ok(values);
    }
    if std::env::var("GIT_CONFIG_PARAMETERS").is_ok_and(|p| !p.trim().is_empty()) {
        return Err(
            "Unsupported GIT_CONFIG_PARAMETERS cannot be combined with exact-root approval."
                .to_string(),
        );
    }

    let count: usize = match std::env::var("GIT_CONFIG_COUNT") {
        Ok(raw) if !raw.is_empty() => {
            let parsed = raw
                .parse::<usize>()
                .map_err(|_| "Git runtime configuration count is invalid or exceeds 64.")?;
            if parsed > 64 {
                return Err("Git runtime configuration count is invalid or exceeds 64.".to_string());
            }
            parsed
        }
        _ => 0,
    };

    for i in 0..count {
        let key_name = format!("GIT_CONFIG_KEY_{i}");
        let val_name = format!("GIT_CONFIG_VALUE_{i}");
        let key = std::env::var(&key_name).unwrap_or_default();
        let Ok(val) = std::env::var(&val_name) else {
            return Err("Git runtime configuration contains an incomplete pair.".to_string());
        };
        if key.trim().is_empty() {
            return Err("Git runtime configuration contains an incomplete pair.".to_string());
        }
        values.insert(key_name, key);
        values.insert(val_name, val);
    }

    // Reset inherited broad safe.directory values for this child, then add the approved root.
    values.insert(
        format!("GIT_CONFIG_KEY_{count}"),
        "safe.directory".to_string(),
    );
    values.insert(format!("GIT_CONFIG_VALUE_{count}"), String::new());
    values.insert(
        format!("GIT_CONFIG_KEY_{}", count + 1),
        "safe.directory".to_string(),
    );
    values.insert(
        format!("GIT_CONFIG_VALUE_{}", count + 1),
        identity.root.clone(),
    );
    values.insert("GIT_CONFIG_COUNT".to_string(), (count + 2).to_string());
    Ok(values)
}

fn find_git_repo_root(physical: &str) -> Option<String> {
    let sep = if cfg!(windows) { ';' } else { ':' };
    let ceilings: Vec<String> = std::env::var("GIT_CEILING_DIRECTORIES")
        .unwrap_or_default()
        .split(sep)
        .filter(|s| !s.trim().is_empty())
        .filter_map(|s| normalize_lexical_path(s).ok())
        .collect();

    let mut candidate = Some(PathBuf::from(physical));
    while let Some(cur) = candidate {
        let cur_str = cur.to_string_lossy().into_owned();
        let eq_p = |a: &str, b: &str| {
            if cfg!(windows) {
                a.eq_ignore_ascii_case(b)
            } else {
                a == b
            }
        };
        if !eq_p(&cur_str, physical) && ceilings.iter().any(|c| eq_p(c, &cur_str)) {
            break;
        }
        if fs::symlink_metadata(cur.join(".git")).is_ok() {
            return Some(cur_str);
        }
        candidate = cur.parent().map(Path::to_path_buf);
    }
    None
}

pub fn resolve_git_dirs(repo_root: &str) -> Result<GitDirs, String> {
    let identity = get_repository_approval_identity(repo_root)?;
    let git_dir_path = Path::new(&identity.git_directory);
    let common_dir = if let Some(rel_raw) = read_git_text(&git_dir_path.join("commondir")) {
        let rel = rel_raw.trim();
        if rel.is_empty() {
            identity.git_directory.clone()
        } else {
            let p = Path::new(rel);
            let joined = if p.is_absolute() {
                p.to_path_buf()
            } else {
                git_dir_path.join(p)
            };
            get_repository_physical_root(&joined.to_string_lossy())?
        }
    } else {
        identity.git_directory.clone()
    };
    Ok(GitDirs {
        repo_root: identity.root,
        git_dir: identity.git_directory,
        common_dir,
    })
}

fn resolve_head_oid(dirs: &GitDirs) -> Option<String> {
    let head_text = read_git_text(&Path::new(&dirs.git_dir).join("HEAD"))?;
    let trimmed = head_text.trim();
    if let Some(target_ref) = trimmed.strip_prefix("ref:") {
        resolve_git_ref(dirs, target_ref.trim())
    } else if RE_OID_HEX.as_ref().is_some_and(|r| r.is_match(trimmed)) {
        Some(trimmed.to_string())
    } else {
        None
    }
}

fn resolve_git_ref(dirs: &GitDirs, ref_name: &str) -> Option<String> {
    resolve_ref_oid(dirs.git_dir.as_ref(), dirs.common_dir.as_ref(), ref_name)
}

fn ref_path(base: &Path, name: &str) -> Option<PathBuf> {
    name.strip_prefix("refs/")?;
    let mut path = base.to_owned();
    for part in name.split('/') {
        if part.is_empty()
            || part.starts_with('.')
            || part.ends_with(['.', ' '])
            || part.contains(['\\', ':'])
        {
            return None;
        }
        path.push(part);
        if is_reparse_or_symlink(&fs::symlink_metadata(&path).ok()?) {
            return None;
        }
    }
    Some(path)
}

pub fn resolve_ref_oid(git_dir: &Path, common_dir: &Path, name: &str) -> Option<String> {
    read_ref(git_dir, common_dir, name, 0)
}

fn read_ref(git_dir: &Path, common_dir: &Path, rel: &str, depth: u8) -> Option<String> {
    if depth >= 5 || !rel.starts_with("refs/") {
        return None;
    }
    for base in [git_dir, common_dir] {
        if let Some(path) = ref_path(base, rel)
            && let Some(content) = read_git_text(&path)
        {
            let val = content.trim();
            if let Some(sym) = val.strip_prefix("ref:") {
                return read_ref(git_dir, common_dir, sym.trim(), depth + 1);
            }
            let oid = val.to_ascii_lowercase();
            if RE_OID_HEX.as_ref().is_some_and(|r| r.is_match(&oid)) {
                return Some(oid);
            }
        }
    }
    let packed = read_git_text(&common_dir.join("packed-refs"))?;
    for line in packed.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with('^') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        if let (Some(oid), Some(name)) = (parts.next(), parts.next())
            && name == rel
            && RE_OID_HEX.as_ref().is_some_and(|r| r.is_match(oid))
        {
            return Some(oid.to_string());
        }
    }
    None
}

fn resolve_head_commit_time_utc(dirs: &GitDirs) -> Option<Utc> {
    let head_oid = resolve_head_oid(dirs);
    if let Some(reflog) = read_git_text(&Path::new(&dirs.git_dir).join("logs").join("HEAD"))
        && let Some(re) = RE_REFLOG_TIME.as_ref()
    {
        let mut last_any: Option<i64> = None;
        let mut matched_oid: Option<i64> = None;
        for line in reflog.lines() {
            if let Some(caps) = re.captures(line)
                && let Ok(ts) = caps[3].parse::<i64>()
            {
                last_any = Some(ts);
                if head_oid.as_deref() == Some(&caps[2]) {
                    matched_oid = Some(ts);
                }
            }
        }
        if let Some(ts) = matched_oid.or(last_any)
            && let Some(dt) = Utc::from_timestamp(ts, 0)
        {
            return Some(dt);
        }
    }
    let head_path = Path::new(&dirs.git_dir).join("HEAD");
    if let Some(head_text) = read_git_text(&head_path)
        && let Some(target_ref) = head_text.trim().strip_prefix("ref:")
    {
        let rel = target_ref.trim();
        for base in [&dirs.git_dir, &dirs.common_dir] {
            if let Some(path) = ref_path(Path::new(base), rel)
                && let Ok(mtime) = fs::metadata(path).and_then(|m| m.modified())
            {
                return Some(mtime.into());
            }
        }
    }
    fs::metadata(&head_path)
        .ok()
        .and_then(|m| m.modified().ok())
        .map(Into::into)
}

fn read_git_config(path: &Path) -> Option<ParsedGitConfig> {
    let text = read_git_text(path)?;
    let re_sec = RE_SECTION_HEADER.as_ref()?;
    let (mut bare, mut remotes, mut branch_remotes, mut branch_merges) =
        (false, BTreeMap::new(), HashMap::new(), HashMap::new());
    #[derive(Clone, Copy)]
    enum Section {
        Core,
        Remote,
        Branch,
        Other,
    }
    let (mut kind, mut sub) = (Section::Other, String::new());

    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with(';') {
            continue;
        }
        if let Some(caps) = re_sec.captures(trimmed) {
            let header = caps[1].trim();
            if let Some((sec_name, rest)) = header.split_once(char::is_whitespace) {
                sub = rest.trim().trim_matches('"').to_string();
                kind = if sec_name.eq_ignore_ascii_case("remote") {
                    Section::Remote
                } else if sec_name.eq_ignore_ascii_case("branch") {
                    Section::Branch
                } else {
                    Section::Other
                };
            } else {
                kind = if header.eq_ignore_ascii_case("core") {
                    Section::Core
                } else {
                    Section::Other
                };
                sub.clear();
            }
            continue;
        }
        if let Some((k_raw, v_raw)) = trimmed.split_once('=') {
            let key = k_raw.trim();
            let val = strip_ini_comment(v_raw)
                .trim()
                .trim_matches('"')
                .to_string();
            match kind {
                Section::Core if key.eq_ignore_ascii_case("bare") => {
                    bare = val.eq_ignore_ascii_case("true")
                }
                Section::Remote if key.eq_ignore_ascii_case("url") => {
                    remotes.entry(sub.clone()).or_insert(val);
                }
                Section::Branch if key.eq_ignore_ascii_case("remote") => {
                    branch_remotes.insert(sub.clone(), val);
                }
                Section::Branch if key.eq_ignore_ascii_case("merge") => {
                    branch_merges.insert(sub.clone(), val);
                }
                _ => {}
            }
        }
    }
    Some(ParsedGitConfig {
        bare,
        remotes,
        branch_remotes,
        branch_merges,
    })
}

fn strip_ini_comment(raw: &str) -> &str {
    let mut in_quotes = false;
    for (idx, ch) in raw.char_indices() {
        match ch {
            '"' => in_quotes = !in_quotes,
            '#' | ';' if !in_quotes => return &raw[..idx],
            _ => {}
        }
    }
    raw
}

fn compute_worktree_state_payload(dirs: &GitDirs, head_oid: &str) -> String {
    let index_hash = hash_index_file(&Path::new(&dirs.git_dir).join("index"));
    let mut entries: Vec<String> = walk_worktree_files(Path::new(&dirs.repo_root))
        .into_iter()
        .map(|(rel_norm, meta)| {
            let (secs, nanos) = meta
                .modified()
                .ok()
                .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                .map_or((0, 0), |d| (d.as_secs(), d.subsec_nanos()));
            format!("{rel_norm}:{}:{secs}.{nanos}", meta.len())
        })
        .collect();
    entries.sort();
    format!("{head_oid}|{index_hash}|{}", entries.join("|"))
}

fn walk_worktree_files(root_path: &Path) -> Vec<(String, walkdir::Metadata)> {
    let ignore_set = load_root_gitignore_set(root_path);
    let walker = WalkDir::new(root_path)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry| {
            entry.depth() == 0
                || entry.path().strip_prefix(root_path).is_ok_and(|rel| {
                    !should_prune_worktree_entry(
                        rel,
                        entry.file_type().is_dir(),
                        ignore_set.as_ref(),
                    )
                })
        });
    let mut out = Vec::new();
    for entry in walker.flatten() {
        if entry.file_type().is_file()
            && let Ok(rel) = entry.path().strip_prefix(root_path)
            && let Ok(meta) = entry.metadata()
        {
            out.push((rel.to_string_lossy().replace('\\', "/"), meta));
        }
    }
    out
}

fn hash_index_file(path: &Path) -> String {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return "no-index".to_string();
    };
    if is_reparse_or_symlink(&meta) || !meta.is_file() || meta.len() > MAX_INDEX_BYTES {
        return "unreadable-index".to_string();
    }
    let Ok(file) = File::open(path) else {
        return "unreadable-index".to_string();
    };
    let mut limited = file.take(MAX_INDEX_BYTES.saturating_add(1));
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0u8; 8192];
    loop {
        match limited.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if total > MAX_INDEX_BYTES {
                    return "unreadable-index".to_string();
                }
                hasher.update(&buf[..n]);
            }
            Err(_) => return "unreadable-index".to_string(),
        }
    }
    hex::encode(hasher.finalize())
}

fn load_root_gitignore_set(root: &Path) -> Option<GlobSet> {
    let content = read_git_text(&root.join(".gitignore"))?;
    let mut builder = GlobSetBuilder::new();
    let mut count = 0usize;
    for cleaned in content
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#') && !l.starts_with('!'))
        .map(|l| l.trim_end_matches('/'))
        .filter(|l| !l.is_empty())
    {
        let pat = match cleaned.strip_prefix('/') {
            Some(a) => a.to_string(),
            None if cleaned.contains('/') => cleaned.to_string(),
            None => format!("**/{cleaned}"),
        };
        if let Ok(g) = Glob::new(&pat) {
            builder.add(g);
            count += 1;
        }
        if !cleaned.contains('/')
            && let Ok(dg) = Glob::new(cleaned)
        {
            builder.add(dg);
            count += 1;
        }
    }
    (count > 0).then(|| builder.build().ok()).flatten()
}

fn should_prune_worktree_entry(rel: &Path, is_dir: bool, ignore_set: Option<&GlobSet>) -> bool {
    const DIRS: &[&str] = &[
        ".git",
        ".ai",
        "graphify-out",
        "logs",
        "target",
        "node_modules",
        ".venv",
        "__pycache__",
    ];
    let s = rel.to_string_lossy().replace('\\', "/");
    (is_dir && DIRS.contains(&s.as_str()))
        || s.starts_with(".ai/")
        || s.starts_with("graphify-out/")
        || s.starts_with("logs/")
        || ignore_set.is_some_and(|gs| gs.is_match(&s))
}

fn read_git_text(path: &Path) -> Option<String> {
    let meta = fs::symlink_metadata(path).ok()?;
    if is_reparse_or_symlink(&meta) || !meta.is_file() || meta.len() > MAX_GIT_TEXT_BYTES {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut buf = Vec::new();
    file.take(MAX_GIT_TEXT_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_GIT_TEXT_BYTES {
        return None;
    }
    Some(String::from_utf8_lossy(&buf).into_owned())
}

#[cfg(test)]
#[path = "../tests/coverage_cases/git_meta.rs"]
mod coverage_git_meta;
