//! Read-only immutable-tree CI input preanalysis (`Get-CiInputEvidence`).

pub mod scanner;

use crate::audit::ManagementAuditSession;
use crate::path_canonical::{
    canonical_physical_dir, path_has_reparse_component, paths_equal_platform, trim_trailing_dir_sep,
};
use nhm_core::clock::Utc;
use regex::Regex;
use serde_json::json;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use uuid::Uuid;

pub use scanner::{
    EvidenceInputEntry, EvidenceOperation, MAX_QUERY_OUTPUT_BYTES, is_evidence_protected_path,
};
use scanner::{evidence_category, invoke_evidence_git, is_path_inside, scan_evidence_operations};

const MAX_REPORT_BYTES: usize = 16 * 1024 * 1024;
const MAX_TREE_ENTRIES: usize = 100_000;
const MAX_INPUT_DETAILS: usize = 5000;

#[derive(Debug, Clone)]
pub struct CiEvidenceRequest {
    pub tool_root: PathBuf,
    pub project_root: PathBuf,
    pub commit: String,
    pub documents: Vec<String>,
    pub result_path: PathBuf,
    pub log_directory: Option<PathBuf>,
    pub timeout_seconds: u64,
    pub max_candidates: usize,
    pub max_content_bytes: usize,
}

#[derive(Debug, Clone)]
pub struct CiEvidenceOutcome {
    pub exit_code: i32,
    pub discovery: String,
    pub message: String,
}

fn assert_physical_path(path: &Path) -> Result<(), String> {
    if path_has_reparse_component(path) {
        return Err("Reparse paths cannot establish an evidence boundary.".to_owned());
    }
    Ok(())
}

fn validate_evidence_request(
    req: &CiEvidenceRequest,
) -> Result<(String, PathBuf, PathBuf), String> {
    static SHA40_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static DOC_EXT_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static DOC_BAD_RE: OnceLock<Option<Regex>> = OnceLock::new();

    if !SHA40_RE
        .get_or_init(|| Regex::new(r"^[a-f0-9]{40}$").ok())
        .as_ref()
        .is_some_and(|r| r.is_match(&req.commit))
    {
        return Err("Supply an exact lowercase 40-hex commit identity.".to_owned());
    }
    let root_abs = std::path::absolute(&req.project_root).map_err(|e| e.to_string())?;
    if !root_abs.is_dir() {
        return Err("The local repository directory does not exist.".to_owned());
    }
    assert_physical_path(&root_abs)?;
    assert_physical_path(&root_abs.join(".git"))?;
    let root_str = trim_trailing_dir_sep(&root_abs.to_string_lossy());

    let result_abs = std::path::absolute(&req.result_path).map_err(|e| e.to_string())?;
    let Some(parent) = result_abs.parent() else {
        return Err("The output parent directory must already exist.".to_owned());
    };
    if !parent.is_dir() {
        return Err("The output parent directory must already exist.".to_owned());
    }
    if result_abs.exists() {
        return Err("Output already exists; existing evidence will not be overwritten.".to_owned());
    }

    let log_dir_abs = match &req.log_directory {
        Some(p) if !p.as_os_str().is_empty() => {
            std::path::absolute(p).map_err(|e| e.to_string())?
        }
        _ => req.tool_root.join("logs"),
    };
    for p in [&result_abs, &log_dir_abs] {
        assert_physical_path(p)?;
        if is_path_inside(p, &root_str) {
            return Err("Output and diagnostics must be outside the inspected project.".to_owned());
        }
    }

    if req.documents.is_empty() || req.documents.len() > 100 {
        return Err("Supply between 1 and 100 document paths.".to_owned());
    }
    for doc in &req.documents {
        let ext_ok = DOC_EXT_RE
            .get_or_init(|| Regex::new(r"(?i)\.(md|txt)$").ok())
            .as_ref()
            .is_some_and(|r| r.is_match(doc));
        let bad = DOC_BAD_RE
            .get_or_init(|| Regex::new(r"(^/|\\|[\x00-\x1f\x7f:]|(^|/)\.{1,2}(/|$)|//)").ok())
            .as_ref()
            .is_some_and(|r| r.is_match(doc));
        if doc.len() > 4096 || !ext_ok || bad || is_evidence_protected_path(doc) {
            return Err("Document must be a safe public relative prose path.".to_owned());
        }
    }

    let top_bytes = invoke_evidence_git(
        &root_str,
        &["rev-parse".to_owned(), "--show-toplevel".to_owned()],
        Instant::now() + Duration::from_secs(10),
        false,
    )?;
    let top_raw = String::from_utf8(top_bytes).map_err(|e| e.to_string())?;
    let top_clean = trim_trailing_dir_sep(top_raw.trim());
    let real_top = canonical_physical_dir(&top_clean);
    let real_root = canonical_physical_dir(&root_str);
    if !paths_equal_platform(&real_top, &real_root) {
        return Err("ProjectRoot must be the repository top-level directory.".to_owned());
    }

    Ok((root_str, result_abs, log_dir_abs))
}

/// Runs read-only commit tree evidence analysis and writes schema-1 JSON without overwriting.
pub fn run_ci_input_evidence(req: &CiEvidenceRequest) -> CiEvidenceOutcome {
    let (root_str, result_abs, log_dir_abs) = match validate_evidence_request(req) {
        Ok(v) => v,
        Err(msg) => {
            return CiEvidenceOutcome {
                exit_code: 1,
                discovery: "failed".to_owned(),
                message: format!("CI input evidence failed: {msg}"),
            };
        }
    };

    let mut audit = ManagementAuditSession::start(
        &req.tool_root,
        "Get-CiInputEvidence",
        Some(&log_dir_abs.join(format!(
            "Get-CiInputEvidence_{}_UTC.log",
            Utc::now().format("%Y-%m-%d_%H-%M-%S")
        ))),
    );
    let timeout_secs = req.timeout_seconds.clamp(1, 600);
    let max_candidates = req.max_candidates.clamp(1, 5000);
    let max_content_bytes = req.max_content_bytes.clamp(1024, 67_108_864);

    audit.write_event(
        "evidence-start",
        json!({
            "commit": req.commit,
            "documentCount": req.documents.len(),
            "timeoutSeconds": timeout_secs,
            "maxCandidates": max_candidates,
            "maxContentBytes": max_content_bytes,
        }),
    );

    match collect_and_write_evidence(
        &root_str,
        req,
        &result_abs,
        timeout_secs,
        max_candidates,
        max_content_bytes,
        &mut audit,
    ) {
        Ok(out) => out,
        Err(msg) => {
            audit.write_event("evidence-failed", json!({ "reason": msg, "exitCode": 1 }));
            CiEvidenceOutcome {
                exit_code: 1,
                discovery: "failed".to_owned(),
                message: format!("CI input evidence failed: {msg}"),
            }
        }
    }
}

fn collect_and_write_evidence(
    root_str: &str,
    req: &CiEvidenceRequest,
    result_abs: &Path,
    timeout_secs: u64,
    max_candidates: usize,
    max_content_bytes: usize,
    audit: &mut ManagementAuditSession,
) -> Result<CiEvidenceOutcome, String> {
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let exact_bytes = invoke_evidence_git(
        root_str,
        &[
            "rev-parse".into(),
            "--verify".into(),
            format!("{}^{{commit}}", req.commit),
        ],
        deadline,
        false,
    )?;
    if String::from_utf8_lossy(&exact_bytes).trim() != req.commit {
        return Err("Requested exact commit is not available locally.".to_owned());
    }
    let tree_bytes = invoke_evidence_git(
        root_str,
        &["rev-parse".into(), format!("{}^{{tree}}", req.commit)],
        deadline,
        false,
    )?;
    let tree_id = String::from_utf8_lossy(&tree_bytes).trim().to_owned();

    let raw_tree = invoke_evidence_git(
        root_str,
        &[
            "ls-tree".into(),
            "-r".into(),
            "-z".into(),
            "--long".into(),
            req.commit.clone(),
        ],
        deadline,
        false,
    )?;
    static TREE_ROW_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static CTRL_PATH_RE: OnceLock<Option<Regex>> = OnceLock::new();
    let row_re = TREE_ROW_RE.get_or_init(|| {
        Regex::new(r"(?s)^([0-7]{6}) (blob|commit) ([a-f0-9]{40,64})\s+(\d+|-)\t(.+)$").ok()
    });
    let ctrl_re = CTRL_PATH_RE.get_or_init(|| Regex::new(r"[\x00-\x1f\x7f\\]").ok());

    let mut entries: HashMap<String, EvidenceInputEntry> = HashMap::new();
    let mut unsupported = 0usize;
    let mut protected = 0usize;
    for chunk in raw_tree.split(|&b| b == 0) {
        if chunk.is_empty() {
            continue;
        }
        if Instant::now() >= deadline {
            return Err("Tree inventory deadline exhausted before complete discovery.".to_owned());
        }
        if entries.len() >= MAX_TREE_ENTRIES {
            return Err("Tree evidence exceeds 100000 entries.".to_owned());
        }
        let row = std::str::from_utf8(chunk)
            .map_err(|_| "Unsupported tree record serialization.".to_owned())?;
        let caps = row_re
            .as_ref()
            .and_then(|r| r.captures(row))
            .ok_or_else(|| "Unsupported tree record serialization.".to_owned())?;
        let mode = caps.get(1).map(|m| m.as_str()).unwrap_or("");
        let kind = caps.get(2).map(|m| m.as_str()).unwrap_or("");
        let blob = caps.get(3).map(|m| m.as_str()).unwrap_or("");
        let size_str = caps.get(4).map(|m| m.as_str()).unwrap_or("-");
        let path = caps.get(5).map(|m| m.as_str()).unwrap_or("");
        if path.len() > 4096 || ctrl_re.as_ref().is_some_and(|r| r.is_match(path)) {
            return Err("Unsupported tracked path encoding.".to_owned());
        }
        let is_supported = kind == "blob" && (mode == "100644" || mode == "100755");
        let size = if is_supported {
            size_str.parse::<usize>().unwrap_or(0)
        } else {
            unsupported += 1;
            0
        };
        if is_evidence_protected_path(path) {
            protected += 1;
        }
        entries.insert(
            path.to_owned(),
            EvidenceInputEntry {
                path: path.to_owned(),
                blob: blob.to_owned(),
                mode: mode.to_owned(),
                size,
                category: evidence_category(path).to_owned(),
                operations: Vec::new(),
                inspection: if is_supported {
                    "pending"
                } else {
                    "unsupported"
                }
                .to_owned(),
            },
        );
    }

    for doc in &req.documents {
        let Some(entry) = entries.get(doc) else {
            return Err(
                "Document must be a regular tracked blob at the requested commit.".to_owned(),
            );
        };
        if entry.mode != "100644" && entry.mode != "100755" {
            return Err(
                "Document must be a regular tracked blob at the requested commit.".to_owned(),
            );
        }
    }

    let excludes: Vec<String> = entries
        .iter()
        .filter(|(p, e)| is_evidence_protected_path(p) || e.inspection == "unsupported")
        .map(|(p, _)| format!(":(exclude,literal){p}"))
        .collect();
    if excludes.join(" ").len() > 16_000 {
        return Err("Protected path exclusions exceed the safe query argument budget.".to_owned());
    }

    let mut grep_readers = vec![
        "grep", "--threads=1", "-I", "-l", "-z", "-i", "-E", "-e",
        "readFile|read_text|read_bytes|read_to_string|ReadAllText|Get-Content|open[[:space:]]*\\(|storage::bytes|storage::read|rglob|glob[[:space:]]*\\(|read_dir|walkdir|os\\.walk|readdir|ls-files|ls-tree|include_str!|include_bytes!|doctest|mdx|long_description|markdown|Command::new|subprocess\\.|tauri_build::",
        &req.commit, "--", ".",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<Vec<_>>();
    grep_readers.extend(excludes.iter().cloned());
    let readers = invoke_evidence_git(root_str, &grep_readers, deadline, true)?;

    let mut grep_refs = vec![
        "grep".to_owned(),
        "--threads=1".to_owned(),
        "-I".to_owned(),
        "-l".to_owned(),
        "-z".to_owned(),
        "-i".to_owned(),
        "-F".to_owned(),
    ];
    for doc in &req.documents {
        grep_refs.push("-e".to_owned());
        grep_refs.push(doc.clone());
        let fname = Path::new(doc)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or(doc.as_str());
        grep_refs.push("-e".to_owned());
        grep_refs.push(fname.to_owned());
    }
    grep_refs.push(req.commit.clone());
    grep_refs.push("--".to_owned());
    grep_refs.push(".".to_owned());
    grep_refs.extend(excludes);
    let refs = invoke_evidence_git(root_str, &grep_refs, deadline, true)?;

    let mut candidates = HashSet::new();
    let prefix = format!("{}:", req.commit);
    for buf in [readers, refs] {
        for slice in buf.split(|&b| b == 0) {
            if slice.is_empty() {
                continue;
            }
            let hit = String::from_utf8_lossy(slice);
            let Some(rel) = hit.strip_prefix(&prefix) else {
                return Err("Grep evidence does not belong to the exact commit.".to_owned());
            };
            candidates.insert(rel.to_owned());
        }
    }
    for (p, item) in &entries {
        if Instant::now() >= deadline {
            return Err("Candidate discovery deadline exhausted.".to_owned());
        }
        if item.category != "reader-reference" {
            candidates.insert(p.clone());
        }
    }

    let mut ordered: Vec<String> = candidates.iter().cloned().collect();
    ordered.sort_by(|a, b| {
        let rank = |p: &str| match entries.get(p).map(|e| e.category.as_str()) {
            Some("workflow") => 0u8,
            Some("build-manifest") => 1u8,
            _ => 2u8,
        };
        rank(a).cmp(&rank(b)).then_with(|| a.cmp(b))
    });

    let mut reasons = BTreeSet::from([
        "Arbitrary executable/import/dependency effects are unproved.".to_owned(),
        "Regex discovery is not a complete semantic input analysis.".to_owned(),
    ]);
    let mut partial = false;
    if unsupported > 0 {
        partial = true;
        reasons.insert("Tracked symlink or submodule inputs are unsupported.".to_owned());
    }
    if protected > 0 {
        partial = true;
        reasons.insert("Protected tracked inputs were not inspected.".to_owned());
    }

    let mut inputs = Vec::new();
    let mut inspected = 0usize;
    let mut bytes = 0usize;
    let mut hit_budget = false;

    for path in ordered {
        if Instant::now() >= deadline {
            partial = true;
            reasons.insert("Deadline exhausted; remaining candidate details omitted.".to_owned());
            break;
        }
        if inputs.len() >= MAX_INPUT_DETAILS {
            partial = true;
            reasons.insert(
                "Candidate detail output capped at 5000; remaining candidates counted only."
                    .to_owned(),
            );
            break;
        }
        let Some(mut item) = entries.get(&path).cloned() else {
            return Err("Reader candidate absent from immutable tree inventory.".to_owned());
        };
        if is_evidence_protected_path(&path) {
            continue;
        }
        if item.inspection == "unsupported" {
            inputs.push(item);
            continue;
        }
        if inspected >= max_candidates || bytes + item.size > max_content_bytes {
            partial = true;
            hit_budget = true;
            item.inspection = "budget".to_owned();
            inputs.push(item);
            continue;
        }
        match invoke_evidence_git(
            root_str,
            &["cat-file".into(), "blob".into(), item.blob.clone()],
            deadline,
            false,
        )
        .and_then(|raw| {
            if raw.len() != item.size {
                return Err("Blob text length differs from immutable tree size.".to_owned());
            }
            String::from_utf8(raw).map_err(|_| "Invalid UTF-8 blob.".to_owned())
        }) {
            Ok(text) => {
                bytes += item.size;
                inspected += 1;
                let (ops, trunc) = scan_evidence_operations(&text, &item.category, deadline);
                item.operations = ops;
                item.inspection = "inspected".to_owned();
                if let Some(stop) = trunc {
                    partial = true;
                    item.inspection = "partial".to_owned();
                    let reason = match stop {
                        scanner::ScanStop::Deadline => "Operation evidence deadline exhausted.",
                        scanner::ScanStop::OperationLimit => {
                            "Operation evidence truncated at 1000 entries for one input."
                        }
                    };
                    reasons.insert(reason.to_owned());
                }
            }
            Err(_) => {
                partial = true;
                item.inspection = "unavailable".to_owned();
                reasons.insert("One or more candidate blobs could not be read within strict encoding/query bounds.".to_owned());
            }
        }
        inputs.push(item);
    }
    if hit_budget {
        reasons.insert(
            "Inspection budget exhausted; candidates retained without discharging them.".to_owned(),
        );
    }

    let discovery = if partial { "partial" } else { "complete" }.to_owned();
    let coverage = json!({
        "treeEntries": entries.len(),
        "candidates": candidates.len(),
        "inspected": inspected,
        "contentBytes": bytes,
        "protectedInputs": protected,
        "unsupportedInputs": unsupported,
    });
    let report = json!({
        "schema": 1,
        "toolVersion": 1,
        "commit": req.commit,
        "tree": tree_id,
        "generatedUtc": Utc::now().utc_nanos(),
        "verdict": "UNKNOWN",
        "gateWaived": false,
        "discovery": discovery,
        "documents": req.documents,
        "coverage": coverage,
        "limits": {
            "timeoutSeconds": timeout_secs,
            "querySeconds": 5,
            "queryOutputBytes": MAX_QUERY_OUTPUT_BYTES,
            "maxContentBytes": max_content_bytes,
            "maxCandidates": max_candidates,
            "workers": 1,
        },
        "unresolved": reasons.into_iter().collect::<Vec<_>>(),
        "inputs": inputs,
    });

    let serialized = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    if serialized.len() > MAX_REPORT_BYTES {
        return Err("Serialized report exceeds the 16 MiB publication limit.".to_owned());
    }

    let Some(parent) = result_abs.parent() else {
        return Err("Missing result parent directory.".to_owned());
    };
    assert_physical_path(parent)?;
    let temp = parent.join(format!(
        ".ci-input-evidence-{}.tmp",
        Uuid::new_v4().simple()
    ));
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&temp)
            .map_err(|e| e.to_string())?;
        f.write_all(serialized.as_bytes())
            .map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| e.to_string())?;
    }
    if result_abs.exists() {
        let _ = fs::remove_file(&temp);
        return Err("Output already exists; existing evidence will not be overwritten.".to_owned());
    }
    if let Err(e) = fs::rename(&temp, result_abs) {
        let _ = fs::remove_file(&temp);
        return Err(e.to_string());
    }

    let exit_code = if discovery == "complete" { 0 } else { 2 };
    audit.write_event(
        "evidence-complete",
        json!({
            "commit": req.commit,
            "discovery": discovery,
            "verdict": "UNKNOWN",
            "coverage": coverage,
            "exitCode": exit_code,
        }),
    );

    Ok(CiEvidenceOutcome {
        exit_code,
        discovery: discovery.clone(),
        message: format!(
            "Evidence report written; discovery={discovery}; verdict=UNKNOWN; no carryover or CI success was granted."
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protected_paths_and_categories_match_contract() {
        assert!(is_evidence_protected_path(".ai/memory.md"));
        assert!(is_evidence_protected_path("foo/secrets.md"));
        assert!(is_evidence_protected_path("certs/dev.pem"));
        assert!(!is_evidence_protected_path("README.md"));
        assert_eq!(evidence_category(".github/workflows/ci.yml"), "workflow");
        assert_eq!(evidence_category("crates/Cargo.toml"), "build-manifest");
        assert_eq!(evidence_category("docs/guide.md"), "reader-reference");
    }
}
