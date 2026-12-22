//! Immutable-tree Git query runner and operation scanner for `ci_tools::evidence`.

use crate::path_canonical::trim_trailing_dir_sep;
use regex::Regex;
use serde::Serialize;
use std::io::Read;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::OnceLock;
use std::thread;
use std::time::{Duration, Instant};

pub const MAX_QUERY_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
const MAX_OPS_PER_FILE: usize = 1000;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceOperation {
    pub line: usize,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct EvidenceInputEntry {
    pub path: String,
    pub blob: String,
    pub mode: String,
    pub size: usize,
    pub category: String,
    pub operations: Vec<EvidenceOperation>,
    pub inspection: String,
}

pub fn is_evidence_protected_path(path: &str) -> bool {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(^|/)(\.ai|\.specify|specs|plans|\.claude|\.codex|\.kiro|\.agents|\.cursor|\.cline|graphify-out|\.codebase-memory|\.ignoreme|secrets\.md|explain-AI\.md|CLAUDE\.md|AGENTS\.md|reference\.md|\.env(?:\.[^/]+)?)(/|$)|\.(pem|key|pfx|p12)$",
        )
        .ok()
    })
    .as_ref()
    .is_some_and(|re| re.is_match(path))
}

pub(crate) fn is_path_inside(candidate: &Path, root: &str) -> bool {
    let cand_str = trim_trailing_dir_sep(&candidate.to_string_lossy());
    if crate::path_canonical::paths_equal_platform(&cand_str, root) {
        return true;
    }
    let sep = if cfg!(windows) { '\\' } else { '/' };
    let norm_root = if cfg!(windows) {
        root.replace('/', "\\").to_ascii_lowercase()
    } else {
        root.to_owned()
    };
    let norm_cand = if cfg!(windows) {
        cand_str.replace('/', "\\").to_ascii_lowercase()
    } else {
        cand_str
    };
    let prefix = if norm_root.ends_with(sep) {
        norm_root
    } else {
        format!("{norm_root}{sep}")
    };
    norm_cand.starts_with(&prefix)
}

pub(crate) fn invoke_evidence_git(
    repo_root: &str,
    args: &[String],
    deadline: Instant,
    allow_exit_1: bool,
) -> Result<Vec<u8>, String> {
    let now = Instant::now();
    if now >= deadline {
        return Err("Evidence deadline exhausted.".to_owned());
    }
    let timeout = deadline
        .saturating_duration_since(now)
        .min(Duration::from_secs(5));
    let mut full_args = vec![
        "--no-lazy-fetch".to_owned(),
        "--no-replace-objects".to_owned(),
        "-c".to_owned(),
        "core.quotePath=false".to_owned(),
        "-c".to_owned(),
        "color.ui=false".to_owned(),
        "-c".to_owned(),
        "core.fsmonitor=false".to_owned(),
        "-c".to_owned(),
        "core.pager=cat".to_owned(),
        "-C".to_owned(),
        repo_root.to_owned(),
    ];
    full_args.extend(args.iter().cloned());

    let mut child = Command::new("git")
        .args(&full_args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .spawn()
        .map_err(|e| format!("Git evidence query failed: {e}"))?;

    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let out_handle = thread::spawn(move || read_bounded_pipe(out_pipe, MAX_QUERY_OUTPUT_BYTES));
    let err_handle = thread::spawn(move || read_bounded_pipe(err_pipe, 65_536));

    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(st)) => break st,
            Ok(None) => {
                if started.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("Bounded Git query timed out.".to_owned());
                }
                thread::sleep(Duration::from_millis(20));
            }
            Err(_) => {
                let _ = child.kill();
                return Err("Git evidence query failed.".to_owned());
            }
        }
    };

    let (stdout_bytes, overflowed) = out_handle.join().unwrap_or((Vec::new(), false));
    let _ = err_handle.join();
    if overflowed {
        return Err("Git query output exceeds 16 MiB.".to_owned());
    }
    let code = status.code().unwrap_or(1);
    if code != 0 && !(allow_exit_1 && code == 1) {
        return Err("Git evidence query failed.".to_owned());
    }
    Ok(stdout_bytes)
}

fn read_bounded_pipe<R: Read>(mut pipe: Option<R>, limit: usize) -> (Vec<u8>, bool) {
    let Some(ref mut r) = pipe else {
        return (Vec::new(), false);
    };
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    while let Ok(n) = r.read(&mut buf) {
        if n == 0 {
            break;
        }
        if out.len() + n > limit {
            return (out, true);
        }
        out.extend_from_slice(&buf[..n]);
    }
    (out, false)
}

pub(crate) fn evidence_category(path: &str) -> &'static str {
    static WF_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static BM_RE: OnceLock<Option<Regex>> = OnceLock::new();
    if WF_RE
        .get_or_init(|| Regex::new(r"^\.github/workflows/[^/]+\.ya?ml$").ok())
        .as_ref()
        .is_some_and(|r| r.is_match(path))
    {
        "workflow"
    } else if BM_RE
        .get_or_init(|| {
            Regex::new(r"(^|/)(Cargo\.(toml|lock)|package(?:-lock)?\.json|[^/]*config\.[^/]+|build\.rs|requirements[^/]*\.txt|pyproject\.toml|CMakeLists\.txt|Makefile)$").ok()
        })
        .as_ref()
        .is_some_and(|r| r.is_match(path))
    {
        "build-manifest"
    } else {
        "reader-reference"
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ScanStop {
    Deadline,
    OperationLimit,
}

pub(crate) fn scan_evidence_operations(
    text: &str,
    category: &str,
    deadline: Instant,
) -> (Vec<EvidenceOperation>, Option<ScanStop>) {
    static PATTERNS: OnceLock<Vec<(&'static str, Option<Regex>)>> = OnceLock::new();
    static WF_CMD: OnceLock<Option<Regex>> = OnceLock::new();
    static WF_ACT: OnceLock<Option<Regex>> = OnceLock::new();

    let base = PATTERNS.get_or_init(|| {
        vec![
            ("file-read", Regex::new(r"readFile|read_text|read_bytes|read_to_string|ReadAllText|Get-Content|\bopen\s*\(|fopen|ifstream|File\.read|File\.Read|storage::bytes|storage::read").ok()),
            ("path-discovery", Regex::new(r"rglob\s*\(|glob\s*\(|read_dir|walkdir|os\.walk|readdir|ls-files|ls-tree|import\.meta\.glob").ok()),
            ("embedded-input", Regex::new(r"include_str!|include_bytes!|\binclude!|doctest|mdx|markdown-loader|md-loader|long_description|readme\s*=").ok()),
            ("external-execution", Regex::new(r"Command::new|subprocess\.|Start-Process|Invoke-OwnedProcess|tauri_build::|\b(?:exec|spawn)\s*\(").ok()),
            ("dependency-declaration", Regex::new(r#"\[.*dependencies\]|"(?:devDependencies|dependencies|scripts)"\s*:|^\s*(?:requires|build-backend)\s*="#).ok()),
        ]
    });
    let wf_cmd = WF_CMD.get_or_init(|| Regex::new(r"^\s*-?\s*run\s*:").ok());
    let wf_act = WF_ACT.get_or_init(|| Regex::new(r"^\s*-?\s*uses\s*:").ok());

    let mut ops = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if Instant::now() >= deadline {
            return (ops, Some(ScanStop::Deadline));
        }
        for (kind, re_opt) in base {
            if re_opt.as_ref().is_some_and(|re| re.is_match(line)) {
                if ops.len() >= MAX_OPS_PER_FILE {
                    return (ops, Some(ScanStop::OperationLimit));
                }
                ops.push(EvidenceOperation {
                    line: idx + 1,
                    kind: (*kind).to_owned(),
                });
            }
        }
        if category == "workflow" {
            for (kind, re_opt) in [("workflow-command", wf_cmd), ("workflow-action", wf_act)] {
                if re_opt.as_ref().is_some_and(|re| re.is_match(line)) {
                    if ops.len() >= MAX_OPS_PER_FILE {
                        return (ops, Some(ScanStop::OperationLimit));
                    }
                    ops.push(EvidenceOperation {
                        line: idx + 1,
                        kind: kind.to_owned(),
                    });
                }
            }
        }
    }
    (ops, None)
}

#[cfg(test)]
#[path = "../../../tests/coverage_cases/evidence_scanner.rs"]
mod coverage_evidence_scanner;
