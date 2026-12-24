//! Port of `hooks/Test-Temp-Cleanup/Test-Temp-Cleanup.ps1` + `_cleanuprecord.ps1` + `_sessionstate.ps1`.
//! Strictly read-only over project files — never deletes or modifies project content.

pub mod discovery;
pub mod git_state;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use nhm_core::clock::Utc;
use nhm_core::git_meta::get_repo_state_fingerprint;
use nhm_core::hash::short_hash;
use nhm_core::json_io::{read_json_file, write_json_file_atomic};
use nhm_core::paths::{is_path_inside, normalize_path};
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use serde_json::{Value, json};

use crate::common::{
    GateReceiptGuard, StopTarget, message_output, read_hook_env_for, silent_output,
    stop_block_output, test_stop_stand_down,
};

use discovery::{
    CLEANUP_EXTRA_NAME_MAX_COUNT, get_candidate_size, get_cleanup_scan, test_candidate_name_token,
};
use git_state::get_git_candidate_state_table;

const CLEANUP_RESULT_SCHEMA_VERSION: i64 = 3;
const CLEANUP_RESULT_PRODUCER_GENERATION: i64 = 3;
const COVERAGE_CAUSES: &[&str] = &[
    "max-scan-entries-reached",
    "max-scan-depth-reached",
    "directory-unreadable",
    "candidate-metadata-unreadable",
    "classification-incomplete",
    "extra-names-unsupported",
];
const EVIDENCE_CAUSES: &[&str] = &[
    "git-state-unknown",
    "baseline-missing",
    "baseline-session-mismatch",
];

struct BaselineSnapshotEntry {
    size_bytes: String,
    size_bounded: bool,
    modified_utc: String,
}

struct FindingRow {
    rel_path: String,
    classification: &'static str,
    type_label: &'static str,
    existed_at_start: &'static str,
    session_delta: &'static str,
    git_state: String,
    link_state: &'static str,
    size_text: String,
    match_reason: &'static str,
    review_reason: &'static str,
}

pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let receipt = GateReceiptGuard::start(input, "Test-Temp-Cleanup");
    let event_name = input
        .hook_event_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("SessionStart");
    let cwd = input.cwd.as_deref().unwrap_or("").trim();
    if cwd.is_empty() || !Path::new(cwd).is_dir() {
        return receipt.finish(silent_output(event_name, client));
    }
    let project_root = normalize_path(cwd);
    let session_id = input.session_id.as_deref().unwrap_or("").to_owned();

    let cfg = read_hook_env_for("Test-Temp-Cleanup");
    let read_int = |k: &str, def: usize, min: usize, max: usize| -> usize {
        cfg.get(k)
            .and_then(|v| v.parse::<usize>().ok())
            .filter(|&v| (min..=max).contains(&v))
            .unwrap_or(def)
    };
    let max_entries = read_int("MAX_SCAN_ENTRIES", 15_000, 1, 1_000_000);
    let max_depth = read_int("MAX_SCAN_DEPTH", 12, 1, 64);
    let max_findings = read_int("MAX_FINDINGS", 20, 1, 1000);
    let enable_subagent_stop = cfg.get("ENABLE_SUBAGENT_STOP").map(String::as_str) == Some("true");

    let mut extra_truncated = false;
    let select_bounded = |key: &str, truncated: &mut bool| -> Vec<String> {
        let Some(raw) = cfg.get(key) else {
            return Vec::new();
        };
        let parts: Vec<&str> = raw.split(';').collect();
        let non_empty = parts.iter().filter(|s| !s.trim().is_empty()).count();
        let mut accepted: Vec<String> = parts
            .iter()
            .map(|s| s.trim())
            .filter(|t| test_candidate_name_token(t))
            .map(str::to_owned)
            .collect();
        if accepted.len() < non_empty {
            *truncated = true;
        }
        if accepted.len() > CLEANUP_EXTRA_NAME_MAX_COUNT {
            *truncated = true;
            accepted.truncate(CLEANUP_EXTRA_NAME_MAX_COUNT);
        }
        accepted
    };
    let extra_candidates = select_bounded("EXTRA_CANDIDATE_NAMES", &mut extra_truncated);
    let extra_reviews = select_bounded("EXTRA_REVIEW_NAMES", &mut extra_truncated);

    if event_name != "SessionStart"
        && event_name != "Stop"
        && !(event_name == "SubagentStop" && enable_subagent_stop)
    {
        return receipt.finish(silent_output(event_name, client));
    }
    let state_dir = nhm_core::guarded_identity::state_dir(dirs::data_local_dir);
    let project_key = nhm_protocol::stop_ledger::get_local_project_key(&project_root);
    let (baseline_path, hook_state_path) =
        resolve_session_paths(&state_dir, &project_key, &session_id);
    let result_path = state_dir.join(format!("TestTempCleanup-result-{project_key}.json"));

    if event_name == "SessionStart" {
        if baseline_path.exists() {
            return receipt.finish(silent_output(event_name, client));
        }
        let git_available = is_git_work_tree(&project_root);
        let scan = get_cleanup_scan(
            Path::new(&project_root),
            &extra_candidates,
            &extra_reviews,
            max_entries,
            max_depth,
        );
        let mut causes = scan.partial_causes;
        let rel_paths = collect_rel_paths(&scan.candidates, &project_root);
        let state_table = get_git_candidate_state_table(&project_root, &rel_paths, git_available);
        let mut records = Vec::new();
        for c in &scan.candidates {
            if !is_path_inside(&c.path, &project_root) {
                continue;
            }
            let rel = rel_from_root(&c.path, &project_root);
            let size = get_candidate_size(Path::new(&c.path), c.is_dir, c.is_link);
            if !size.ok {
                causes.insert("candidate-metadata-unreadable".to_owned());
            }
            let modified_utc = match fs::symlink_metadata(&c.path).and_then(|m| m.modified()) {
                Ok(t) => Utc::from(t).to_rfc3339(),
                Err(_) => {
                    causes.insert("candidate-metadata-unreadable".to_owned());
                    String::new()
                }
            };
            let git_state = state_table
                .get(&rel)
                .cloned()
                .unwrap_or_else(|| "unknown".to_owned());
            if git_state == "unknown" {
                causes.insert("git-state-unknown".to_owned());
            }
            records.push(json!({
                "relPath": rel,
                "kind": c.kind,
                "isDir": c.is_dir,
                "isLink": c.is_link,
                "sizeBytes": size.bytes,
                "sizeBounded": size.bounded,
                "modifiedUtc": modified_utc,
                "gitState": git_state,
            }));
        }
        let all_causes: Vec<String> = causes.into_iter().collect();
        let baseline = json!({
            "schema": 1,
            "sessionId": session_id,
            "projectKey": project_key,
            "repoStateFingerprint": get_repo_state_fingerprint(&project_root),
            "scanComplete": all_causes.is_empty(),
            "partialCauses": all_causes,
            "timestampUtc": Utc::now().to_rfc3339(),
            "candidates": records,
        });
        if let Err(error) = publish_baseline_atomic(&baseline, &baseline_path) {
            eprintln!("Cleanup baseline publication skipped: {error}");
        }
        return receipt.finish(silent_output(event_name, client));
    }

    if test_stop_stand_down(input, "Test-Temp-Cleanup") {
        return receipt.finish(silent_output(event_name, client));
    }
    let git_available = is_git_work_tree(&project_root);
    let baseline = read_json_file(baseline_path.to_string_lossy().into_owned()).ok();
    let mut baseline_map: HashMap<String, BaselineSnapshotEntry> = HashMap::new();
    let mut baseline_available = false;
    let mut causes: BTreeSet<String> = BTreeSet::new();

    if let Some(ref base) = baseline {
        if base.get("sessionId").and_then(Value::as_str) != Some(session_id.as_str())
            || session_id.is_empty()
        {
            causes.insert("baseline-session-mismatch".to_owned());
        } else if base.get("projectKey").and_then(Value::as_str) != Some(project_key.as_str())
            || base.get("schema").is_some_and(|v| v.as_u64() != Some(1))
            || base.get("scanComplete").and_then(Value::as_bool) != Some(true)
            || base
                .get("partialCauses")
                .and_then(Value::as_array)
                .is_none_or(|causes| !causes.is_empty())
            || base.get("candidates").and_then(Value::as_array).is_none()
        {
            causes.insert("classification-incomplete".to_owned());
        } else {
            baseline_available = true;
            if let Some(cands) = base.get("candidates").and_then(Value::as_array) {
                for rec in cands {
                    let rp = rec.get("relPath").and_then(Value::as_str).unwrap_or("");
                    let key = if cfg!(windows) {
                        rp.to_lowercase()
                    } else {
                        rp.to_owned()
                    };
                    let valid_path = !rp.is_empty()
                        && !Path::new(rp).is_absolute()
                        && !rp.contains(':')
                        && !rp
                            .split(['/', '\\'])
                            .any(|part| matches!(part, "" | "." | ".."));
                    if valid_path
                        && rec.get("sizeBytes").and_then(Value::as_i64).is_some()
                        && rec.get("sizeBounded").and_then(Value::as_bool).is_some()
                        && rec
                            .get("modifiedUtc")
                            .and_then(Value::as_str)
                            .is_some_and(|s| Utc::parse_from_rfc3339(s).is_ok())
                        && rec.get("kind").and_then(Value::as_str).is_some()
                        && rec.get("isDir").and_then(Value::as_bool).is_some()
                        && rec.get("isLink").and_then(Value::as_bool).is_some()
                        && !baseline_map.contains_key(&key)
                    {
                        baseline_map.insert(
                            key,
                            BaselineSnapshotEntry {
                                size_bytes: rec
                                    .get("sizeBytes")
                                    .map(|v| {
                                        v.as_str()
                                            .map(str::to_owned)
                                            .unwrap_or_else(|| v.to_string())
                                    })
                                    .unwrap_or_default(),
                                size_bounded: rec.get("sizeBounded").and_then(Value::as_bool)
                                    == Some(true),
                                modified_utc: rec
                                    .get("modifiedUtc")
                                    .and_then(Value::as_str)
                                    .unwrap_or("")
                                    .to_owned(),
                            },
                        );
                    } else {
                        baseline_available = false;
                        causes.insert("classification-incomplete".to_owned());
                    }
                }
            }
            if let Some(pc) = base.get("partialCauses").and_then(Value::as_array) {
                for cause in pc {
                    if let Some(s) = cause.as_str()
                        && COVERAGE_CAUSES.contains(&s)
                    {
                        causes.insert("classification-incomplete".to_owned());
                    }
                }
            }
        }
    } else {
        causes.insert("baseline-missing".to_owned());
    }

    let hook_state = read_json_file(hook_state_path.to_string_lossy().into_owned()).ok();
    let mut last_evidence_fp = String::new();
    let mut previously_reported: HashSet<String> = HashSet::new();
    if let Some(ref hs) = hook_state
        && hs.get("sessionId").and_then(Value::as_str) == Some(session_id.as_str())
        && !session_id.is_empty()
    {
        last_evidence_fp = hs
            .get("evidenceFingerprint")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_owned();
        if let Some(arr) = hs.get("reportedDisposable").and_then(Value::as_array) {
            for item in arr {
                if let Some(s) = item.as_str()
                    && !s.trim().is_empty()
                {
                    previously_reported.insert(s.to_owned());
                }
            }
        }
    }

    if extra_truncated {
        causes.insert("extra-names-unsupported".to_owned());
    }
    let scan_started_utc = Utc::now().to_rfc3339();
    let scan = get_cleanup_scan(
        Path::new(&project_root),
        &extra_candidates,
        &extra_reviews,
        max_entries,
        max_depth,
    );
    for c in scan.partial_causes {
        causes.insert(c);
    }

    let rel_paths = collect_rel_paths(&scan.candidates, &project_root);
    let state_table = get_git_candidate_state_table(&project_root, &rel_paths, git_available);
    let mut findings: Vec<FindingRow> = Vec::new();
    for c in &scan.candidates {
        if !is_path_inside(&c.path, &project_root) {
            continue;
        }
        let rel = rel_from_root(&c.path, &project_root);
        if rel.is_empty() {
            continue;
        }
        let size = get_candidate_size(Path::new(&c.path), c.is_dir, c.is_link);
        let mut metadata_ok = size.ok;
        let modified_utc = match fs::symlink_metadata(&c.path).and_then(|m| m.modified()) {
            Ok(t) => Utc::from(t).to_rfc3339(),
            Err(_) => {
                metadata_ok = false;
                String::new()
            }
        };
        if !metadata_ok {
            causes.insert("candidate-metadata-unreadable".to_owned());
        }
        let git_state = state_table
            .get(&rel)
            .cloned()
            .unwrap_or_else(|| "unknown".to_owned());
        if git_state == "unknown" {
            causes.insert("git-state-unknown".to_owned());
        }

        let (existed_at_start, session_delta) = if baseline_available {
            let key = if cfg!(windows) {
                rel.to_lowercase()
            } else {
                rel.clone()
            };
            if let Some(before) = baseline_map.get(&key) {
                let delta = if before.modified_utc != modified_utc {
                    "modified"
                } else if before.size_bounded || size.bounded {
                    "unknown"
                } else if before.size_bytes != size.bytes.to_string() {
                    "modified"
                } else {
                    "unchanged"
                };
                ("yes", delta)
            } else {
                ("no", "appeared")
            }
        } else {
            ("unknown", "unknown")
        };

        let classification = if !metadata_ok {
            "partial-or-unreadable"
        } else if c.is_link {
            "protected"
        } else if git_state == "unknown" {
            "unknown-git-state"
        } else if git_state == "tracked" || git_state == "staged" {
            "protected"
        } else if matches!(c.kind, "review-dir" | "review-file") {
            "review-or-diagnostic"
        } else if !baseline_available || existed_at_start == "yes" {
            "ambiguous"
        } else if matches!(c.kind, "task-created-dir" | "task-created-file") {
            if session_delta == "appeared" {
                "likely-disposable"
            } else {
                "ambiguous"
            }
        } else {
            "likely-disposable"
        };

        let size_text = if size.bytes >= 0 && metadata_ok {
            if size.bounded {
                format!(">={}", size.bytes)
            } else {
                size.bytes.to_string()
            }
        } else {
            "unknown".to_owned()
        };

        findings.push(FindingRow {
            rel_path: rel,
            classification,
            type_label: candidate_type_label(c.kind),
            existed_at_start,
            session_delta,
            git_state,
            link_state: if c.is_link { "reparse-point" } else { "none" },
            size_text,
            match_reason: match_reason(c.kind),
            review_reason: review_reason(classification),
        });
    }

    findings.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    let all_causes: Vec<String> = causes.into_iter().collect();
    let coverage_causes: Vec<&str> = all_causes
        .iter()
        .map(String::as_str)
        .filter(|c| COVERAGE_CAUSES.contains(c))
        .collect();
    let evidence_causes: Vec<&str> = all_causes
        .iter()
        .map(String::as_str)
        .filter(|c| EVIDENCE_CAUSES.contains(c))
        .collect();
    let mut disposable_now: Vec<String> = findings
        .iter()
        .filter(|f| f.classification == "likely-disposable")
        .map(|f| f.rel_path.clone())
        .collect();
    disposable_now.sort();
    let residue_now: Vec<&str> = disposable_now
        .iter()
        .map(String::as_str)
        .filter(|p| previously_reported.contains(*p))
        .collect();
    let review_count = findings
        .iter()
        .filter(|f| {
            matches!(
                f.classification,
                "likely-disposable" | "review-or-diagnostic" | "ambiguous"
            )
        })
        .count();

    let category = if !coverage_causes.is_empty() {
        "partial"
    } else if !evidence_causes.is_empty() {
        "unknown"
    } else if !residue_now.is_empty() {
        "residue-confirmed"
    } else if review_count > 0 {
        "review-required"
    } else {
        "clean"
    };

    let mut ev_parts = vec![
        format!("p={project_key}"),
        format!("s={session_id}"),
        format!("complete={}", all_causes.is_empty()),
        format!("causes={}", all_causes.join(",")),
        format!("cat={category}"),
    ];
    for f in &findings {
        ev_parts.push(format!(
            "c={}~{}~{}~{}~{}~{}~{}",
            f.rel_path,
            f.classification,
            f.git_state,
            f.existed_at_start,
            f.session_delta,
            f.link_state,
            short_hash(&format!("{}|{}", f.size_text, f.type_label))
        ));
    }
    let evidence_fp = short_hash(&ev_parts.join("|"));

    let record = json!({
        "schemaVersion": CLEANUP_RESULT_SCHEMA_VERSION,
        "producerGeneration": CLEANUP_RESULT_PRODUCER_GENERATION,
        "sessionId": session_id,
        "fingerprint": get_repo_state_fingerprint(&project_root),
        "category": category,
        "scanComplete": all_causes.is_empty(),
        "partialCauses": all_causes,
        "candidateCount": findings.len(),
        "reviewCount": review_count,
        "residueCount": residue_now.len(),
        "evidenceFingerprint": evidence_fp,
        "scanStartedUtc": scan_started_utc,
        "extraCandidateNames": extra_candidates,
        "extraReviewNames": extra_reviews,
        "timestampUtc": Utc::now().to_rfc3339(),
    });
    let _ = write_json_file_atomic(record, result_path.to_string_lossy().into_owned());
    if matches!(category, "clean" | "partial" | "unknown") || evidence_fp == last_evidence_fp {
        return receipt.finish(silent_output(event_name, client));
    }

    let mut lines = Vec::new();
    let blocking = if category == "residue-confirmed" {
        let preview: Vec<&str> = residue_now.iter().copied().take(max_findings).collect();
        lines.push(format!(
            "Read-only candidates: {} prior residue still present:{}.",
            residue_now.len(),
            preview.join(", ")
        ));
        lines.push("Prove disposal safety or retain/reason, detector!=authority.".to_owned());
        true
    } else {
        lines.push(format!(
            "Read-only candidates: {review_count} project candidates: review required."
        ));
        false
    };
    if !findings.is_empty() {
        lines.push("Metadata only, no content:".to_owned());
        for f in findings.iter().take(max_findings) {
            lines.push(format!(
                "  {} | class={} | type={} | at-session-start={} | during-session={} | git={} | link={} | size={} | matched={} | needs-review={}",
                f.rel_path,
                f.classification,
                f.type_label,
                f.existed_at_start,
                f.session_delta,
                f.git_state,
                f.link_state,
                f.size_text,
                f.match_reason,
                f.review_reason
            ));
        }
        if findings.len() > max_findings {
            lines.push(format!(
                "  ... +{} more (MAX_FINDINGS cap).",
                findings.len() - max_findings
            ));
        }
    }
    let cov = if all_causes.is_empty() {
        "complete".to_owned()
    } else {
        format!("PARTIAL - {}", all_causes.join(", "))
    };
    lines.push(format!("Scan coverage: {cov}"));
    for inst in [
        "Inspect before deletion.",
        "Name != ownership.",
        "Keep tracked/staged/linked/diagnostic/ambiguous/protected/user data.",
        "Delete only independently proven disposable project residue.",
        "Agent tools only; hook never deletes.",
        "After fast local checks, clean ONLY project-local temp/test scratch files; leave Rust Build Cache\\windows to RustCacheSweepWeekly (>14d) — scoped cargo clean -p <pkg> after --dry-run is optional/on-demand only (never bare cargo clean or wiping shared G: caches).",
        "Uncertain: retain/report.",
    ] {
        lines.push(inst.to_owned());
    }
    let msg = lines.join("\n");
    let mut output = if blocking {
        stop_block_output(
            input,
            StopTarget {
                hook_name: "Test-Temp-Cleanup",
                event_name,
                finding_fingerprint: &evidence_fp,
                condition: "test-cache-residue",
            },
            msg,
            &cfg,
            client,
        )
    } else {
        message_output(
            event_name,
            HookResultKind::Advisory,
            "Test-Temp-Cleanup",
            msg,
            client,
        )
    };
    if matches!(
        output.kind,
        HookResultKind::Advisory | HookResultKind::Block
    ) {
        previously_reported.extend(
            findings
                .iter()
                .take(max_findings)
                .filter(|f| f.classification == "likely-disposable")
                .map(|f| f.rel_path.clone()),
        );
        let report_state = json!({
            "sessionId": session_id,
            "evidenceFingerprint": evidence_fp,
            "reportedDisposable": previously_reported,
            "category": category,
            "updatedUtc": Utc::now().to_rfc3339(),
        });
        output = output.with_delivery_marker(Some((hook_state_path, report_state.to_string())));
    }
    receipt.finish(output)
}

fn resolve_session_paths(
    state_dir: &Path,
    project_key: &str,
    session_id: &str,
) -> (PathBuf, PathBuf) {
    let legacy_base = state_dir.join(format!("TestTempCleanup-baseline-{project_key}.json"));
    let legacy_state = state_dir.join(format!("TestTempCleanup-state-{project_key}.json"));
    if session_id.trim().is_empty() {
        return (legacy_base, legacy_state);
    }
    let sk = short_hash(session_id);
    let bp = state_dir.join(format!("TestTempCleanup-baseline-{project_key}-{sk}.json"));
    let sp = state_dir.join(format!("TestTempCleanup-state-{project_key}-{sk}.json"));
    if !bp.exists()
        && let Ok(doc) = read_json_file(legacy_base.to_string_lossy().into_owned())
        && doc.get("sessionId").and_then(Value::as_str) == Some(session_id)
    {
        return (legacy_base, sp);
    }
    (bp, sp)
}

fn publish_baseline_atomic(value: &Value, path: &Path) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "Invalid baseline target.".to_owned())?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    let mut temp = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    serde_json::to_writer_pretty(&mut temp, value).map_err(|e| e.to_string())?;
    temp.flush().map_err(|e| e.to_string())?;
    match temp.persist_noclobber(path) {
        Ok(_) => Ok(()),
        Err(error) if error.error.kind() == std::io::ErrorKind::AlreadyExists => {
            let winner = read_json_file(path.to_string_lossy().into_owned())?;
            if winner.is_object()
                && winner.get("projectKey") == value.get("projectKey")
                && winner.get("sessionId") == value.get("sessionId")
                && winner.get("schema") == value.get("schema")
                && winner
                    .get("scanComplete")
                    .and_then(Value::as_bool)
                    .is_some()
                && winner.get("candidates").and_then(Value::as_array).is_some()
            {
                Ok(())
            } else {
                Err("Competing cleanup baseline cannot be verified.".to_owned())
            }
        }
        Err(error) => Err(error.to_string()),
    }
}

fn collect_rel_paths(cands: &[discovery::CandidateEntry], root: &str) -> Vec<String> {
    cands
        .iter()
        .filter(|c| is_path_inside(&c.path, root))
        .map(|c| rel_from_root(&c.path, root))
        .filter(|r| !r.is_empty())
        .collect()
}

fn rel_from_root(path: &str, root: &str) -> String {
    normalize_path(path)
        .strip_prefix(&normalize_path(root))
        .unwrap_or(path)
        .trim_start_matches(['\\', '/'])
        .to_owned()
}

fn is_git_work_tree(root: &str) -> bool {
    Command::new("git")
        .args(["-C", root, "rev-parse", "--is-inside-work-tree"])
        .output()
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true")
}

fn candidate_type_label(kind: &str) -> &'static str {
    match kind {
        "cache-dir" => "test-cache-dir",
        "task-created-dir" => "task-created-cache-dir",
        "review-dir" => "review-artifact-dir",
        "task-created-file" => "task-created-bytecode-file",
        "review-file" => "review-artifact-file",
        _ => "unrecognized",
    }
}

fn match_reason(kind: &str) -> &'static str {
    match kind {
        "cache-dir" => "test cache/temp",
        "task-created-dir" => "task-created bytecode",
        "review-dir" => "diagnostic/review dir",
        "task-created-file" => "compiled bytecode",
        "review-file" => "coverage/report",
        _ => "unrecognized",
    }
}

fn review_reason(classification: &str) -> &'static str {
    match classification {
        "likely-disposable" => "verify, then delete",
        "review-or-diagnostic" => "retain unless unneeded",
        "protected" => "tracked/staged/link: keep",
        "ambiguous" => "unknown: keep/report",
        "unknown-git-state" => "git unknown: keep/report",
        "partial-or-unreadable" => "unreadable: keep/report",
        _ => "retain/report",
    }
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/temp_cleanup.rs"]
mod coverage_temp_cleanup;
