use std::collections::HashSet;

use chrono::{DateTime, Duration, Utc};
use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize};

/// A single GitHub Actions workflow run cited in a `ci-green` provenance record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CiRun {
    #[serde(deserialize_with = "deserialize_id_like")]
    pub id: String,
    #[serde(deserialize_with = "deserialize_id_like")]
    pub attempt: String,
    #[serde(deserialize_with = "deserialize_id_like")]
    pub workflow_id: String,
    pub path: String,
    pub event: String,
    pub branch: String,
    pub completed_utc: String,
}

/// Verified docs-only carryover notice (never excuses a failed test or proves CI).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CiCarryoverProof {
    pub schema: i64,
    pub sha: String,
    pub parent: String,
    pub outcome: String,
    pub repository: String,
    pub source_fingerprint: String,
    pub observed_utc: String,
}

/// Verified `ci-green` provenance payload for a specific repository commit SHA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CiProvenanceProof {
    pub schema: i64,
    pub repository: String,
    pub sha: String,
    pub outcome: String,
    pub workload_fingerprint: String,
    pub source_fingerprint: String,
    pub observed_utc: String,
    pub completed_utc: String,
    #[serde(default)]
    pub circle_ci_completed_utc: Option<String>,
    pub runs: Vec<CiRun>,
}

fn deserialize_id_like<'de, D>(deserializer: D) -> Result<String, D::Error>
where
    D: Deserializer<'de>,
{
    let val = serde_json::Value::deserialize(deserializer)?;
    match val {
        serde_json::Value::String(s) => Ok(s),
        serde_json::Value::Number(n) => {
            if let Some(u) = n.as_u64() {
                Ok(u.to_string())
            } else {
                Ok(String::new())
            }
        }
        _ => Ok(String::new()),
    }
}

/// Parses an explicit-offset timestamp string into UTC (`DateTime<Utc>`).
///
/// Rejects strings lacking an explicit `Z` or `[+-]HH:MM` offset so naive local
/// timestamps are never treated as UTC CI proof.
pub fn convert_to_ci_utc_time(value: &str) -> Option<DateTime<Utc>> {
    let trimmed = value.trim();
    let offset_re = Regex::new(r"(?:Z|[+-]\d{2}:\d{2})$").ok()?;
    if !offset_re.is_match(trimmed) {
        return None;
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(trimmed) {
        return Some(dt.with_timezone(&Utc));
    }
    for fmt in ["%Y-%m-%d %H:%M:%S%.f%:z", "%Y-%m-%d %H:%M:%S%:z"] {
        if let Ok(dt) = DateTime::parse_from_str(trimmed, fmt) {
            return Some(dt.with_timezone(&Utc));
        }
    }
    None
}

/// Reads and validates a 6-line `docs-only-carryover` receipt.
///
/// Carryover coordinates a notice only; it never excuses a failed test or proves CI.
pub fn read_ci_carryover(
    lines: &[String],
    repository: &str,
    sha: &str,
    notice_identity_only: bool,
) -> Option<CiCarryoverProof> {
    if lines.len() != 6 || lines[1] != "verified" || lines[3] != "docs-only-carryover" {
        return None;
    }
    let sha40_re = Regex::new(r"^[a-f0-9]{40}$").ok()?;
    if !sha40_re.is_match(&lines[0]) || !sha40_re.is_match(&lines[4]) || lines[5].len() > 65_536 {
        return None;
    }
    let proof: CiCarryoverProof = serde_json::from_str(&lines[5]).ok()?;
    let time = convert_to_ci_utc_time(&lines[2])?;
    let observed = convert_to_ci_utc_time(&proof.observed_utc)?;
    let now = Utc::now();

    let repo_re = Regex::new(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$").ok()?;
    let sha64_re = Regex::new(r"^[a-f0-9]{64}$").ok()?;

    if proof.schema != 1
        || proof.sha != lines[0]
        || proof.parent != lines[4]
        || proof.outcome != "docs-only-carryover"
        || !repo_re.is_match(&proof.repository)
        || !sha64_re.is_match(&proof.source_fingerprint)
        || (!repository.is_empty() && !proof.repository.eq_ignore_ascii_case(repository))
        || (!sha.is_empty() && proof.sha != sha)
        || time != observed
        || time > now
        || (!notice_identity_only && (now - time) >= Duration::minutes(1))
    {
        return None;
    }
    Some(proof)
}

/// Reads and validates a 5-line `ci-green` provenance receipt against repository,
/// SHA, run freshness (`<= 60` minutes), oldest-run completion, and optional failure time.
pub fn read_ci_provenance(
    lines: &[String],
    repository: &str,
    sha: &str,
    failure_ended_utc: Option<&str>,
) -> Option<CiProvenanceProof> {
    if lines.len() != 5 || lines[0] != sha || lines[1] != "verified" || lines[3] != "ci-green" {
        return None;
    }
    let sha_re = Regex::new(r"^(?:[a-f0-9]{40}|[a-f0-9]{64})$").ok()?;
    if !sha_re.is_match(sha) || lines[4].len() > 65_536 {
        return None;
    }
    let proof: CiProvenanceProof = serde_json::from_str(&lines[4]).ok()?;
    let sha64_re = Regex::new(r"^[a-f0-9]{64}$").ok()?;
    if proof.schema != 1
        || !proof.repository.eq_ignore_ascii_case(repository)
        || proof.sha != sha
        || proof.outcome != "ci-green"
        || !sha64_re.is_match(&proof.workload_fingerprint)
        || !sha64_re.is_match(&proof.source_fingerprint)
    {
        return None;
    }

    let observed = convert_to_ci_utc_time(&proof.observed_utc)?;
    let completed = convert_to_ci_utc_time(&proof.completed_utc)?;
    let line_time = convert_to_ci_utc_time(&lines[2])?;
    let now = Utc::now();
    if line_time != observed
        || observed > now
        || (now - observed) > Duration::minutes(60)
        || completed > observed
    {
        return None;
    }

    if proof.runs.is_empty() || proof.runs.len() > 50 {
        return None;
    }

    let pos_int_re = Regex::new(r"^[1-9][0-9]*$").ok()?;
    let wf_path_re = Regex::new(r"^\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml$").ok()?;
    let mut ids = HashSet::with_capacity(proof.runs.len());
    let mut oldest: Option<DateTime<Utc>> = None;

    for run in &proof.runs {
        if !pos_int_re.is_match(&run.id)
            || !pos_int_re.is_match(&run.attempt)
            || !pos_int_re.is_match(&run.workflow_id)
            || !wf_path_re.is_match(&run.path)
            || !matches!(
                run.event.as_str(),
                "workflow_dispatch" | "push" | "pull_request"
            )
            || run.branch.trim().is_empty()
            || !ids.insert(run.id.clone())
        {
            return None;
        }
        let end = convert_to_ci_utc_time(&run.completed_utc)?;
        if end > observed {
            return None;
        }
        oldest = Some(match oldest {
            Some(prev) if prev <= end => prev,
            _ => end,
        });
    }

    // The trusted external job (e.g. CircleCI Windows) has no Actions run ID,
    // but must also be <= observed and factored into oldest completion time.
    if let Some(ref ext) = proof.circle_ci_completed_utc {
        let ext_end = convert_to_ci_utc_time(ext)?;
        if ext_end > observed {
            return None;
        }
        oldest = Some(match oldest {
            Some(prev) if prev <= ext_end => prev,
            _ => ext_end,
        });
    }

    if Some(completed) != oldest {
        return None;
    }

    if let Some(fail_str) = failure_ended_utc {
        let failure = convert_to_ci_utc_time(fail_str)?;
        if completed <= failure {
            return None;
        }
    }

    Some(proof)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn converts_explicit_offset_timestamps_and_rejects_naive() {
        assert!(convert_to_ci_utc_time("2026-12-17T12:00:00Z").is_some());
        assert!(convert_to_ci_utc_time("2026-12-17T15:30:00+03:30").is_some());
        assert!(convert_to_ci_utc_time("2026-12-17T12:00:00").is_none());
    }

    #[test]
    fn validates_carryover_and_ci_provenance() {
        let now = Utc::now();
        let observed = (now - Duration::seconds(10)).to_rfc3339();
        let completed = (now - Duration::seconds(20)).to_rfc3339();
        let sha = "a".repeat(40);
        let parent = "b".repeat(40);
        let fp = "c".repeat(64);

        let carryover_json = json!({
            "schema": 1,
            "sha": sha,
            "parent": parent,
            "outcome": "docs-only-carryover",
            "repository": "KiaroSama/Numera-Hook-Maker",
            "sourceFingerprint": fp,
            "observedUtc": observed,
        })
        .to_string();
        let co_lines = vec![
            sha.clone(),
            "verified".to_owned(),
            observed.clone(),
            "docs-only-carryover".to_owned(),
            parent,
            carryover_json,
        ];
        assert!(read_ci_carryover(&co_lines, "kiarosama/numera-hook-maker", &sha, false).is_some());

        let prov_json = json!({
            "schema": 1,
            "repository": "KiaroSama/Numera-Hook-Maker",
            "sha": sha,
            "outcome": "ci-green",
            "workloadFingerprint": fp,
            "sourceFingerprint": fp,
            "observedUtc": observed,
            "completedUtc": completed,
            "circleCiCompletedUtc": completed,
            "runs": [{
                "id": "101",
                "attempt": "1",
                "workflowId": "202",
                "path": ".github/workflows/ci.yml",
                "event": "push",
                "branch": "main",
                "completedUtc": observed,
            }]
        })
        .to_string();
        let prov_lines = vec![
            sha.clone(),
            "verified".to_owned(),
            observed.clone(),
            "ci-green".to_owned(),
            prov_json,
        ];
        assert!(
            read_ci_provenance(&prov_lines, "KiaroSama/Numera-Hook-Maker", &sha, None).is_some()
        );
        let fail_later = (now - Duration::seconds(5)).to_rfc3339();
        assert!(
            read_ci_provenance(
                &prov_lines,
                "KiaroSama/Numera-Hook-Maker",
                &sha,
                Some(&fail_later)
            )
            .is_none()
        );
    }
}
