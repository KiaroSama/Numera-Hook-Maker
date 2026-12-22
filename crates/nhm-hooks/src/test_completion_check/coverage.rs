//! CI coverage advisories for completion receipts.

use serde_json::Value;
use std::path::Path;

/// Returns a concise non-blocking `CI coverage: >85%` advisory when coverage
/// evidence or a workflow threshold is explicitly missing/skipped or `< 85%`.
pub(crate) fn get_coverage_threshold_advisory(
    result_doc: Option<&Value>,
    cwd: &str,
) -> Option<String> {
    if let Some(doc) = result_doc {
        for key in ["coverage", "coveragePercent", "coveragePct", "lineCoverage"] {
            if let Some(v) = doc.get(key) {
                if v.is_null() {
                    return Some(format!(
                        "CI coverage: >85% required on code repos ({key} missing in test result)."
                    ));
                }
                if let Some(pct) = v.as_f64()
                    && pct <= 85.0
                {
                    return Some(format!(
                        "CI coverage: {pct}% <= 85% ({key}); raise real test coverage above 85%."
                    ));
                }
            }
        }
        if let Some(status) = doc.get("coverageStatus").and_then(Value::as_str)
            && matches!(
                status.trim().to_ascii_lowercase().as_str(),
                "missing" | "skipped" | "unavailable"
            )
        {
            return Some(format!(
                "CI coverage: >85% required on code repos (coverageStatus={status})."
            ));
        }
    }
    let wf_dir = Path::new(cwd).join(".github").join("workflows");
    for entry in std::fs::read_dir(&wf_dir).ok()?.flatten().take(20) {
        let p = entry.path();
        if !p.is_file()
            || !p
                .extension()
                .and_then(|x| x.to_str())
                .is_some_and(|x| x.eq_ignore_ascii_case("yml") || x.eq_ignore_ascii_case("yaml"))
            || std::fs::metadata(&p).ok().is_none_or(|m| m.len() > 65_536)
        {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&p) else {
            continue;
        };
        if let Some(pct) = crate::ci_status_check::below_coverage_threshold(&text) {
            let name = p
                .file_name()
                .map(|n| n.to_string_lossy())
                .unwrap_or_default();
            return Some(format!(
                "CI coverage: {name} threshold {pct}% <= 85% (raise to >85%)."
            ));
        }
    }
    None
}
