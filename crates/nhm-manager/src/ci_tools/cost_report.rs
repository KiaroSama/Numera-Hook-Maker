//! Read-only Stop hook duration analyzer (`Report-HookCost`).

use crate::installer::settings::parse_nhm_command;
use crate::path_canonical::trim_trailing_dir_sep;
use regex::Regex;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashMap};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;
use std::time::SystemTime;

pub const DEFAULT_TIMEOUT_SECONDS: f64 = 60.0;
pub const COST_CAVEAT: &str = "durations come from an undocumented client field and may be absent";

#[derive(Debug, Clone)]
pub struct CostReportOptions {
    pub project_root: Option<PathBuf>,
    pub transcript_path: Option<PathBuf>,
    pub newest: usize,
    pub json: bool,
}

fn serialize_whole_f64_cleanly<S: serde::Serializer>(val: &f64, s: S) -> Result<S::Ok, S::Error> {
    if val.is_finite() && val.fract() == 0.0 && *val >= 0.0 && *val <= u64::MAX as f64 {
        s.serialize_u64(*val as u64)
    } else {
        s.serialize_f64(*val)
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct HookCostRow {
    pub hook: String,
    pub count: usize,
    pub no_duration: usize,
    #[serde(rename = "MedianMs")]
    pub median_ms: Option<f64>,
    #[serde(rename = "P95Ms")]
    pub p95_ms: Option<f64>,
    #[serde(rename = "MaxMs")]
    pub max_ms: Option<f64>,
    #[serde(serialize_with = "serialize_whole_f64_cleanly")]
    pub timeout_seconds: f64,
    pub at_or_over_timeout: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "PascalCase")]
pub struct CostReportOutput {
    pub rows: Vec<HookCostRow>,
    pub files_read: usize,
    pub record_count: usize,
    pub skipped_lines: usize,
    pub caveat: String,
}

pub fn sanitize_project_folder_name(root: &str) -> String {
    root.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect()
}

pub fn extract_hook_leaf_name(command: &str) -> String {
    let trimmed = command.trim();
    if trimmed.is_empty() {
        return "(other)".to_owned();
    }
    if let Some((hook, _profile)) = parse_nhm_command(trimmed) {
        return hook;
    }

    static FILE_QUOTED_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static FILE_SINGLE_RE: OnceLock<Option<Regex>> = OnceLock::new();
    static FILE_BARE_RE: OnceLock<Option<Regex>> = OnceLock::new();

    let path = FILE_QUOTED_RE
        .get_or_init(|| Regex::new(r#"-File\s+"([^"]+)""#).ok())
        .as_ref()
        .and_then(|re| re.captures(trimmed))
        .and_then(|c| c.get(1))
        .map(|m| m.as_str())
        .or_else(|| {
            FILE_SINGLE_RE
                .get_or_init(|| Regex::new(r#"-File\s+'([^']+)'"#).ok())
                .as_ref()
                .and_then(|re| re.captures(trimmed))
                .and_then(|c| c.get(1))
                .map(|m| m.as_str())
        })
        .or_else(|| {
            FILE_BARE_RE
                .get_or_init(|| Regex::new(r#"-File\s+(\S+)"#).ok())
                .as_ref()
                .and_then(|re| re.captures(trimmed))
                .and_then(|c| c.get(1))
                .map(|m| m.as_str())
        });

    let Some(p) = path else {
        return "(other)".to_owned();
    };
    let leaf = p
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or("")
        .strip_suffix(".ps1")
        .or_else(|| {
            p.rsplit(['\\', '/'])
                .next()
                .and_then(|s| s.strip_suffix(".PS1"))
        })
        .unwrap_or_else(|| p.rsplit(['\\', '/']).next().unwrap_or(""));
    if leaf.trim().is_empty() {
        "(other)".to_owned()
    } else {
        leaf.to_owned()
    }
}

fn read_registered_timeouts(project_root: &Path) -> HashMap<String, f64> {
    let mut map = HashMap::new();
    let settings_path = project_root.join(".claude").join("settings.local.json");
    let Ok(raw) = fs::read_to_string(&settings_path) else {
        return map;
    };
    let Ok(parsed) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) else {
        return map;
    };
    let Some(hooks_obj) = parsed.get("hooks").and_then(Value::as_object) else {
        return map;
    };

    let mut events: Vec<(&String, &Value)> = hooks_obj.iter().collect();
    events.sort_by_key(|(name, _)| if *name == "Stop" { 0 } else { 1 });

    for (_event_name, groups_val) in events {
        let Some(groups) = groups_val.as_array() else {
            continue;
        };
        for group in groups {
            let Some(entries) = group.get("hooks").and_then(Value::as_array) else {
                continue;
            };
            for entry in entries {
                let cmd = entry.get("command").and_then(Value::as_str).unwrap_or("");
                let leaf = extract_hook_leaf_name(cmd);
                if leaf == "(other)" || map.contains_key(&leaf) {
                    continue;
                }
                if let Some(secs) = entry.get("timeout").and_then(parse_invariant_number)
                    && secs > 0.0
                {
                    map.insert(leaf, secs);
                }
            }
        }
    }
    map
}

fn compute_stats(values: &[f64]) -> Option<(f64, f64, f64)> {
    if values.is_empty() {
        return None;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.total_cmp(b));
    let n = sorted.len();
    let median = if n % 2 == 1 {
        sorted[(n - 1) / 2]
    } else {
        (sorted[n / 2 - 1] + sorted[n / 2]) / 2.0
    };
    let rank = ((0.95 * (n as f64)).ceil() as usize).max(1).min(n);
    Some((median, sorted[rank - 1], sorted[n - 1]))
}

// Legacy settings and reports accept JSON numbers and invariant numeric strings.
fn parse_invariant_number(value: &Value) -> Option<f64> {
    value
        .as_f64()
        .or_else(|| value.as_str()?.trim().parse::<f64>().ok())
        .filter(|value| value.is_finite())
}

/// Computes and formats Stop hook execution costs across Claude transcripts.
pub fn run_cost_report(
    opts: &CostReportOptions,
) -> Result<(CostReportOutput, String), (i32, String)> {
    let cwd_fallback = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let project_root = trim_trailing_dir_sep(
        &opts
            .project_root
            .clone()
            .unwrap_or(cwd_fallback)
            .to_string_lossy(),
    );
    let newest = opts.newest.clamp(1, 1000);

    let files: Vec<PathBuf> = if let Some(ref tp) = opts.transcript_path {
        if !tp.is_file() {
            return Err((1, format!("Transcript file not found: {}", tp.display())));
        }
        vec![tp.clone()]
    } else {
        let user_profile = std::env::var("USERPROFILE")
            .ok()
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .map(PathBuf::from)
            .or_else(|| {
                std::env::var("HOME")
                    .ok()
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .map(PathBuf::from)
            })
            .or_else(dirs::home_dir)
            .unwrap_or_else(std::env::temp_dir);
        let folder = user_profile
            .join(".claude")
            .join("projects")
            .join(sanitize_project_folder_name(&project_root));
        if !folder.is_dir() {
            let output = CostReportOutput {
                rows: Vec::new(),
                files_read: 0,
                record_count: 0,
                skipped_lines: 0,
                caveat: COST_CAVEAT.to_owned(),
            };
            let msg = format!(
                "No transcript folder found for {project_root} (looked for {})",
                folder.display()
            );
            return Ok((output, msg));
        }
        let mut candidates: Vec<(SystemTime, PathBuf)> = fs::read_dir(&folder)
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| {
                let p = e.path();
                if p.extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("jsonl"))
                    && p.is_file()
                {
                    let mtime = e
                        .metadata()
                        .and_then(|m| m.modified())
                        .unwrap_or(SystemTime::UNIX_EPOCH);
                    Some((mtime, p))
                } else {
                    None
                }
            })
            .collect();
        candidates.sort_by_key(|a| std::cmp::Reverse(a.0));
        candidates
            .into_iter()
            .take(newest)
            .map(|(_, p)| p)
            .collect()
    };

    let timeouts = read_registered_timeouts(Path::new(&project_root));
    let mut durations: BTreeMap<String, Vec<f64>> = BTreeMap::new();
    let mut missing: BTreeMap<String, usize> = BTreeMap::new();
    let mut record_count = 0usize;
    let mut skipped_lines = 0usize;

    for file_path in &files {
        let Ok(file) = File::open(file_path) else {
            continue;
        };
        let reader = BufReader::new(file);
        for line_res in reader.lines() {
            let Ok(line) = line_res else {
                break;
            };
            if !line.contains("stop_hook_summary") {
                continue;
            }
            let Ok(record) = serde_json::from_str::<Value>(line.trim_start_matches('\u{feff}'))
            else {
                skipped_lines += 1;
                continue;
            };
            if record.get("subtype").and_then(Value::as_str) != Some("stop_hook_summary") {
                continue;
            }
            let Some(infos) = record.get("hookInfos").and_then(Value::as_array) else {
                skipped_lines += 1;
                continue;
            };
            record_count += 1;
            for info in infos {
                let cmd = info.get("command").and_then(Value::as_str).unwrap_or("");
                let leaf = extract_hook_leaf_name(cmd);
                let vec_entry = durations.entry(leaf.clone()).or_default();
                let miss_entry = missing.entry(leaf).or_insert(0);
                if let Some(ms) = info.get("durationMs").and_then(parse_invariant_number) {
                    vec_entry.push(ms);
                } else {
                    *miss_entry += 1;
                }
            }
        }
    }

    let mut rows: Vec<HookCostRow> = durations
        .into_iter()
        .map(|(leaf, vals)| {
            let miss = missing.get(&leaf).copied().unwrap_or(0);
            let timeout = timeouts
                .get(&leaf)
                .copied()
                .unwrap_or(DEFAULT_TIMEOUT_SECONDS);
            let stats = compute_stats(&vals);
            let at_timeout = vals.iter().filter(|&&v| v >= timeout * 1000.0).count();
            HookCostRow {
                hook: leaf,
                count: vals.len() + miss,
                no_duration: miss,
                median_ms: stats.map(|s| s.0),
                p95_ms: stats.map(|s| s.1),
                max_ms: stats.map(|s| s.2),
                timeout_seconds: timeout,
                at_or_over_timeout: at_timeout,
            }
        })
        .collect();

    rows.sort_by(|a, b| {
        let ma = a.median_ms.unwrap_or(-1.0);
        let mb = b.median_ms.unwrap_or(-1.0);
        mb.total_cmp(&ma).then_with(|| a.hook.cmp(&b.hook))
    });

    let output = CostReportOutput {
        rows,
        files_read: files.len(),
        record_count,
        skipped_lines,
        caveat: COST_CAVEAT.to_owned(),
    };

    let rendered = if opts.json {
        serde_json::to_string_pretty(&output).map_err(|e| (1, e.to_string()))?
    } else {
        format_cost_table(&output)
    };

    Ok((output, rendered))
}

fn format_seconds(ms: Option<f64>) -> String {
    match ms {
        Some(v) => format!("{:.1}s", v / 1000.0),
        None => "-".to_owned(),
    }
}

fn format_cost_table(out: &CostReportOutput) -> String {
    let mut lines = Vec::new();
    if out.rows.is_empty() {
        lines.push("No stop_hook_summary records found.".to_owned());
    } else {
        lines.push(format!(
            "{:<32} {:>6} {:>6} {:>8} {:>8} {:>8} {:>8} {:>9}",
            "Hook", "n", "no-dur", "median", "p95", "max", "timeout", ">=timeout"
        ));
        for r in &out.rows {
            lines.push(format!(
                "{:<32} {:>6} {:>6} {:>8} {:>8} {:>8} {:>8} {:>9}",
                r.hook,
                r.count,
                r.no_duration,
                format_seconds(r.median_ms),
                format_seconds(r.p95_ms),
                format_seconds(r.max_ms),
                format!("{}s", r.timeout_seconds),
                r.at_or_over_timeout
            ));
        }
    }
    lines.push(String::new());
    lines.push(format!(
        "Files read: {}; records: {}; skipped lines: {}",
        out.files_read, out.record_count, out.skipped_lines
    ));
    lines.push(format!("Note: {}.", out.caveat));
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn extracts_binary_and_legacy_hook_names_and_computes_stats() {
        assert_eq!(
            extract_hook_leaf_name(
                r#""C:/Tool/bin/Numera Hook Maker.exe" hook Secrets-Check --client claude"#
            ),
            "Secrets-Check"
        );
        assert_eq!(
            extract_hook_leaf_name(r#"pwsh -NoProfile -File "C:\hooks\Utf8-Encoding-Check.ps1""#),
            "Utf8-Encoding-Check"
        );

        let tmp = TempDir::new().expect("temp");
        let settings = tmp.path().join(".claude");
        fs::create_dir(&settings).unwrap();
        let command = r#"pwsh -File "C:/h/Secrets-Check.ps1""#;
        fs::write(
            settings.join("settings.local.json"),
            serde_json::json!({"hooks": {
                "PreToolUse": [{"hooks": [{"command": command, "timeout": 12}]}],
                "Stop": [{"hooks": [{"command": command, "timeout": " 2e-1 "}]}]
            }})
            .to_string(),
        )
        .unwrap();
        let jsonl = tmp.path().join("session.jsonl");
        let body = [
            serde_json::json!({
                "subtype": "stop_hook_summary",
                "hookInfos": [
                    { "command": "\"C:/bin/Numera Hook Maker.exe\" hook Secrets-Check --client claude", "durationMs": 100.0 },
                    { "command": "\"C:/bin/Numera Hook Maker.exe\" hook Secrets-Check --client claude", "durationMs": 300.0 },
                    { "command": "pwsh -File \"C:/h/Rules-Check.ps1\"" }
                ]
            }).to_string(),
            "{\"subtype\":\"stop_hook_summary\", not-json".to_owned(),
        ].join("\n");
        fs::write(&jsonl, body).expect("write jsonl");

        let (report, text) = run_cost_report(&CostReportOptions {
            project_root: Some(tmp.path().to_path_buf()),
            transcript_path: Some(jsonl),
            newest: 3,
            json: false,
        })
        .expect("cost report");

        assert_eq!(report.record_count, 1);
        assert_eq!(report.skipped_lines, 1);
        assert_eq!(report.rows[0].hook, "Secrets-Check");
        assert_eq!(report.rows[0].median_ms, Some(200.0));
        assert_eq!(report.rows[0].timeout_seconds, 0.2);
        assert_eq!(report.rows[0].at_or_over_timeout, 1);
        assert!(text.contains("Secrets-Check"));
    }
}
