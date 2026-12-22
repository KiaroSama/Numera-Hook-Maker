//! README badge & Donate inspection helpers for `Github-Baseline-Check`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;

use regex::Regex;

pub(super) const BADGE_GUIDANCE: &str = "BEFORE README: global-repository-rules.md README FULL; 12 to 16 verified flat-square badges/Donate, tag-linked section-synced. Badge #1 live 'CI' and #3 live Gitleaks: green passing, red failing, no static color override. Badge #2 live 'coverage' with exact numeric %, green above 85%, red at or below 85%. Use GitHub Pages coverage.json via Shields endpoint or direct Pages coverage.svg; private repos without public Pages use CI-updated assets/badges/coverage.svg. During review/release/post-push, verify all three live badges return HTTP 200 and valid SVG, coverage has a concrete numeric %, colors are semantic, and no invalid, inaccessible, not found, 404, unknown, error or no data. End: ## Author -> brief ## License -> ## Donate last. App logo/signing: global-project-lifecycle-rules.md FULL.";
const PAGES_COVERAGE_SVG: &str =
    r"^https://[a-z0-9][a-z0-9-]*\.github\.io/[^/?#\s]+/[^?#\s]*coverage[^?#\s]*\.svg(?:[?#]|$)";
const BADGE_MINIMUM: usize = 12;
const BADGE_MAXIMUM: usize = 16;
const BADGE_SCAN_LINES: usize = 40;
const DONATE_SCAN_LINES: usize = 4000;

#[derive(Default)]
pub(super) struct ReadmeBadgeState {
    pub found: bool,
    pub count: usize,
    pub readable: bool,
    pub donate_badge: bool,
    pub donate_section: bool,
    pub centred: bool,
    pub format: Vec<String>,
    pub raw_coverage_endpoint: bool,
}

struct BadgeEntry {
    url: String,
    target: String,
    hex: String,
    live_flat_square: bool,
    semantic_status: bool,
}

pub(super) fn get_readme_badge_state(root: &Path) -> ReadmeBadgeState {
    let readme = ["README.md", "Readme.md", "readme.md", "README.MD", "README"]
        .iter()
        .map(|n| root.join(n))
        .find(|p| p.is_file());
    let Some(path) = readme else {
        return ReadmeBadgeState {
            centred: true,
            readable: true,
            ..Default::default()
        };
    };
    let Ok(file) = fs::File::open(&path) else {
        return ReadmeBadgeState {
            found: true,
            centred: true,
            ..Default::default()
        };
    };
    let reader = BufReader::new(file);
    let mut head_lines = Vec::new();
    let mut donate_section = false;
    let re_donate_sec = Regex::new(r"(?im)^#{1,6}\s*Donate\s*$").ok();
    for (idx, line_res) in reader.lines().take(DONATE_SCAN_LINES).enumerate() {
        let Ok(line) = line_res else {
            return ReadmeBadgeState {
                found: true,
                centred: true,
                ..Default::default()
            };
        };
        if idx < BADGE_SCAN_LINES {
            head_lines.push(line.clone());
        }
        if !donate_section && re_donate_sec.as_ref().is_some_and(|r| r.is_match(&line)) {
            donate_section = true;
        }
    }

    let mut urls: HashSet<String> = HashSet::new();
    let mut donate_badge = false;
    let mut in_centre = false;
    let mut outside_centre = 0usize;

    let re_open = Regex::new(r#"(?i)<div\b[^>]*\balign\s*=\s*["']?center\b"#).ok();
    let re_close = Regex::new(r"(?i)</div\s*>").ok();
    let re_img =
        Regex::new(r#"!\[[^\]]*\]\(\s*<?([^)\s>]+)|<img\b[^>]*\bsrc\s*=\s*["']([^"']+)["']"#).ok();
    let re_badge = Regex::new(&format!(
        r#"(?i)(img\.shields\.io/|badge\.fury\.io/|codecov\.io/.+/(graph/)?badge|coveralls\.io/repos/.+/badge|/actions/workflows/[^)\s"']+/badge\.svg|/workflows/[^)\s"']+/badge\.svg|assets/badges/[^)\s"']+\.svg|readthedocs\.org/projects/.+/badge|sonarcloud\.io/api/project_badges|snyk\.io/test/.+/badge|zenodo\.org/badge|static\.pepy\.tech/|pepy\.tech/badge|api\.netlify\.com/api/v1/badges|img\.badgesize\.io/|badgen\.net/|{PAGES_COVERAGE_SVG})"#,
    ))
    .ok();
    let re_donate = Regex::new(r"(?i)img\.shields\.io/badge/Support-donations-").ok();

    for line in &head_lines {
        if re_open.as_ref().is_some_and(|r| r.is_match(line)) {
            in_centre = true;
        }
        if let Some(ref re) = re_img {
            for cap in re.captures_iter(line) {
                let url = cap
                    .get(1)
                    .or_else(|| cap.get(2))
                    .map(|m| m.as_str())
                    .unwrap_or("");
                if re_badge.as_ref().is_some_and(|r| r.is_match(url)) {
                    urls.insert(url.to_ascii_lowercase());
                    if !in_centre {
                        outside_centre += 1;
                    }
                }
                if re_donate.as_ref().is_some_and(|r| r.is_match(url)) {
                    donate_badge = true;
                }
            }
        }
        if re_close.as_ref().is_some_and(|r| r.is_match(line)) {
            in_centre = false;
        }
    }

    let mut raw_coverage_endpoint = false;
    let format = get_readme_badge_format_issues(root, &head_lines, &mut raw_coverage_endpoint);
    ReadmeBadgeState {
        found: true,
        count: urls.len(),
        readable: true,
        donate_badge,
        donate_section,
        centred: outside_centre == 0,
        format,
        raw_coverage_endpoint,
    }
}

fn extract_query_param<'a>(url: &'a str, key: &str) -> Option<&'a str> {
    let query = url.split_once('?')?.1.split('#').next().unwrap_or("");
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k.trim_start_matches("amp;").eq_ignore_ascii_case(key)
        {
            return Some(v);
        }
    }
    None
}

fn raw_github_coverage_endpoint(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    if !lower.starts_with("https://img.shields.io/endpoint?")
        && !lower.starts_with("http://img.shields.io/endpoint?")
    {
        return false;
    }
    extract_query_param(&lower, "url").is_some_and(|target| {
        target
            .replace("%3a", ":")
            .replace("%2f", "/")
            .replace("%2e", ".")
            .starts_with("https://raw.githubusercontent.com/")
    })
}

fn static_workflow_color(url: &str) -> bool {
    let lower = url.to_ascii_lowercase();
    (lower.starts_with("https://img.shields.io/github/actions/workflow/status/")
        || lower.starts_with("http://img.shields.io/github/actions/workflow/status/"))
        && extract_query_param(url, "color").is_some()
}

fn is_static_coverage_placeholder(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains(">85%")
        || lower.contains("&gt;85%")
        || lower.contains("%3e85%25")
        || lower.contains(">90%")
        || lower.contains("&gt;90%")
        || lower.contains("%3e90%25")
}

fn local_svg_coverage_valid(root: &Path, url: &str) -> bool {
    let rel = url
        .split(['?', '#'])
        .next()
        .unwrap_or(url)
        .trim_start_matches("./");
    if rel.contains("..") {
        return false;
    }
    let svg_path = root.join(rel);
    if !svg_path.is_file()
        || nhm_protocol::scope::is_reparse_or_symlink(&svg_path)
        || fs::canonicalize(root)
            .ok()
            .zip(fs::canonicalize(&svg_path).ok())
            .is_none_or(|(root, path)| !path.starts_with(root))
    {
        return false;
    }
    use std::io::Read;
    let mut body = String::new();
    if fs::File::open(&svg_path)
        .and_then(|file| file.take(65_537).read_to_string(&mut body))
        .is_err()
        || body.len() > 65_536
    {
        return false;
    }
    let body = body.to_ascii_lowercase();
    let Ok(re_message) = Regex::new(r"<(?:text|title)\b[^>]*>([^<]*)<") else {
        return false;
    };
    let Ok(re_label) = Regex::new(r#"\s(?:aria-label|title)\s*=\s*["']([^"']*)["']"#) else {
        return false;
    };
    let Ok(re_invalid) = Regex::new(
        r"\b(?:invalid|inaccessible|not\s+found|404|unknown|error|no\s+data)\b|(?:>|&gt;|&#0*62;|&#x0*3e;|%3e)\s*\d+(?:\.\d+)?\s*%",
    ) else {
        return false;
    };
    if !body.contains("<svg")
        || re_message
            .captures_iter(&body)
            .chain(re_label.captures_iter(&body))
            .any(|message| re_invalid.is_match(&message[1]))
    {
        return false;
    }
    let Ok(re_percent) = Regex::new(r"<text\b[^>]*>\s*(\d+(?:\.\d+)?)%\s*</text\s*>") else {
        return false;
    };
    let Some(percent) = re_percent
        .captures(&body)
        .and_then(|cap| cap[1].parse::<f64>().ok())
        .filter(|p| (0.0..=100.0).contains(p))
    else {
        return false;
    };
    let colors = if percent > 85.0 {
        "green|brightgreen|#(?:16a34a|2ea043|4c1|2da44e|22c55e|008000|00ff00|0f0)"
    } else {
        "red|#(?:e05d44|dc2626|ef4444|d73a49|cf222e|b91c1c|ff0000|f00)"
    };
    let Ok(re_shape) = Regex::new(r"<(?:rect|path)\b[^>]*>") else {
        return false;
    };
    let Ok(re_fill) = Regex::new(r#"\sfill\s*=\s*["']([^"']+)["']"#) else {
        return false;
    };
    let Ok(re_x) = Regex::new(r#"\sx\s*=\s*["'](\d+(?:\.\d+)?)["']"#) else {
        return false;
    };
    // Flat-square badges place the value background on the right, with gradient overlays.
    let value_fill = re_shape
        .find_iter(&body)
        .filter_map(|shape| {
            let tag = shape.as_str();
            let fill = re_fill.captures(tag)?.get(1)?.as_str();
            if matches!(fill, "none" | "transparent") || fill.starts_with("url(") {
                return None;
            }
            let x = re_x
                .captures(tag)
                .and_then(|cap| cap[1].parse::<f64>().ok())
                .unwrap_or(0.0);
            Some((x, fill))
        })
        .max_by(|(x1, _), (x2, _)| x1.total_cmp(x2))
        .map(|(_, fill)| fill);
    value_fill.is_some_and(|fill| {
        Regex::new(&format!(r"^(?:{colors})$")).is_ok_and(|re| re.is_match(fill))
    })
}

fn get_readme_badge_format_issues(
    root: &Path,
    lines: &[String],
    raw_coverage_endpoint: &mut bool,
) -> Vec<String> {
    let Ok(re_any_link) =
        Regex::new(r"(?i)\[!\[([^\]]*)\]\(\s*([^)\s]+)\s*\)\]\(\s*([^)\s]*)\s*\)")
    else {
        return Vec::new();
    };
    let Ok(re_shields) = Regex::new(r"(?i)^https?://img\.shields\.io/") else {
        return Vec::new();
    };
    let Ok(re_live) = Regex::new(r"(?i)^https?://img\.shields\.io/github/[^?\s]+\?") else {
        return Vec::new();
    };
    let Ok(re_flat) = Regex::new(r"(?i)(?:[?&])style=flat-square(?:&|#|$)") else {
        return Vec::new();
    };
    let Ok(re_hex) = Regex::new(r"(?i)/badge/[^?#]*-([0-9a-f]{6})(?:[?#]|$)") else {
        return Vec::new();
    };
    let Ok(re_col) = Regex::new(r"(?i)(?:[?&])color=([0-9a-f]{6})(?:&|#|$)") else {
        return Vec::new();
    };
    let Ok(re_live_ci) = Regex::new(
        r"(?i)^https?://(?:github\.com/[^/\s]+/[^/\s]+/(?:actions/)?workflows/[^/?#\s]+/badge\.svg|img\.shields\.io/github/actions/workflow/status/[^/?#\s]+/[^/?#\s]+/[^/?#\s]+)(?:[?#]|$)",
    ) else {
        return Vec::new();
    };
    let Ok(re_live_cov) = Regex::new(&format!(
        r"(?i)(?:^https?://(?:img\.shields\.io/endpoint\?|codecov\.io/.+/(?:graph/)?badge|coveralls\.io/repos/.+/badge)|^(?:\./)?assets/badges/[^)\s]+\.svg(?:[?#]|$)|{PAGES_COVERAGE_SVG})",
    )) else {
        return Vec::new();
    };
    let Ok(re_cov_target) =
        Regex::new(r"(?i)(?:coverage|codecov|coveralls|actions|workflow|\.ya?ml)")
    else {
        return Vec::new();
    };
    let Ok(re_any_badge_url) = Regex::new(&format!(
        r"(?i)(?:img\.shields\.io/|badge\.fury\.io/|codecov\.io/|coveralls\.io/|/badge\.svg|assets/badges/[^)\s]+\.svg|badgen\.net/|{PAGES_COVERAGE_SVG})",
    )) else {
        return Vec::new();
    };

    let Ok(re_live_gitleaks) = Regex::new(
        r"(?i)(?:^https?://(?:github\.com/[^/\s]+/[^/\s]+/(?:actions/)?workflows/gitleaks[^/?#\s]*/badge\.svg|img\.shields\.io/github/actions/workflow/status/[^/?#\s]+/[^/?#\s]+/gitleaks[^/?#\s]*)|^(?:\./)?assets/badges/gitleaks\.svg)(?:[?#]|$)",
    ) else {
        return Vec::new();
    };
    let Ok(re_gitleaks_target) = Regex::new(r"(?i)(?:gitleaks|actions|workflow)") else {
        return Vec::new();
    };
    let mut all_linked: Vec<(String, String, String)> = Vec::new();
    let mut badges: Vec<BadgeEntry> = Vec::new();
    for line in lines {
        for cap in re_any_link.captures_iter(line) {
            let alt = cap.get(1).map(|m| m.as_str()).unwrap_or("").to_owned();
            let url = cap.get(2).map(|m| m.as_str()).unwrap_or("").to_owned();
            let target = cap.get(3).map(|m| m.as_str()).unwrap_or("").to_owned();
            if re_any_badge_url.is_match(&url) {
                all_linked.push((alt, url.clone(), target.clone()));
            }
            if !re_shields.is_match(&url) {
                continue;
            }
            let live_flat_square = (re_live.is_match(&url)
                || url.to_ascii_lowercase().contains("/endpoint"))
                && re_flat.is_match(&url);
            let hex = if let Some(h) = re_hex.captures(&url).and_then(|c| c.get(1)) {
                h.as_str().to_ascii_lowercase()
            } else if live_flat_square && let Some(h) = re_col.captures(&url).and_then(|c| c.get(1))
            {
                h.as_str().to_ascii_lowercase()
            } else {
                String::new()
            };
            badges.push(BadgeEntry {
                semantic_status: match all_linked.len() {
                    1 => re_live_ci.is_match(&url) || re_live_gitleaks.is_match(&url),
                    2 => re_live_cov.is_match(&url) && !re_live_gitleaks.is_match(&all_linked[0].1),
                    3 => {
                        re_live_gitleaks.is_match(&url)
                            && !re_live_gitleaks.is_match(&all_linked[0].1)
                    }
                    _ => false,
                },
                url,
                target,
                hex,
                live_flat_square,
            });
        }
    }
    if all_linked.is_empty() && badges.is_empty() {
        return Vec::new();
    }
    let mut issues = Vec::new();
    let doc_only_gitleaks_first = all_linked.first().is_some_and(|(_, u1, t1)| {
        re_live_gitleaks.is_match(u1) && re_gitleaks_target.is_match(t1)
    });
    if doc_only_gitleaks_first && static_workflow_color(&all_linked[0].1) {
        issues.push(
            "Gitleaks status must use dynamic green/red without a static color override".to_owned(),
        );
    }
    if !doc_only_gitleaks_first {
        if let Some((_, url1, target1)) = all_linked.first() {
            let lower_t = target1.to_ascii_lowercase();
            let self_link = target1.is_empty()
                || lower_t.contains("img.shields.io")
                || lower_t.ends_with("/badge.svg");
            let bad_ci_label = url1
                .to_ascii_lowercase()
                .contains("img.shields.io/github/actions/workflow/status/")
                && extract_query_param(url1, "label")
                    .is_some_and(|lbl| !lbl.eq_ignore_ascii_case("ci"));
            if !re_live_ci.is_match(url1) || self_link || bad_ci_label {
                issues.push(
                    "Badge #1 must be live linked CI status labeled 'CI' (GitHub Actions badge.svg or shields.io /github/actions/workflow/status/?label=CI)"
                        .to_owned(),
                );
            }
            if static_workflow_color(url1) {
                issues.push(
                    "Badge #1 CI must use dynamic green/red without a static color override"
                        .to_owned(),
                );
            }
        }
        if all_linked.len() >= 2 {
            let (alt2, url2, target2) = &all_linked[1];
            let lower_url2 = url2.to_ascii_lowercase();
            let lower_alt2 = alt2.to_ascii_lowercase();
            let is_local_svg = lower_url2
                .trim_start_matches("./")
                .starts_with("assets/badges/");
            *raw_coverage_endpoint = raw_github_coverage_endpoint(url2);
            let bad_cov_label = lower_url2.contains("img.shields.io/endpoint")
                && extract_query_param(url2, "label")
                    .is_some_and(|lbl| !lbl.eq_ignore_ascii_case("coverage"));
            let static_placeholder = is_static_coverage_placeholder(url2)
                || is_static_coverage_placeholder(alt2)
                || (is_local_svg && !local_svg_coverage_valid(root, url2));
            let is_cov = re_live_cov.is_match(url2)
                && (!is_local_svg || re_cov_target.is_match(target2) || lower_alt2.contains("cov"))
                && !bad_cov_label
                && !static_placeholder;
            let self_link =
                target2.is_empty() || target2.to_ascii_lowercase().contains("img.shields.io");
            if !is_cov || self_link {
                issues.push(
                    "Badge #2 must be live CI coverage % (exact label 'coverage' with numeric %, green above 85%, red at or below 85%, no invalid status or static placeholder; Shields endpoint, direct GitHub Pages SVG, Codecov/Coveralls, or automated assets/badges/ SVG linked to coverage workflow)"
                        .to_owned(),
                );
            }
        } else if all_linked.len() == 1 {
            issues.push("Badge #2 missing (live CI coverage %)".to_owned());
        }
        if all_linked.len() >= 3 {
            let (_, url3, target3) = &all_linked[2];
            let self_link = target3.is_empty()
                || target3.to_ascii_lowercase().contains("img.shields.io")
                || target3.to_ascii_lowercase().ends_with("/badge.svg");
            if !re_live_gitleaks.is_match(url3)
                || !re_gitleaks_target.is_match(target3)
                || self_link
            {
                issues.push(
                    "Badge #3 must be live Gitleaks status (gitleaks.yml/badge.svg or shields.io workflow status linked to Gitleaks workflow/runs)"
                        .to_owned(),
                );
            }
            if static_workflow_color(url3) {
                issues.push(
                    "Badge #3 Gitleaks must use dynamic green/red without a static color override"
                        .to_owned(),
                );
            }
        } else if all_linked.len() == 2 {
            issues.push("Badge #3 missing (live Gitleaks status)".to_owned());
        }
    }
    if badges.is_empty() {
        return issues;
    }
    let hexes: Vec<&str> = badges
        .iter()
        .filter(|b| !b.semantic_status)
        .map(|b| b.hex.as_str())
        .filter(|h| !h.is_empty())
        .collect();
    let absent: Vec<String> = [
        ("language-version", "8b5cf6"),
        ("platform", "0891b2"),
        ("repo-size", "ca8a04"),
    ]
    .iter()
    .filter(|(_, code)| !hexes.contains(code))
    .map(|(label, code)| format!("{label} #{code}"))
    .collect();
    if !absent.is_empty() {
        issues.push(format!("mandatory missing: {}", absent.join(", ")));
    }
    let has_donate = badges.iter().any(|b| {
        b.url
            .to_ascii_lowercase()
            .contains("img.shields.io/badge/support-donations-")
    });
    if has_donate
        && !badges.last().is_some_and(|b| {
            b.url
                .to_ascii_lowercase()
                .contains("img.shields.io/badge/support-donations-")
        })
    {
        issues.push("donations badge not last".to_owned());
    }
    let shape_count = badges
        .iter()
        .filter(|b| {
            (!b.live_flat_square
                && (b.url.to_ascii_lowercase().contains("/style/")
                    || b.url.to_ascii_lowercase().contains("/endpoint")
                    || b.url.contains('?')))
                || (!b.live_flat_square && b.hex.is_empty())
        })
        .count();
    if shape_count > 0 {
        issues.push(format!("{shape_count} not plain flat-square"));
    }
    let mut freq: BTreeMap<&str, usize> = BTreeMap::new();
    for h in &hexes {
        *freq.entry(*h).or_insert(0) += 1;
    }
    let dupes: Vec<&str> = freq
        .into_iter()
        .filter_map(|(k, v)| if v > 1 { Some(k) } else { None })
        .collect();
    if !dupes.is_empty() {
        issues.push(format!("shared colour(s) {}", dupes.join(", ")));
    }
    let self_links = badges
        .iter()
        .filter(|b| b.target.is_empty() || b.target.to_ascii_lowercase().contains("img.shields.io"))
        .count();
    if self_links > 0 {
        issues.push(format!("{self_links} linking to the image"));
    }
    issues
}

pub(super) fn get_readme_badge_note(state: &ReadmeBadgeState) -> String {
    let mut lines = vec![BADGE_GUIDANCE.to_owned()];
    if !state.found {
        lines.push("- README missing: useful docs + verified badges.".to_owned());
    } else if !state.readable {
        lines.push("- README unreadable; badge count UNKNOWN.".to_owned());
    } else {
        if state.count < BADGE_MINIMUM {
            lines.push(format!(
                "- Title badges: {} < {}. Add verified facts or report shortfall; no padding. Advisory.",
                state.count, BADGE_MINIMUM
            ));
        } else if state.count > BADGE_MAXIMUM {
            lines.push(format!(
                "- Title badges: {} > {}. Trim lower-priority facts. Advisory.",
                state.count, BADGE_MAXIMUM
            ));
        }
        if state.count > 0 && !state.centred {
            lines.push(
                "- Badges: one <div align=\"center\">, blank lines after opening/before </div>."
                    .to_owned(),
            );
        }
        if !state.donate_badge {
            lines.push("- Title lacks Support-donations badge.".to_owned());
        }
        if !state.format.is_empty() {
            lines.push(format!("- Badge format: {}.", state.format.join("; ")));
        }
        if !state.donate_section {
            lines.push(
                "- Missing ## Donate/#donate: verbatim authorized text; never invent wallets."
                    .to_owned(),
            );
        }
    }
    lines.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v111_coverage_sources_and_semantic_colors() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let readme = root.join("README.md");
        let ci =
            "https://img.shields.io/github/actions/workflow/status/o/r/ci.yml?style=flat-square";
        let leaks = "https://img.shields.io/github/actions/workflow/status/o/r/gitleaks.yml?style=flat-square";
        let page = "https://o.github.io/r/badges/coverage.svg";
        let endpoint = "https://img.shields.io/endpoint?url=https://o.github.io/r/badges/coverage.json&style=flat-square";
        let check = |ci: &str, cov: &str, leaks: &str| {
            fs::write(&readme, format!(
                "# Demo\n<div align=\"center\">\n[![CI]({ci})](https://github.com/o/r/actions/workflows/ci.yml)\n[![coverage]({cov})](https://github.com/o/r/actions/workflows/coverage.yml)\n[![Gitleaks]({leaks})](https://github.com/o/r/actions/workflows/gitleaks.yml)\n[![Rust](https://img.shields.io/badge/Rust-stable-8b5cf6)](#top)\n[![OS](https://img.shields.io/badge/OS-All-0891b2)](#top)\n[![Size](https://img.shields.io/badge/Size-1MB-ca8a04)](#top)\n</div>\n"
            )).unwrap();
            get_readme_badge_state(root)
        };
        for cov in [page, endpoint] {
            let state = check(ci, cov, leaks);
            assert_eq!(state.count, 6);
            assert!(state.format.is_empty(), "{:?}", state.format);
            assert!(!state.raw_coverage_endpoint);
        }
        for target in [
            "https://raw.githubusercontent.com/o/r/main/coverage.json",
            "https%3A%2F%2Fraw.githubusercontent.com%2Fo%2Fr%2Fmain%2Fcoverage.json",
        ] {
            let url = format!("https://img.shields.io/endpoint?url={target}&style=flat-square");
            assert!(check(ci, &url, leaks).raw_coverage_endpoint);
        }
        let state = check(
            ci,
            "https://img.shields.io/endpoint?url=https://raw.githubusercontent.com.evil.example/coverage.json&style=flat-square",
            leaks,
        );
        assert!(!state.raw_coverage_endpoint);
        let state = check(
            &format!("{ci}&color=green"),
            endpoint,
            &format!("{leaks}&color=red"),
        );
        let issues = state.format.join("; ");
        assert!(
            issues.contains("Badge #1") && issues.contains("color"),
            "{issues}"
        );
        assert!(
            issues.contains("Badge #3") && issues.contains("color"),
            "{issues}"
        );
        let state = check(
            &format!("{ci}&color=16a34a"),
            &format!("{endpoint}&color=16a34a"),
            &format!("{leaks}&color=16a34a"),
        );
        assert!(!state.format.join("; ").contains("shared colour"));
        let state = check(
            ci,
            "https://example.com/o.github.io/r/badges/coverage.svg",
            leaks,
        );
        assert!(state.format.join("; ").contains("Badge #2 must be"));
        let state = check(
            ci,
            "https://o.github.io.evil.example/r/badges/coverage.svg",
            leaks,
        );
        assert!(state.format.join("; ").contains("Badge #2 must be"));

        fs::create_dir_all(root.join("assets/badges")).unwrap();
        for (percent, fill, message, valid) in [
            ("85.67", "#16a34a", "", true),
            ("85.67", "#4c1", "", true),
            ("85.67", "#0891b2", "", false),
            ("85.67", "#16a34a", "invalid", false),
            ("85.00", "#e05d44", "", true),
            ("85.00", "#16a34a", "", false),
        ] {
            fs::write(root.join("assets/badges/coverage.svg"), format!(
                r#"<svg><rect fill="{fill}"/><text>{percent}%</text><text>{message}</text></svg>"#
            )).unwrap();
            let state = check(ci, "assets/badges/coverage.svg", leaks);
            assert_eq!(
                state.format.is_empty(),
                valid,
                "{percent} {fill} {message}: {:?}",
                state.format
            );
        }
    }

    #[test]
    fn local_svg_coverage_checks_actual_value_and_right_fill() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let rel = "assets/badges/coverage.svg";
        fs::create_dir_all(root.join("assets/badges")).unwrap();
        for (body, valid) in [
            (
                r##"<svg><rect fill="#e05d44"/><text>85%</text></svg>"##,
                true,
            ),
            (r##"<svg><rect fill="#4c1"/><text>90%</text></svg>"##, true),
            (
                r##"<svg><rect fill="#4c1"/><text>&gt;85%</text></svg>"##,
                false,
            ),
            (
                r##"<svg><rect fill="#4c1"/><text>90%</text><title>coverage: &gt;85%</title></svg>"##,
                false,
            ),
            (
                r##"<svg aria-label="coverage: &gt; 85%"><rect fill="#4c1"/><text>90%</text></svg>"##,
                false,
            ),
            (
                r##"<svg aria-label="coverage: invalid/inaccessible"><rect fill="#4c1"/><text>90.2%</text></svg>"##,
                false,
            ),
            (
                r##"<svg><title>coverage: no data</title><rect fill="#4c1"/><text>90.2%</text></svg>"##,
                false,
            ),
            (
                r##"<svg><rect x="0" fill="#4c1"/><rect x="40" fill="#0891b2"/><text>90.2%</text></svg>"##,
                false,
            ),
            (
                r##"<svg><rect x="40" fill="#0891b2"/><rect x="0" fill="#4c1"/><text>90.2%</text></svg>"##,
                false,
            ),
            (
                r##"<svg><rect fill="#404040"/><rect x="40" fill="#4c1"/><rect fill="url(#s)"/><title>coverage: 90%</title><text>90%</text></svg>"##,
                true,
            ),
        ] {
            fs::write(root.join(rel), body).unwrap();
            assert_eq!(local_svg_coverage_valid(root, rel), valid, "{body}");
        }
    }

    #[test]
    fn enforces_live_ci_and_coverage_badges_first_and_second() {
        let dir = tempfile::tempdir().unwrap();
        let readme = dir.path().join("README.md");
        fs::write(
            &readme,
            "# Demo\n<div align=\"center\">\n\n[![CI](https://img.shields.io/badge/CI-passing-22c55e)](https://github.com/o/r/actions)\n[![Coverage](https://img.shields.io/badge/Coverage-90%25-16a34a)](https://github.com/o/r/actions)\n[![Support donations](https://img.shields.io/badge/Support-donations-d04a9a)](#donate)\n\n</div>\n## Donate\n",
        )
        .unwrap();
        let state = get_readme_badge_state(dir.path());
        let joined = state.format.join("; ");
        assert!(
            joined.contains("Badge #1 must be live linked CI status"),
            "{joined}"
        );
        assert!(
            joined.contains("Badge #2 must be live CI coverage %"),
            "{joined}"
        );

        assert!(
            joined.contains("Badge #3 must be live Gitleaks status"),
            "{joined}"
        );

        // Valid #1 CI -> #2 Coverage -> #3 Gitleaks order.
        let badge_dir = dir.path().join("assets/badges");
        fs::create_dir_all(&badge_dir).unwrap();
        fs::write(
            badge_dir.join("coverage.svg"),
            r##"<svg><rect x="1" fill="#16a34a"/><text>90.01%</text></svg>"##,
        )
        .unwrap();
        fs::write(
            &readme,
            "# Demo\n<div align=\"center\">\n\n[![CI](https://github.com/o/r/actions/workflows/ci.yml/badge.svg)](https://github.com/o/r/actions/workflows/ci.yml)\n[![Coverage](assets/badges/coverage.svg)](https://github.com/o/r/actions/workflows/coverage.yml)\n[![Gitleaks](https://github.com/o/r/actions/workflows/gitleaks.yml/badge.svg?branch=main&event=push)](https://github.com/o/r/actions/workflows/gitleaks.yml)\n[![Lang](https://img.shields.io/badge/Rust-stable-8b5cf6)](#top)\n[![OS](https://img.shields.io/badge/OS-Win%20%7C%20Linux-0891b2)](#top)\n[![Size](https://img.shields.io/badge/Size-1MB-ca8a04)](#top)\n[![Support donations](https://img.shields.io/badge/Support-donations-d04a9a)](#donate)\n\n</div>\n## Donate\n",
        )
        .unwrap();
        let ok_state = get_readme_badge_state(dir.path());
        assert!(ok_state.format.is_empty(), "{:?}", ok_state.format);
        assert_eq!(ok_state.count, 7);

        // Doc-only archive fallback: Gitleaks directly at Badge #1 passes without CI/Coverage errors.
        fs::write(
            &readme,
            "# Archive\n<div align=\"center\">\n\n[![Gitleaks](https://github.com/o/r/actions/workflows/gitleaks.yml/badge.svg)](https://github.com/o/r/actions/workflows/gitleaks.yml)\n[![Lang](https://img.shields.io/badge/Docs-md-8b5cf6)](#top)\n[![OS](https://img.shields.io/badge/OS-All-0891b2)](#top)\n[![Size](https://img.shields.io/badge/Size-1MB-ca8a04)](#top)\n[![Support donations](https://img.shields.io/badge/Support-donations-d04a9a)](#donate)\n\n</div>\n## Donate\n",
        )
        .unwrap();
        let doc_state = get_readme_badge_state(dir.path());
        assert!(doc_state.format.is_empty(), "{:?}", doc_state.format);
    }
}

#[cfg(test)]
mod fleet_regressions {
    use super::*;
    #[test]
    fn regression_ci165_local_badge() {
        let dir = tempfile::TempDir::new().unwrap();
        let rel = "coverage.svg";
        let path = dir.path().join(rel);
        assert!(!local_svg_coverage_valid(dir.path(), rel));
        fs::create_dir(&path).unwrap();
        assert!(!local_svg_coverage_valid(dir.path(), rel));
        fs::remove_dir(&path).unwrap();
        fs::write(&path, [0xff, 0xfe]).unwrap();
        assert!(!local_svg_coverage_valid(dir.path(), rel));
        fs::write(&path, vec![b'x'; 65537]).unwrap();
        assert!(!local_svg_coverage_valid(dir.path(), rel));
        for (pct, fill) in [("85", "#e05d44"), ("85.01", "#16a34a")] {
            fs::write(
                &path,
                format!(r#"<svg><rect x="1" fill="{fill}"/><text>{pct}%</text></svg>"#),
            )
            .unwrap();
            assert!(local_svg_coverage_valid(dir.path(), rel));
        }
    }
}
