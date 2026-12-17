//! README badge & Donate inspection helpers for `Github-Baseline-Check`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{BufRead, BufReader};
use std::path::Path;

use regex::Regex;

pub(super) const BADGE_GUIDANCE: &str = "BEFORE README: global-repository-rules.md README FULL; 12 to 16 verified badges/Donate (live/tag-linked section-synced; end: ## Author -> brief ## License -> ## Donate last). App logo/signing: global-project-lifecycle-rules.md FULL.";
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
}

struct BadgeEntry {
    url: String,
    target: String,
    hex: String,
    live_flat_square: bool,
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
    let re_badge = Regex::new(
        r#"(?i)(img\.shields\.io/|badge\.fury\.io/|codecov\.io/.+/(graph/)?badge|coveralls\.io/repos/.+/badge|/actions/workflows/[^)\s"']+/badge\.svg|/workflows/[^)\s"']+/badge\.svg|readthedocs\.org/projects/.+/badge|sonarcloud\.io/api/project_badges|snyk\.io/test/.+/badge|zenodo\.org/badge|static\.pepy\.tech/|pepy\.tech/badge|api\.netlify\.com/api/v1/badges|img\.badgesize\.io/|badgen\.net/)"#,
    )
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

    ReadmeBadgeState {
        found: true,
        count: urls.len(),
        readable: true,
        donate_badge,
        donate_section,
        centred: outside_centre == 0,
        format: get_readme_badge_format_issues(&head_lines),
    }
}

fn get_readme_badge_format_issues(lines: &[String]) -> Vec<String> {
    let Ok(re_link) = Regex::new(
        r"(?i)\[!\[[^\]]*\]\(\s*(https?://img\.shields\.io/[^)\s]+)\s*\)\]\(\s*([^)\s]*)\s*\)",
    ) else {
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

    let mut badges: Vec<BadgeEntry> = Vec::new();
    for line in lines {
        for cap in re_link.captures_iter(line) {
            let url = cap.get(1).map(|m| m.as_str()).unwrap_or("").to_owned();
            let target = cap.get(2).map(|m| m.as_str()).unwrap_or("").to_owned();
            let live_flat_square = re_live.is_match(&url) && re_flat.is_match(&url);
            let hex = if let Some(h) = re_hex.captures(&url).and_then(|c| c.get(1)) {
                h.as_str().to_ascii_lowercase()
            } else if live_flat_square && let Some(h) = re_col.captures(&url).and_then(|c| c.get(1))
            {
                h.as_str().to_ascii_lowercase()
            } else {
                String::new()
            };
            badges.push(BadgeEntry {
                url,
                target,
                hex,
                live_flat_square,
            });
        }
    }
    if badges.is_empty() {
        return Vec::new();
    }
    let mut issues = Vec::new();
    let hexes: Vec<&str> = badges
        .iter()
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
                || b.hex.is_empty()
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
