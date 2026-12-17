//! Shortlist session state persistence and Stop/SubagentStop gate decision (`_skillstop.ps1`).

use std::fs;
use std::path::{Path, PathBuf};

use nhm_core::hash::short_hash;
use regex::{Regex, RegexBuilder};

use super::index_drift::SKILLS_REQUIRED_LINE;

const SKILL_SHORTLIST_VERSION: &str = "2";
const SKILL_ACCOUNTED_MARKER: &str = "|";

pub fn get_skill_shortlist_path(state_dir: &Path, project_key: &str, session_id: &str) -> PathBuf {
    state_dir.join(format!(
        "SkillsCheck-shortlist-{project_key}-{}.txt",
        short_hash(session_id)
    ))
}

fn save_skill_session_record(path: &Path, offered: &[String], accounted: &[String]) {
    if let Some(p) = path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let mut lines = vec![format!(
        "HookMakerSkillsShortlist|{SKILL_SHORTLIST_VERSION}"
    )];
    lines.extend(offered.iter().cloned());
    for a in accounted {
        lines.push(format!("{SKILL_ACCOUNTED_MARKER}{a}"));
    }
    let _ = fs::write(path, lines.join("\n"));
}

fn add_skill_names(existing: &[String], additions: &[String], cap: usize) -> Vec<String> {
    let mut seen: Vec<String> = existing.to_vec();
    for raw in additions {
        let clean = raw.trim();
        if clean.is_empty() || clean.contains('|') {
            continue;
        }
        if seen.iter().any(|s| s == clean) {
            continue;
        }
        seen.push(clean.to_owned());
        if seen.len() >= cap {
            break;
        }
    }
    seen
}

pub fn get_skill_shortlist(path: &Path) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut lines = raw.lines();
    let Some(head_line) = lines.next() else {
        return Vec::new();
    };
    let head: Vec<&str> = head_line.split('|').collect();
    if head.first().copied() != Some("HookMakerSkillsShortlist")
        || head.get(1).copied() != Some(SKILL_SHORTLIST_VERSION)
    {
        return Vec::new();
    }
    lines
        .filter(|l| !l.is_empty() && !l.starts_with(SKILL_ACCOUNTED_MARKER))
        .map(str::to_owned)
        .collect()
}

pub fn get_skill_accounted(path: &Path) -> Vec<String> {
    let Ok(raw) = fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut lines = raw.lines();
    let Some(head_line) = lines.next() else {
        return Vec::new();
    };
    let head: Vec<&str> = head_line.split('|').collect();
    if head.first().copied() != Some("HookMakerSkillsShortlist")
        || head.get(1).copied() != Some(SKILL_SHORTLIST_VERSION)
    {
        return Vec::new();
    }
    lines
        .filter_map(|l| l.strip_prefix(SKILL_ACCOUNTED_MARKER))
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect()
}

pub fn save_skill_shortlist(path: &Path, names: &[String]) {
    if names.is_empty() {
        return;
    }
    let offered = add_skill_names(&get_skill_shortlist(path), names, 24);
    let accounted = get_skill_accounted(path);
    save_skill_session_record(path, &offered, &accounted);
}

pub fn save_skill_accounted(path: &Path, names: &[String]) {
    if names.is_empty() {
        return;
    }
    let offered = get_skill_shortlist(path);
    let accounted = add_skill_names(&get_skill_accounted(path), names, 64);
    save_skill_session_record(path, &offered, &accounted);
}

pub fn test_substantive_work(raw_transcript: &str) -> bool {
    !raw_transcript.trim().is_empty()
        && Regex::new(r#""name"[ \t]*:[ \t]*"(Write|Edit|MultiEdit|NotebookEdit)""#)
            .is_ok_and(|r| r.is_match(raw_transcript))
}

pub fn get_skills_used_line(text: &str) -> Option<String> {
    if text.trim().is_empty() {
        return None;
    }
    let re = RegexBuilder::new(
        r"(?:^|\\n)[ \t]{0,8}(?:[-*>#]+[ \t]{0,4})?(?:\*\*)?Skills?[ \t]+used[ \t]*:([^\r\n]*)",
    )
    .case_insensitive(true)
    .multi_line(true)
    .build()
    .ok()?;
    let caps = re.captures(text)?;
    let raw = &caps[1];
    let val = if let Some((before, _)) = raw.split_once("\\n") {
        before
    } else {
        raw
    };
    Some(val.to_owned())
}

pub fn test_library_skill_read(raw_transcript: &str, leaf: &str) -> bool {
    if raw_transcript.trim().is_empty() || leaf.trim().is_empty() {
        return false;
    }
    let pat = format!(
        r#""file_path"[ \t]*:[ \t]*"[^"]*(?:\\\\|/){}(?:\\\\|/)SKILL\.md""#,
        regex::escape(leaf)
    );
    Regex::new(&pat).is_ok_and(|r| r.is_match(raw_transcript))
}

fn is_token_edge_char(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '.' | ':' | '/' | '-')
}

fn is_trailing_disallowed(rest: &str) -> bool {
    let Some(first) = rest.chars().next() else {
        return false;
    };
    if first.is_alphanumeric() || matches!(first, '_' | '.' | '/' | '-') {
        return true;
    }
    if first == ':' {
        return rest[1..].chars().next().is_some_and(|c| !c.is_whitespace());
    }
    false
}

fn contains_exact_token(haystack: &str, needle: &str) -> bool {
    if needle.is_empty() {
        return false;
    }
    for (idx, _) in haystack.match_indices(needle) {
        let before_ok = haystack[..idx]
            .chars()
            .next_back()
            .is_none_or(|c| !is_token_edge_char(c));
        let after_ok = !is_trailing_disallowed(&haystack[idx + needle.len()..]);
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

pub struct UnusedShortlistResult {
    pub names: Vec<String>,
    pub all: Vec<String>,
    pub total: usize,
    pub answered: Vec<String>,
}

pub fn get_unused_shortlisted_skills(
    shortlist: &[String],
    accounted: &[String],
    raw_transcript: &str,
    used_line: Option<&str>,
    client_label: &str,
) -> UnusedShortlistResult {
    let mut missing = Vec::new();
    let mut answered = Vec::new();
    let mut total = 0usize;
    let none_re = Regex::new(r"(?i)^\s*none\b").ok();

    for raw in shortlist {
        let n = raw.trim();
        if n.is_empty() || accounted.iter().any(|a| a == n) {
            continue;
        }
        let leaf = n
            .rsplit_once(':')
            .filter(|(_, r)| !r.is_empty())
            .map_or(n, |(_, r)| r);
        let skill_pat = format!(r#""skill"[ \t]*:[ \t]*"{}""#, regex::escape(n));
        if Regex::new(&skill_pat).is_ok_and(|r| r.is_match(raw_transcript)) {
            answered.push(n.to_owned());
            continue;
        }
        if (n == leaf || (leaf == "rust-anything" && client_label != "claude"))
            && test_library_skill_read(raw_transcript, leaf)
        {
            answered.push(n.to_owned());
            continue;
        }
        if let Some(ul) = used_line
            && !ul.trim().is_empty()
        {
            let exact = contains_exact_token(ul, n);
            let unique_skip = if n != leaf && none_re.as_ref().is_some_and(|r| r.is_match(ul)) {
                let same_leaf_count = shortlist
                    .iter()
                    .filter(|s| s.split(':').next_back() == Some(leaf))
                    .count();
                same_leaf_count == 1 && contains_exact_token(ul, leaf)
            } else {
                false
            };
            if exact || unique_skip {
                answered.push(n.to_owned());
                continue;
            }
        }
        total += 1;
        if missing.len() < 6 {
            missing.push(n.to_owned());
        }
    }

    let all: Vec<String> = shortlist
        .iter()
        .map(|s| s.trim())
        .filter(|n| {
            !n.is_empty() && !accounted.iter().any(|a| a == n) && !answered.iter().any(|a| a == n)
        })
        .map(str::to_owned)
        .collect();

    UnusedShortlistResult {
        names: missing,
        all,
        total,
        answered,
    }
}

pub struct SkillClosingDecision {
    pub kind: &'static str,
    pub token: String,
    pub text: String,
    pub answered: Vec<String>,
}

pub fn get_skill_closing_decision(
    closing_text: &str,
    raw_transcript: &str,
    shortlist: &[String],
    accounted: &[String],
    skill_invoked: bool,
    client_label: &str,
) -> SkillClosingDecision {
    let used_line = get_skills_used_line(closing_text);
    let mut unused = Vec::new();
    let mut outstanding_all = Vec::new();
    let mut answered_now = Vec::new();
    let mut outstanding_total = 0usize;

    if !shortlist.is_empty() {
        let o = get_unused_shortlisted_skills(
            shortlist,
            accounted,
            raw_transcript,
            used_line.as_deref(),
            client_label,
        );
        unused = o.names;
        outstanding_all = o.all;
        outstanding_total = o.total;
        answered_now = o.answered;
    }

    let named = unused.join(", ");
    let named_all = outstanding_all.join(", ");
    let scale = if outstanding_total > unused.len() {
        format!(" ({outstanding_total} outstanding, ALL: {named_all})")
    } else {
        String::new()
    };

    if used_line.is_some() {
        if unused.is_empty() {
            return SkillClosingDecision {
                kind: "silent",
                token: "accounted".to_owned(),
                text: String::new(),
                answered: answered_now,
            };
        }
        return SkillClosingDecision {
            kind: "block",
            token: format!("shortlisted-unused|{named}"),
            text: [
                format!("INSTALLED prompt matches unused: {named}.{scale}"),
                "call!=loaded/executed/verified; report failed/unavailable/unsupported.".to_owned(),
                format!(
                    "Clear: exact keys/outcomes OR \"Skills used: none -{named}: <each reason>\"."
                ),
            ]
            .join("\n"),
            answered: answered_now,
        };
    }

    if skill_invoked {
        return SkillClosingDecision {
            kind: "block",
            token: "missing-after-invoke".to_owned(),
            text: [
                "Skills invoked, closing names missing.".to_owned(),
                "Final standalone \"Skills used: <exact invoked/applied names>\"; read-only/presence != used.".to_owned(),
            ]
            .join("\n"),
            answered: answered_now,
        };
    }

    if test_substantive_work(raw_transcript) {
        let mut lines = vec!["Files changed; final \"Skills used:\" missing.".to_owned()];
        if !unused.is_empty() {
            lines.push(format!(
                "INSTALLED prompt matches unused: {named}.{scale} Verify exposure; no auto changes."
            ));
        }
        lines.push("Clear: final \"Skills used: <names>\" or \"Skills used: none - <reason>\"; no omission.".to_owned());
        return SkillClosingDecision {
            kind: "block",
            token: format!("missing-after-work|{named}"),
            text: lines.join("\n"),
            answered: answered_now,
        };
    }

    SkillClosingDecision {
        kind: "advisory",
        token: "none-invoked".to_owned(),
        text: [
            "SKILL POLICY CHECK - no skill was invoked this session.".to_owned(),
            "Specialized work may have an installed match; verify exact key/exposure before use."
                .to_owned(),
            format!("Summary line: {SKILLS_REQUIRED_LINE}"),
        ]
        .join("\n"),
        answered: answered_now,
    }
}
