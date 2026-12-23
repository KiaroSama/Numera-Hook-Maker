//! Shortlist session state persistence and Stop/SubagentStop gate decision (`_skillstop.ps1`).

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use nhm_core::hash::short_hash;
use nhm_core::mcp_disable::{
    get_project_disabled_mcp_servers, read_mcp_disable_json_file, test_mcp_server_disabled,
};
use regex::{Regex, RegexBuilder};
use serde_json::Value;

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
    let lower = raw_transcript.to_ascii_lowercase();
    let leaf_low = leaf.to_ascii_lowercase();
    let needle_unix = format!("/{leaf_low}/skill.md\"");
    let needle_win = format!("\\{leaf_low}\\skill.md\"");
    let needle_esc = format!("\\\\{leaf_low}\\\\skill.md\"");
    let needle_mix1 = format!("/{leaf_low}\\\\skill.md\"");
    let needle_mix2 = format!("\\\\{leaf_low}/skill.md\"");
    let mut from = 0usize;
    while let Some(rel) = lower[from..].find("\"file_path\"") {
        let start = from + rel;
        let line_end = lower[start..].find('\n').map_or(lower.len(), |i| start + i);
        let slice = &lower[start..line_end];
        if slice.contains(&needle_unix)
            || slice.contains(&needle_win)
            || slice.contains(&needle_esc)
            || slice.contains(&needle_mix1)
            || slice.contains(&needle_mix2)
        {
            return true;
        }
        from = start + 11;
    }
    false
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
        let skill_needle = format!("\"{n}\"");
        let has_skill_call = {
            let mut from = 0usize;
            let mut hit = false;
            while let Some(rel) = raw_transcript[from..].find("\"skill\"") {
                let start = from + rel + 7;
                let rest = raw_transcript[start..].trim_start_matches([' ', '\t']);
                if let Some(after_colon) = rest.strip_prefix(':') {
                    let val = after_colon.trim_start_matches([' ', '\t']);
                    if val.starts_with(&skill_needle) {
                        hit = true;
                        break;
                    }
                }
                from = start;
            }
            hit
        };
        if has_skill_call {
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

pub fn get_apk_re_session_path(state_dir: &Path, project_key: &str, session_id: &str) -> PathBuf {
    state_dir.join(format!(
        "SkillsCheck-apk-re-{project_key}-{}.flag",
        short_hash(session_id)
    ))
}

pub fn mark_apk_re_session(state_dir: &Path, project_key: &str, session_id: &str) {
    let path = get_apk_re_session_path(state_dir, project_key, session_id);
    if let Some(p) = path.parent() {
        let _ = fs::create_dir_all(p);
    }
    let _ = fs::write(path, "1");
}

pub fn has_apk_re_session_marker(state_dir: &Path, project_key: &str, session_id: &str) -> bool {
    get_apk_re_session_path(state_dir, project_key, session_id).is_file()
}

pub fn test_apk_re_substantive_work(raw_transcript: &str) -> bool {
    if test_substantive_work(raw_transcript) {
        return true;
    }
    !raw_transcript.trim().is_empty()
        && Regex::new(
            r"(?i)\b(?:apktool|jadx|smali|baksmali|apksigner|zipalign|repack\.py|frida|objection)\b|unzip[^\r\n]{0,120}\.(?:apk|aab)\b",
        )
        .is_ok_and(|r| r.is_match(raw_transcript))
}

pub fn is_apk_re_pair_disabled(cwd: &str, config: &HashMap<String, String>) -> bool {
    let settings_paths: Vec<String> = config
        .get("CLAUDE_SETTINGS_FILES")
        .map(|s| {
            s.split(';')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    let disabled_mcps = get_project_disabled_mcp_servers(cwd, "", &settings_paths);
    if test_mcp_server_disabled(&disabled_mcps, "REA") {
        return true;
    }
    let files = if !settings_paths.is_empty() {
        settings_paths
    } else if !cwd.trim().is_empty() {
        let root = Path::new(cwd);
        vec![
            root.join(".claude")
                .join("settings.json")
                .to_string_lossy()
                .into_owned(),
            root.join(".claude")
                .join("settings.local.json")
                .to_string_lossy()
                .into_owned(),
        ]
    } else {
        Vec::new()
    };
    let mut plugin_state: HashMap<String, bool> = HashMap::new();
    for file in files {
        let Some(Value::Object(doc)) = read_mcp_disable_json_file(&file) else {
            continue;
        };
        if let Some(Value::Object(ep)) = doc.get("enabledPlugins") {
            for (k, v) in ep {
                if let Some(b) = v.as_bool() {
                    let lc = k.to_ascii_lowercase();
                    let alias = lc.split('@').next().unwrap_or(&lc).to_owned();
                    plugin_state.insert(alias, b);
                }
            }
        }
    }
    plugin_state.get("apk-reverse") == Some(&false) || plugin_state.get("rea") == Some(&false)
}

pub fn get_missing_apk_re_pair_skills(
    closing_text: &str,
    raw_transcript: &str,
) -> Vec<&'static str> {
    let used_line = get_skills_used_line(closing_text).unwrap_or_default();
    let has_skill = |full: &str, leaf: &str| {
        let invoked_pat = format!(
            r#""skill"[ \t]*:[ \t]*"(?:{}|{})""#,
            regex::escape(full),
            regex::escape(leaf)
        );
        let invoked = Regex::new(&invoked_pat).is_ok_and(|r| r.is_match(raw_transcript));
        let cited =
            contains_exact_token(&used_line, full) || contains_exact_token(&used_line, leaf);
        invoked || cited
    };
    let mut missing = Vec::new();
    if !has_skill("apk-reverse:apk-reverse", "apk-reverse") {
        missing.push("apk-reverse:apk-reverse");
    }
    if !has_skill("rea:reverse-engineer-anything", "reverse-engineer-anything") {
        missing.push("rea:reverse-engineer-anything");
    }
    missing
}

pub fn get_apk_re_pair_decision(
    base: SkillClosingDecision,
    closing_text: &str,
    raw_transcript: &str,
    apk_re_active: bool,
    pair_disabled: bool,
) -> SkillClosingDecision {
    if !apk_re_active || pair_disabled || !test_apk_re_substantive_work(raw_transcript) {
        return base;
    }
    let missing = get_missing_apk_re_pair_skills(closing_text, raw_transcript);
    if missing.is_empty() {
        return base;
    }
    let list = missing.join(", ");
    let note = format!(
        "ANDROID APK RE pair missing: {list}. Pair apk-reverse:apk-reverse + rea:reverse-engineer-anything (global-apk-reverse-rules.md) and cite both in \"Skills used:\"."
    );
    if base.kind == "block" {
        SkillClosingDecision {
            kind: "block",
            token: format!("{}|apk-pair:{list}", base.token),
            text: format!("{}\n{note}", base.text),
            answered: base.answered,
        }
    } else {
        SkillClosingDecision {
            kind: "block",
            token: format!("apk-pair-missing|{list}"),
            text: note,
            answered: base.answered,
        }
    }
}

#[cfg(test)]
mod apk_pair_tests {
    use super::*;

    #[test]
    fn apk_re_pair_gate_blocks_missing_or_partial_pair_and_stands_down_when_disabled() {
        let base_silent = SkillClosingDecision {
            kind: "silent",
            token: "accounted".into(),
            text: String::new(),
            answered: Vec::new(),
        };
        let edit_tx = r#"{"name":"Bash","input":{"command":"apktool d app.apk"}}"#;

        // Read-only question with no edits/RE commands does not block.
        let ro = get_apk_re_pair_decision(
            SkillClosingDecision {
                kind: "advisory",
                token: "none-invoked".into(),
                text: String::new(),
                answered: Vec::new(),
            },
            "How does APK signing work?",
            "",
            true,
            false,
        );
        assert_eq!(ro.kind, "advisory");

        // Partial citation (only one of the mandatory pair) blocks.
        let partial = get_apk_re_pair_decision(
            SkillClosingDecision {
                kind: "silent",
                token: "accounted".into(),
                text: String::new(),
                answered: Vec::new(),
            },
            "Skills used: apk-reverse:apk-reverse",
            edit_tx,
            true,
            false,
        );
        assert_eq!(partial.kind, "block");
        assert!(partial.text.contains("rea:reverse-engineer-anything"));
        assert!(!partial.text.contains("missing: apk-reverse:apk-reverse"));

        // Both cited passes silently.
        let both = get_apk_re_pair_decision(
            base_silent,
            "Skills used: apk-reverse:apk-reverse, rea:reverse-engineer-anything",
            edit_tx,
            true,
            false,
        );
        assert_eq!(both.kind, "silent");

        // Disabled plugin/MCP policy stands down cleanly.
        let disabled = get_apk_re_pair_decision(
            SkillClosingDecision {
                kind: "silent",
                token: "accounted".into(),
                text: String::new(),
                answered: Vec::new(),
            },
            "Done",
            edit_tx,
            true,
            true,
        );
        assert_eq!(disabled.kind, "silent");
    }

    #[test]
    fn apk_re_pair_disabled_respects_local_settings_json() {
        let dir = tempfile::tempdir().unwrap();
        let settings = dir.path().join("settings.local.json");
        fs::write(
            &settings,
            r#"{"enabledPlugins":{"apk-reverse@local":false}}"#,
        )
        .unwrap();
        let cfg = HashMap::from([(
            "CLAUDE_SETTINGS_FILES".to_owned(),
            settings.to_string_lossy().into_owned(),
        )]);
        assert!(is_apk_re_pair_disabled(dir.path().to_str().unwrap(), &cfg));

        fs::write(
            &settings,
            r#"{"enabledPlugins":{"apk-reverse@local":true,"rea@local":true}}"#,
        )
        .unwrap();
        assert!(!is_apk_re_pair_disabled(dir.path().to_str().unwrap(), &cfg));
    }
}
