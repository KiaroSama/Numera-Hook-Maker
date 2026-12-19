//! Prompt matching and Stop/SubagentStop decision logic (`_promptmatch.ps1`, `_skillstop.ps1`).

use std::collections::{BTreeMap, HashSet};

use regex::Regex;

use super::index_drift::test_skill_candidate;
use super::{LocalSkillEntry, SkillIndex};

const PROMPT_STOP_WORDS: &[&str] = &[
    "the",
    "and",
    "this",
    "that",
    "with",
    "from",
    "into",
    "have",
    "been",
    "what",
    "when",
    "where",
    "which",
    "there",
    "their",
    "would",
    "should",
    "could",
    "about",
    "because",
    "while",
    "these",
    "those",
    "then",
    "than",
    "them",
    "they",
    "your",
    "yours",
    "just",
    "also",
    "only",
    "very",
    "much",
    "many",
    "more",
    "most",
    "some",
    "each",
    "other",
    "over",
    "under",
    "after",
    "before",
    "again",
    "still",
    "even",
    "ever",
    "never",
    "please",
    "thanks",
    "does",
    "done",
    "need",
    "want",
    "make",
    "made",
    "here",
    "must",
    "create",
    "created",
    "file",
    "files",
    "folder",
    "generate",
    "generated",
    "design",
    "report",
    "update",
    "delete",
    "write",
    "read",
    "list",
    "check",
    "build",
    "code",
    "data",
    "text",
    "name",
    "line",
    "page",
    "view",
    "open",
    "close",
    "send",
    "load",
    "save",
    "find",
    "search",
    "project",
    "directory",
    "command",
    "script",
    "agent",
    "tool",
    "skill",
    "used",
    "apply",
    "work",
    "task",
    "step",
];

#[derive(Debug, Clone)]
pub struct InstalledMatch {
    pub name: String,
    pub score: i32,
    pub where_src: String,
    pub path: String,
    pub installation_key: String,
}

#[derive(Debug, Clone)]
pub struct LibraryMatch {
    pub name: String,
    pub score: i32,
    pub path: String,
}

pub fn get_prompt_match_score(leaf: &str, tokens: &[String]) -> i32 {
    let norm: String = leaf
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { ' ' })
        .collect::<String>()
        .to_ascii_lowercase();
    let words: Vec<&str> = norm.split_whitespace().collect();
    if words.is_empty() {
        return 0;
    }
    let mut score = 0i32;
    for t in tokens {
        if words.contains(&t.as_str()) {
            score += 2;
            continue;
        }
        if t.len() >= 5 && words.iter().any(|w| w.starts_with(t.as_str())) {
            score += 1;
        }
    }
    score
}

pub fn get_skill_match_score(leaf: &str, name: &str, desc: &str, tokens: &[String]) -> i32 {
    let mut score = get_prompt_match_score(leaf, tokens);
    if !name.trim().is_empty() {
        score = score.max(get_prompt_match_score(name, tokens));
    }
    if !desc.trim().is_empty() {
        let norm: String = desc
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { ' ' })
            .collect::<String>()
            .to_ascii_lowercase();
        let dwords: HashSet<&str> = norm.split_whitespace().collect();
        let hits = tokens
            .iter()
            .filter(|t| dwords.contains(t.as_str()))
            .take(2)
            .count() as i32;
        score += hits;
    }
    score
}

pub(super) fn match_prompt_skills(
    prompt: &str,
    by_name: &BTreeMap<String, LocalSkillEntry>,
    index: &SkillIndex,
    installed_names: &HashSet<String>,
) -> (Vec<InstalledMatch>, Vec<LibraryMatch>) {
    let stripped = Regex::new(r"(?im)^[ \t]*Skills used:.*$")
        .map(|r| r.replace_all(prompt, " ").into_owned())
        .unwrap_or_else(|_| prompt.to_owned());

    let mut tokens: Vec<String> = Vec::new();
    let lower = stripped.to_ascii_lowercase();
    for part in lower.split(|c: char| !c.is_ascii_lowercase() && !c.is_ascii_digit()) {
        if part.len() < 4 || part.len() > 32 {
            continue;
        }
        if PROMPT_STOP_WORDS.contains(&part) || tokens.iter().any(|t| t == part) {
            continue;
        }
        tokens.push(part.to_owned());
        if tokens.len() >= 14 {
            break;
        }
    }

    let fa_rust = "(?:\u{0628}\u{0627}\u{0632}\u{0646}\u{0648}\u{06CC}\u{0633}\u{06CC}|\u{067E}\u{0648}\u{0631}\u{062A}|\u{062A}\u{0628}\u{062F}\u{06CC}\u{0644}|\u{0645}\u{0647}\u{0627}\u{062C}\u{0631}\u{062A}|\u{0634}\u{062A}\u{0627}\u{0628})[^\\r\\n]{0,80}\u{0628}\u{0647}[ \\t]+(?:\u{0631}\u{0627}\u{0633}\u{062A}|rust\\b)";
    let is_hot = Regex::new(
        r"(?i)\bfast-anything\b|\b(?:profil\w*|accelerat\w*|optimi[sz]\w*|speed[ \t]+up|port\w*)\b[^.\r\n]{0,100}\b(?:hot[- ]?path|hot(?:test)?[ \t]+(?:pure[ \t]+)?functions?|hotspots?|pure[ \t]+functions?)\b",
    )
    .is_ok_and(|r| r.is_match(&stripped));
    let mut is_rust = Regex::new(&format!(
        r"(?i)(\brust-anything\b|\b(?:port\w*|rewrit\w*|migrat\w*|convert\w*|translat\w*|accelerat\w*|speed[ \t]+up)\b[^\r\n]{{0,80}}\b(?:to|in|into)[ \t]+rust\b|\brust[ \t]+(?:port|rewrite|migration)\b|{fa_rust})"
    ))
    .is_ok_and(|r| r.is_match(&stripped));
    if is_hot
        && !Regex::new(r"(?i)\brust-anything\b|\b(?:rewrite|port)\b[^.\r\n]{0,60}\b(?:entire|whole|full)\s+(?:app|module|project|service)\b")
            .is_ok_and(|r| r.is_match(&stripped))
    {
        is_rust = false;
    }
    let is_non_rust = !is_rust
        && Regex::new(
            r"(?i)(\btranslate-programming-language\b|\b(?:port\w*|rewrit\w*|migrat\w*|convert\w*|translat\w*)\b[^\r\n]{0,80}\b(?:to|into)[ \t]+(?:python|typescript|javascript|node(?:\.js)?|go|golang|java|kotlin|swift|c#|csharp|dotnet|c\+\+|cpp|ruby|php|dart)\b)",
        )
        .is_ok_and(|r| r.is_match(&stripped));

    if tokens.is_empty() && !is_rust && !is_non_rust {
        return (Vec::new(), Vec::new());
    }

    let mut installed: Vec<InstalledMatch> = Vec::new();
    let mut library: Vec<LibraryMatch> = Vec::new();
    let prog_lang_re = Regex::new(r"(?i)\bprogramming[- ]language\b").ok();
    let persian_re = Regex::new(
        r"(?i)\b(?:persian|farsi)\b[^.\r\n]{0,48}\b(?:text|(?:bot |ui )?copy|prose|doc(?:ument)?s?|writ\w*|translat\w*)\b|[\u0600-\u06ff]{3}[^\r\n]{0,30}[\u0600-\u06ff]{3}",
    )
    .ok();
    let comic_build_re = Regex::new(
        r"(?i)\b(?:adapt|turn|convert)\w*\b[^.\r\n]{0,100}\b(?:into|to)\s+(?:an?\s+)?(?:english\s+)?(?:comic|manga|webtoon)\b",
    )
    .ok();
    let comic_color_re = Regex::new(
        r"(?i)\bcolori[sz]\w*\b[^\r\n]{0,80}\b(?:comics?|manga|manhwa|manhua)\b|\b(?:comics?|manga|manhwa|manhua)\b[^\r\n]{0,80}\bcolori[sz]\w*\b",
    )
    .ok();
    let nvsf_re = Regex::new(
        r"(?i)\b(?:burn(?:ed|t)[ -]in|hard[- ]?coded|hard)[ -]+(?:video[ -]+)?subtitles?\b|\bnvsf(?:-(?:doctor|extract|project|queue))?\b",
    )
    .ok();
    let special_plugin_rules: &[(&str, Option<&Regex>)] = &[
        ("persian-writing:persian-writing", persian_re.as_ref()),
        (
            "numera-comic-builder:numera-comic-builder",
            comic_build_re.as_ref(),
        ),
        (
            "numera-comic-colorizer:numera-comic-colorizer",
            comic_color_re.as_ref(),
        ),
        (
            "numera-video-sub-finder:numera-video-sub-finder",
            nvsf_re.as_ref(),
        ),
    ];

    for entry in by_name.values() {
        if entry.status == "disabled" {
            continue;
        }
        if entry.explicit == "1" {
            let pat = format!(r"(?i)(?:^|\s)/{}(?:\b|$)", regex::escape(&entry.name));
            if !Regex::new(&pat).is_ok_and(|r| r.is_match(&stripped)) {
                continue;
            }
        }
        let s = if entry.name.eq_ignore_ascii_case("fast-anything") {
            if !is_hot {
                continue;
            }
            12
        } else if entry.name.eq_ignore_ascii_case("rust-anything") {
            if !is_rust {
                continue;
            }
            12
        } else if entry
            .name
            .eq_ignore_ascii_case("translate-programming-language")
        {
            if is_rust
                || (!is_non_rust && !prog_lang_re.as_ref().is_some_and(|r| r.is_match(&stripped)))
            {
                continue;
            }
            get_prompt_match_score(&entry.name, &tokens).max(10)
        } else {
            get_prompt_match_score(&entry.name, &tokens)
        };
        if s > 0 {
            let mut srcs = entry.sources.to_vec();
            srcs.sort();
            installed.push(InstalledMatch {
                name: entry.name.clone(),
                score: s,
                where_src: srcs.join("+"),
                path: String::new(),
                installation_key: String::new(),
            });
        }
    }

    for p in &index.plugin {
        if !test_skill_candidate(p) {
            continue;
        }
        let special_12 = special_plugin_rules.iter().any(|(inv, re)| {
            p.invocation.eq_ignore_ascii_case(inv) && re.is_some_and(|r| r.is_match(&stripped))
        });
        let s = if p.leaf.eq_ignore_ascii_case("rust-anything")
            || p.name.eq_ignore_ascii_case("rust-anything")
        {
            if !is_rust {
                continue;
            }
            12
        } else if p
            .leaf
            .eq_ignore_ascii_case("translate-programming-language")
            || p.name
                .eq_ignore_ascii_case("translate-programming-language")
        {
            if is_rust
                || (!is_non_rust && !prog_lang_re.as_ref().is_some_and(|r| r.is_match(&stripped)))
            {
                continue;
            }
            get_skill_match_score(&p.leaf, &p.name, &p.description, &tokens).max(10)
        } else if p.leaf.eq_ignore_ascii_case("fast-anything") {
            if !is_hot {
                continue;
            }
            12
        } else if special_12 {
            12
        } else {
            let id_sig = get_prompt_match_score(&p.leaf, &tokens)
                .max(get_prompt_match_score(&p.name, &tokens));
            if id_sig <= 0 {
                continue;
            }
            get_skill_match_score(&p.leaf, &p.name, &p.description, &tokens)
        };
        if s > 0 {
            installed.push(InstalledMatch {
                name: p.invocation.clone(),
                score: s,
                where_src: p.source.clone(),
                path: p.path.clone(),
                installation_key: p.installation_key.clone(),
            });
        }
    }

    for l in &index.library {
        if installed_names.contains(&l.leaf.to_ascii_lowercase()) {
            continue;
        }
        if l.leaf
            .eq_ignore_ascii_case("translate-programming-language")
            && is_rust
        {
            continue;
        }
        if l.leaf.eq_ignore_ascii_case("rust-anything") && !is_rust {
            continue;
        }
        let s = if l.leaf.eq_ignore_ascii_case("rust-anything") && is_rust {
            12
        } else {
            get_skill_match_score(&l.leaf, &l.name, &l.description, &tokens)
        };
        if s > 0 {
            library.push(LibraryMatch {
                name: l.leaf.clone(),
                score: s,
                path: l.path.clone(),
            });
        }
    }

    installed.sort_by(|a, b| {
        let rank = |w: &str| {
            if w.contains("project") {
                0
            } else if w.contains("global") {
                1
            } else {
                2
            }
        };
        b.score
            .cmp(&a.score)
            .then_with(|| rank(&a.where_src).cmp(&rank(&b.where_src)))
            .then_with(|| a.name.cmp(&b.name))
    });
    installed.truncate(6);
    library.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.name.cmp(&b.name)));
    library.truncate(5);
    (installed, library)
}

#[cfg(test)]
mod parity_tests {
    use super::*;
    use crate::skills_check::discovery_core::new_discovered_skill;

    #[test]
    fn mixed_case_comic_skill_remains_in_a_crowded_shortlist() {
        let sandbox = tempfile::tempdir().unwrap();
        let package = "Numera-Comic-Builder";
        let skill = sandbox.path().join("storyteller");
        std::fs::create_dir(&skill).unwrap();
        std::fs::write(
            skill.join("SKILL.md"),
            "---\nname: Numera-Comic-Builder\ndescription: Illustrated storytelling\n---\n",
        )
        .unwrap();
        let plugin =
            new_discovered_skill(package, &skill, "claude-plugin", "", true, "claude", false);
        assert_eq!(
            plugin.invocation,
            "Numera-Comic-Builder:Numera-Comic-Builder"
        );
        let index = SkillIndex {
            plugin: vec![plugin],
            ..SkillIndex::default()
        };
        let local = (0..6)
            .map(|idx| {
                let name = format!("english-comic-reference-{idx}");
                (
                    name.clone(),
                    LocalSkillEntry {
                        name,
                        sources: vec!["project".to_owned()],
                        hashes: Vec::new(),
                        status: "enabled".to_owned(),
                        explicit: "0".to_owned(),
                    },
                )
            })
            .collect();
        let (offered, _) = match_prompt_skills(
            "Turn this novel into an English comic",
            &local,
            &index,
            &HashSet::new(),
        );
        assert_eq!(offered.len(), 6);
        assert_eq!(offered[0].name, "Numera-Comic-Builder:Numera-Comic-Builder");
        assert_eq!(offered[0].score, 12);
    }
}
