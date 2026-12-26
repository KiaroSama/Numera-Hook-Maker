//! Prompt matching and Stop/SubagentStop decision logic (`_promptmatch.ps1`, `_skillstop.ps1`).

use std::collections::{BTreeMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;

static RE_REVERSE_SKILL_PROMPT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:reverse[- ]?engineer\w*|decompile|disassembl\w*|ghidra|ida|radare2|rizin|frida|firmware|malware|binary[- ]diff|protocol[- ]reverse|mobile[- ]reverse)\b").ok()
});
static RE_OXLINT_PROMPT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:oxlint|oxfmt|oxc|eslint|prettier|eslintrc|prettierrc|lint(?:er|ing)?|tsconfig|biome|migrate-oxlint-config)\b|@cloudflare/oxlint-config|\b(?:typescript|javascript|ts|js|jsx|tsx)\b[^\r\n]{0,60}\b(?:lint\w*|format\w*|review\w*|config\w*|strict|migrat\w*|audit\w*|check\w*)\b|\b(?:lint\w*|format\w*|review\w*|audit\w*|migrat\w*)\b[^\r\n]{0,60}\b(?:typescript|javascript|ts|js|jsx|tsx)\b",
    )
    .ok()
});
static RE_PERSIAN_PLUGIN: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:persian|farsi)\b[^.\r\n]{0,48}\b(?:text|(?:bot |ui )?copy|prose|doc(?:ument)?s?|writ\w*|translat\w*)\b|[\u0600-\u06ff]{3}[^\r\n]{0,30}[\u0600-\u06ff]{3}",
    )
    .ok()
});
static RE_COMIC_BUILD: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:adapt|turn|convert)\w*\b[^.\r\n]{0,100}\b(?:into|to)\s+(?:an?\s+)?(?:english\s+)?(?:comic|manga|webtoon)\b",
    )
    .ok()
});
static RE_COMIC_COLOR: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\bcolori[sz]\w*\b[^\r\n]{0,80}\b(?:comics?|manga|manhwa|manhua)\b|\b(?:comics?|manga|manhwa|manhua)\b[^\r\n]{0,80}\bcolori[sz]\w*\b",
    )
    .ok()
});
static RE_NVSF: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:burn(?:ed|t)[ -]in|hard[- ]?coded|hard)[ -]+(?:video[ -]+)?subtitles?\b|\bnvsf(?:-(?:doctor|extract|project|queue))?\b",
    )
    .ok()
});
static RE_AVOID_AI_WRITING: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:avoid[- ]ai[- ]writing|humaniz\w*|de-?ai|ai[- ]?isms?|readme|changelog|documentation|prose|blog\s+post|release\s+notes|copywrit\w*)\b",
    )
    .ok()
});
static RE_UX_WRITING: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:ux[- ]?writing|microcopy|ui\s+copy|interface\s+copy|button\s+(?:label|copy)|empty\s+state|error\s+message|dialog|modal|toast|tooltip|placeholder|onboarding|website|web\s+app|desktop\s+app|mobile\s+app)\b|متن\s+رابط|رابط\s+کاربری|دکمه|دیالوگ|مودال",
    )
    .ok()
});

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

pub fn is_android_apk_re(prompt: &str) -> bool {
    let trimmed = prompt.trim();
    if trimmed.is_empty() || trimmed.len() > 65_536 {
        return false;
    }
    // Strip trailing accounting lines so "Skills used: apk-reverse" does not trigger RE mode.
    let cleaned = Regex::new(r"(?im)^[ \t]*Skills used:.*$")
        .map(|r| r.replace_all(trimmed, " ").into_owned())
        .unwrap_or_else(|_| trimmed.to_owned());

    // Direct APK RE artifact/tool signatures (never match normal Gradle/Compose/Kotlin dev).
    let direct_re = Regex::new(
        r"(?i)\.(?:apk|aab)\b|\b(?:apk-reverse|apktool|jadx|smali|baksmali|apksigner|zipalign|dexlib2|lsposed|classes\d*\.dex|AndroidManifest\.xml)\b",
    )
    .ok();
    if direct_re.is_some_and(|r| r.is_match(&cleaned)) {
        return true;
    }

    // Native library, Frida/Objection, IL2CPP, or Flutter library paired with Android/APK/RE context.
    let android_ctx = Regex::new(r"(?i)\b(?:android|apk|aab|dex|smali|jni)\b").ok();
    let has_android_ctx = android_ctx.as_ref().is_some_and(|r| r.is_match(&cleaned));
    if has_android_ctx {
        let native_re = Regex::new(
            r"(?i)\b(?:lib[a-z0-9_.-]*\.so|frida|objection|il2cpp|libil2cpp(?:\.so)?|libapp\.so)\b",
        )
        .ok();
        if native_re.is_some_and(|r| r.is_match(&cleaned)) {
            return true;
        }
    }
    let il2cpp_re_verb = Regex::new(
        r"(?i)\b(?:il2cpp|libil2cpp(?:\.so)?|libapp\.so)\b[^\r\n]{0,60}\b(?:reverse|decompile|repack|dump|patch|hook)\b|\b(?:reverse|decompile|repack|dump|patch|hook)\b[^\r\n]{0,60}\b(?:il2cpp|libil2cpp(?:\.so)?|libapp\.so)\b",
    )
    .ok();
    if il2cpp_re_verb.is_some_and(|r| r.is_match(&cleaned)) {
        return true;
    }
    let flutter_re = Regex::new(
        r"(?i)\bflutter\b[^\r\n]{0,60}\b(?:reverse|decompile|repack|dump|patch|libapp\.so)\b|\b(?:reverse|decompile|repack|dump|patch|libapp\.so)\b[^\r\n]{0,60}\bflutter\b",
    )
    .ok();
    if flutter_re.is_some_and(|r| r.is_match(&cleaned)) {
        return true;
    }

    // RE/patching verbs paired with apk/aab/dex/android (both orders), guarding "patch ... gradle".
    let is_gradle_patch =
        Regex::new(r"(?i)\bpatch\w*\b[^\r\n]{0,40}\bgradle\b").is_ok_and(|r| r.is_match(&cleaned));
    if !is_gradle_patch {
        let verb_target_re = Regex::new(
            r"(?i)\b(?:reverse|decompile|repack|re-sign|resign|debloat|de-ad|unpack|patch|disassemble|tamper|dump)\b[^\r\n]{0,60}\b(?:apk|aab|dex|android)\b|\b(?:apk|aab|dex|android)\b[^\r\n]{0,60}\b(?:reverse|decompile|repack|re-sign|resign|debloat|de-ad|unpack|patch|disassemble|tamper|dump)\b",
        )
        .ok();
        if verb_target_re.is_some_and(|r| r.is_match(&cleaned)) {
            return true;
        }
    }

    // Persian cues: ریورس اپ اندروید، پچ apk، دیکامپایل apk، ای پی کی، مهندسی معکوس.
    let fa_re_verb = "(?:\u{0631}\u{06CC}\u{0648}\u{0631}\u{0633}|\u{0645}\u{0647}\u{0646}\u{062F}\u{0633}\u{06CC}[ \\t]+\u{0645}\u{0639}\u{06A9}\u{0648}\u{0633}|\u{062F}\u{06CC}\u{06A9}\u{0627}\u{0645}\u{067E}\u{0627}\u{06CC}\u{0644}|\u{0622}\u{0646}\u{067E}\u{06A9}|\u{0631}\u{06CC}\u{067E}\u{06A9}|\u{067E}\u{0686}|\u{0641}\u{0631}\u{06CC}\u{062F}\u{0627})";
    let fa_apk_term = "(?:apk|aab|dex|\u{0627}\u{0646}\u{062F}\u{0631}\u{0648}\u{06CC}\u{062F}|\u{0627}\u{06CC}[ \\t\u{200C}]?\u{067E}\u{06CC}[ \\t\u{200C}]?\u{06A9}\u{06CC})";
    let fa_standalone_apk =
        "\u{0627}\u{06CC}[ \\t\u{200C}]?\u{067E}\u{06CC}[ \\t\u{200C}]?\u{06A9}\u{06CC}";
    let fa_pattern = format!(
        r"(?i){fa_re_verb}[^\r\n]{{0,60}}{fa_apk_term}|{fa_apk_term}[^\r\n]{{0,60}}{fa_re_verb}|{fa_standalone_apk}"
    );
    Regex::new(&fa_pattern).is_ok_and(|r| r.is_match(&cleaned))
}

pub(super) fn is_sofa_prompt(text: &str) -> bool {
    let fa_cue = "(?:\u{06AF}\u{06CC}\u{0631}|\u{062E}\u{0637}\u{0627}|\u{0628}\u{0627}\u{06AF}|\u{0646}\u{0645}\u{06CC}\u{200C}?\u{062F}\u{0627}\u{0646}\u{0645})";
    Regex::new(&format!(
        r"(?i)\b(?:sofa|stuck|unexplained|baffled|mystery[ \t]+(?:bug|error|crash|failure)|unknown[ \t]+error|uncertain\w*|error[ \t]+code|stack[ \t]*trace|traceback|panic(?:ked|king)?|segfault|exception|crash(?:ed|ing|es)?|debug(?:ging)?|root[ \t]+cause|why[ \t]+(?:is|does|did|won't|isn't|doesn't|can't|fails?)|fails?[ \t]+to|failing|broken)\b|{fa_cue}"
    ))
    .is_ok_and(|r| r.is_match(text))
}

pub(super) fn is_oxlint_prompt(text: &str) -> bool {
    RE_OXLINT_PROMPT.as_ref().is_some_and(|r| r.is_match(text))
}

pub(super) fn is_product_review_prompt(text: &str) -> bool {
    Regex::new(
        r"(?i)\b(?:ui|ux|product|frontend|web[ \t]+app|screen|page|form|checkout|onboarding|dashboard|interface|flow|journey)\b[^\r\n]{0,60}\b(?:review\w*|audit\w*|critique\w*|test\w*|inspect\w*|qa|walkthrough|accessibility|a11y|wcag|usability|happy[ -]?path|unhappy[ -]?path|edge[ -]?cases?)\b|\b(?:ux-review|happy-path-audit|unhappy-paths|accessibility-audit|flow-test|product-engineer)\b|\b(?:review\w*|audit\w*|qa)\b[^\r\n]{0,60}\b(?:ui|ux|product|frontend|interface|flow|accessibility|a11y)\b",
    )
    .is_ok_and(|r| r.is_match(text))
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
    let is_android_apk = is_android_apk_re(&stripped);
    let is_sofa = is_sofa_prompt(&stripped);
    let is_oxlint = is_oxlint_prompt(&stripped);
    let is_product_review = is_product_review_prompt(&stripped);

    let special_plugin_rules: &[(&str, Option<&Regex>)] = &[
        (
            "persian-writing:persian-writing",
            RE_PERSIAN_PLUGIN.as_ref(),
        ),
        (
            "avoid-ai-writing:avoid-ai-writing",
            RE_AVOID_AI_WRITING.as_ref(),
        ),
        ("ux-writing:ux-writing", RE_UX_WRITING.as_ref()),
        (
            "numera-comic-builder:numera-comic-builder",
            RE_COMIC_BUILD.as_ref(),
        ),
        (
            "numera-comic-colorizer:numera-comic-colorizer",
            RE_COMIC_COLOR.as_ref(),
        ),
        (
            "numera-video-sub-finder:numera-video-sub-finder",
            RE_NVSF.as_ref(),
        ),
    ];
    let has_special = special_plugin_rules
        .iter()
        .any(|(_, re)| re.is_some_and(|r| r.is_match(&stripped)));

    if tokens.is_empty()
        && !is_rust
        && !is_android_apk
        && !is_sofa
        && !is_oxlint
        && !is_product_review
        && !has_special
    {
        return (Vec::new(), Vec::new());
    }

    let mut installed: Vec<InstalledMatch> = Vec::new();
    let mut library: Vec<LibraryMatch> = Vec::new();
    let product_review_skills: &[&str] = &[
        "product-engineer:ux-review",
        "product-engineer:happy-path-audit",
        "product-engineer:unhappy-paths",
        "product-engineer:accessibility-audit",
        "product-engineer:flow-test",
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
        } else if is_android_apk
            && (entry.name.eq_ignore_ascii_case("apk-reverse")
                || entry.name.eq_ignore_ascii_case("reverse-engineer-anything"))
        {
            14
        } else if is_android_apk && entry.name.eq_ignore_ascii_case("mobile-reverse") {
            get_prompt_match_score(&entry.name, &tokens).min(1)
        } else if (is_sofa && entry.name.eq_ignore_ascii_case("sofa"))
            || (is_oxlint && entry.name.eq_ignore_ascii_case("migrate-oxlint-config"))
        {
            11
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

    let is_re_prompt = !is_android_apk
        && RE_REVERSE_SKILL_PROMPT
            .as_ref()
            .is_some_and(|re| re.is_match(&stripped));
    for p in &index.plugin {
        if !test_skill_candidate(p) {
            continue;
        }
        let special_12 = special_plugin_rules.iter().any(|(inv, re)| {
            p.invocation.eq_ignore_ascii_case(inv) && re.is_some_and(|r| r.is_match(&stripped))
        });
        let is_apk_pair = is_android_apk
            && (p.invocation.eq_ignore_ascii_case("apk-reverse:apk-reverse")
                || p.leaf.eq_ignore_ascii_case("apk-reverse")
                || p.invocation
                    .eq_ignore_ascii_case("rea:reverse-engineer-anything")
                || p.leaf.eq_ignore_ascii_case("reverse-engineer-anything"));
        let is_pe_review = is_product_review
            && product_review_skills
                .iter()
                .any(|inv| p.invocation.eq_ignore_ascii_case(inv));
        let is_reverse_skill_boost = is_re_prompt
            && matches!(
                p.leaf.to_ascii_lowercase().as_str(),
                "reverse-engineering"
                    | "ghidra-reverse"
                    | "ida-reverse"
                    | "radare2"
                    | "binary-diff"
                    | "apk-reverse"
                    | "mobile-reverse"
                    | "protocol-reverse"
                    | "firmware-pentest"
                    | "malware-analysis"
            );
        let s = if p.leaf.eq_ignore_ascii_case("rust-anything")
            || p.name.eq_ignore_ascii_case("rust-anything")
        {
            if !is_rust {
                continue;
            }
            12
        } else if p.leaf.eq_ignore_ascii_case("fast-anything") {
            if !is_hot {
                continue;
            }
            12
        } else if is_apk_pair {
            14
        } else if is_reverse_skill_boost {
            12
        } else if is_android_apk && p.leaf.eq_ignore_ascii_case("mobile-reverse") {
            get_skill_match_score(&p.leaf, &p.name, &p.description, &tokens).min(1)
        } else if special_12 {
            12
        } else if (is_sofa
            && (p.invocation.eq_ignore_ascii_case("sofa:sofa")
                || p.leaf.eq_ignore_ascii_case("sofa")))
            || (is_oxlint
                && (p
                    .invocation
                    .eq_ignore_ascii_case("oxlint-config:migrate-oxlint-config")
                    || p.leaf.eq_ignore_ascii_case("migrate-oxlint-config")))
            || is_pe_review
        {
            11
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
        if l.leaf.eq_ignore_ascii_case("rust-anything") && !is_rust {
            continue;
        }
        let s = if l.leaf.eq_ignore_ascii_case("rust-anything") && is_rust {
            12
        } else if is_android_apk
            && (l.leaf.eq_ignore_ascii_case("apk-reverse")
                || l.leaf.eq_ignore_ascii_case("reverse-engineer-anything"))
        {
            14
        } else if is_android_apk && l.leaf.eq_ignore_ascii_case("mobile-reverse") {
            get_skill_match_score(&l.leaf, &l.name, &l.description, &tokens).min(1)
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

    #[test]
    fn android_apk_re_detector_matches_bilingual_cues_and_skips_normal_dev() {
        for pos in [
            "reverse engineer app.apk",
            "debloat and repack split APK with Frida",
            "inspect DEX/JNI in sample.aab",
            "patch classes.dex with smali and baksmali",
            "run apktool d and zipalign",
            "analyze libil2cpp.so from Android game",
            "dump Flutter libapp.so on Android",
            "hook Android SSL pinning with Frida",
            "check AndroidManifest.xml permissions",
            "ریورس اپ اندروید",
            "این فایل apk رو ریورس کن",
            "دیکامپایل و پچ برنامه اندرویدی apk",
            "پچ apk",
            "بررسی ای پی کی",
        ] {
            assert!(is_android_apk_re(pos), "expected positive: {pos}");
        }
        for neg in [
            "create a new Android Kotlin app",
            "fix Android Gradle build failure",
            "write a Jetpack Compose screen",
            "build an Android app in Kotlin",
            "create Android UI layout",
            "build a Flutter Android app",
            "patch Gradle plugin version for Android",
            "Skills used: apk-reverse:apk-reverse",
        ] {
            assert!(!is_android_apk_re(neg), "expected negative: {neg}");
        }
    }

    #[test]
    fn android_apk_re_boosts_paired_skills_above_mobile_reverse() {
        let sandbox = tempfile::tempdir().unwrap();
        let make_plugin = |pkg: &str, name: &str| {
            let dir = sandbox.path().join(name);
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(
                dir.join("SKILL.md"),
                format!("---\nname: {name}\ndescription: Reverse engineering skill\n---\n"),
            )
            .unwrap();
            new_discovered_skill(pkg, &dir, "claude-plugin", "", true, "claude", false)
        };
        let index = SkillIndex {
            plugin: vec![
                make_plugin("reverse-skill", "mobile-reverse"),
                make_plugin("apk-reverse", "apk-reverse"),
                make_plugin("rea", "reverse-engineer-anything"),
                make_plugin("sofa", "sofa"),
                make_plugin("oxlint-config", "migrate-oxlint-config"),
                make_plugin("product-engineer", "ux-review"),
                make_plugin("product-engineer", "happy-path-audit"),
                make_plugin("product-engineer", "unhappy-paths"),
                make_plugin("product-engineer", "accessibility-audit"),
                make_plugin("product-engineer", "flow-test"),
                make_plugin("avoid-ai-writing", "avoid-ai-writing"),
                make_plugin("ux-writing", "ux-writing"),
            ],
            ..SkillIndex::default()
        };
        let (offered, _) = match_prompt_skills(
            "reverse engineer sample.apk with mobile reverse tools",
            &BTreeMap::new(),
            &index,
            &HashSet::new(),
        );
        assert_eq!(offered[0].name, "apk-reverse:apk-reverse");
        assert_eq!(offered[1].name, "rea:reverse-engineer-anything");
        assert!(offered[0].score > offered.last().unwrap().score);
        assert!(offered[1].score > offered.last().unwrap().score);

        let (fa_offered, _) = match_prompt_skills(
            "ریورس اپ اندروید",
            &BTreeMap::new(),
            &index,
            &HashSet::new(),
        );
        assert_eq!(fa_offered[0].name, "apk-reverse:apk-reverse");
        assert_eq!(fa_offered[1].name, "rea:reverse-engineer-anything");

        let (sofa_offered, _) = match_prompt_skills(
            "I am stuck on an unexplained crash",
            &BTreeMap::new(),
            &index,
            &HashSet::new(),
        );
        assert!(sofa_offered.iter().any(|m| m.name == "sofa:sofa"));

        let (lint_offered, _) = match_prompt_skills(
            "Review TypeScript linting config with oxlint",
            &BTreeMap::new(),
            &index,
            &HashSet::new(),
        );
        assert!(
            lint_offered
                .iter()
                .any(|m| m.name == "oxlint-config:migrate-oxlint-config")
        );

        let (ux_offered, _) = match_prompt_skills(
            "Do a UI review and accessibility audit of checkout flow",
            &BTreeMap::new(),
            &index,
            &HashSet::new(),
        );
        assert!(
            ux_offered
                .iter()
                .any(|m| m.name == "product-engineer:ux-review")
        );
        assert!(
            ux_offered
                .iter()
                .any(|m| m.name == "product-engineer:accessibility-audit")
        );

        let (prose_offered, _) = match_prompt_skills(
            "Polish the README documentation prose",
            &BTreeMap::new(),
            &index,
            &HashSet::new(),
        );
        assert!(
            prose_offered
                .iter()
                .any(|m| m.name == "avoid-ai-writing:avoid-ai-writing")
        );

        let (ui_copy_offered, _) = match_prompt_skills(
            "Improve the button label and modal error message on our website",
            &BTreeMap::new(),
            &index,
            &HashSet::new(),
        );
        assert!(
            ui_copy_offered
                .iter()
                .any(|m| m.name == "ux-writing:ux-writing")
        );

        let (fa_ui_offered, _) = match_prompt_skills(
            "متن رابط کاربری دکمه و مودال را اصلاح کن",
            &BTreeMap::new(),
            &index,
            &HashSet::new(),
        );
        assert!(
            fa_ui_offered
                .iter()
                .any(|m| m.name == "ux-writing:ux-writing")
        );
    }
}
