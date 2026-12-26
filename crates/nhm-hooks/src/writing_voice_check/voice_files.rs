//! Written prose, commit/PR text, code comment prose, and Telegram context helpers
//! (`hooks/Writing-Voice-Check/_voicefiles.ps1`).

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use nhm_protocol::evidence::{TranscriptEventKind, TranscriptToolEvent};
use regex::Regex;

const VOICE_READ_BYTES: usize = 65_536;
const MAX_TELEGRAM_PROMPT_SCAN: usize = 32_768;

static RE_PROSE_FILE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\.(md|mdx|markdown|txt|rst|adoc|html?)$").ok());
pub(super) static RE_CODE_FILE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)\.(ps1|psm1|py|js|mjs|cjs|ts|tsx|jsx|rs|go|cs|java|kt|swift|c|h|cpp|hpp|rb|php|sh|bash|dart|sql)$").ok()
});
pub(super) static RE_COMMIT_CMD: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)\bgit\s+commit\b|\bgh\s+(pr|issue|release)\s+(create|edit|comment)\b").ok()
});
static RE_CMD_FLAG_TEXT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r#"(?s)(?:-m|--message|--title|--body|--notes|-t|-b)\s+(?:"((?:[^"\\]|\\.)*)"|'([^']*)')"#,
    )
    .ok()
});
static RE_HEREDOC_START: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"<<-?\s*['"]?(\w+)['"]?\r?\n"#).ok());
static RE_COAUTHOR: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?im)^\s*Co-Authored-By:.*$").ok());
static RE_STRIP_MD: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?s)```.*?(```|$)|`[^`\r\n]*`|\]\([^)]*\)|https?://\S+|<[^>]+>").ok()
});
static RE_BLOCK_COMMENT: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"(?s)<#(.*?)#>|/\*(.*?)\*/|"""(.*?)""""#).ok());
static RE_LINE_COMMENT: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?m)^[ \t]*(#|//|--)[ \t]?(.*)$").ok());
static RE_TELEGRAM_PROMPT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)telegram\s+bot|bot-clone|setMyCommands|BotCommandScopeChat|/language[^\r\n]{0,40}\bbot\b|telegram[^\r\n]{0,40}log\s+channel|sub-?user\s+bot").ok()
});
static RE_TELEGRAM_DEP: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?i)teloxide|telegraf|grammy|aiogram|python-telegram-bot|pyTelegramBotAPI|node-telegram-bot-api|Telegram\.Bot|telebot|BotCommandScopeChat|setMyCommands").ok()
});
static RE_UI_PROMPT: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\b(?:ui|ux|ui/ux|website|web\s+app|webapp|desktop\s+app|mobile\s+app|button|buttons|dialog|modal|toast|microcopy|copy|frontend|front-end|html|react|next\.js|nextjs|vue|svelte|slint|tauri|dioxus|tailwind|tooltip|placeholder|empty\s+state|onboarding|navbar|sidebar|dashboard|landing\s+page)\b|رابط\s+کاربری|وب[\u{200C} ]?سایت|اپلیکیشن|دکمه|دیالوگ|مودال|صفحه\s+فرود|متن\s+رابط)",
    )
    .ok()
});
static RE_UI_COPY_FILE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:\.(?:tsx|jsx|vue|svelte|html?|slint|astro|ftl)$|(?:^|[\\/])(?:strings\.xml|localizable\.strings|messages\.properties)$|(?:^|[\\/])(?:locales?|i18n|translations|messages)[\\/].+\.json$|(?:^|[\\/])(?:en|fa|ru|fr|de|es|ar|ja|ko|zh)(?:[-_][a-z]{2})?\.json$|(?:^|[\\/])(?:copy|strings|microcopy|labels|messages)\.(?:ts|tsx|js|jsx|json|mjs|cjs)$)",
    )
    .ok()
});
const UI_PROJECT_MARKERS: &[&str] = &[
    "next.config.js",
    "next.config.mjs",
    "next.config.ts",
    "vite.config.js",
    "vite.config.ts",
    "vite.config.mjs",
    "astro.config.mjs",
    "astro.config.ts",
    "nuxt.config.ts",
    "svelte.config.js",
    "tauri.conf.json",
    "index.html",
    "src/app.slint",
    "ui/app.slint",
];
static RE_INLINE_CODE: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"`[^`\r\n]*`").ok());
static RE_RTL_LITERAL_BARE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"\b(?:RTL|RLM|RLI|PDI)\b").ok());
static RE_RTL_LITERAL_ESCAPE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:U\+200F|U\+2067|U\+2069|\\u200f|\\u2067|\\u2069|&rlm;|\[(?:RLI|RLM|PDI|RTL)\]|\((?:RLI|RLM|PDI|RTL)\))",
    )
    .ok()
});

const RTL_RULE_DOC_PHRASES: &[&str] = &[
    "never write literal",
    "never print",
    "never substitute hebrew",
    "never emit literal",
    "prefix rlm",
    "persian lines:",
    "hardened persian rtl",
    "corrupted persian rtl",
    "literal rtl",
    "unicode uax #9",
    "u+0590",
    "0590–05ff",
    "0590-05ff",
    "rtl/rlm/rli",
    "writing voice check",
    "voice:",
];

fn has_persian_script(text: &str) -> bool {
    text.chars().any(|ch| {
        matches!(
            ch as u32,
            0x0600..=0x06FF | 0x0750..=0x077F | 0x08A0..=0x08FF | 0xFB50..=0xFDFF | 0xFE70..=0xFEFF
        )
    })
}

fn is_rtl_rule_doc_line(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    RTL_RULE_DOC_PHRASES.iter().any(|p| lower.contains(p))
}

/// Detects corrupted Persian RTL artifacts in human-readable Persian text/files:
/// literal RTL marker tokens/escapes, stray Hebrew codepoints (`U+0590..=U+05FF`),
/// and Unicode replacement chars (`U+FFFD`). Skips fenced code blocks, inline
/// backticks, and explicit rule/hook documentation lines explaining the RTL rule.
pub fn detect_corrupted_persian_rtl(text: &str) -> Vec<String> {
    let doc_has_persian = has_persian_script(text);
    if !doc_has_persian {
        return Vec::new();
    }
    let mut in_fence = false;
    let mut findings: Vec<String> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();

    for (idx, raw_line) in text.lines().enumerate() {
        let trimmed = raw_line.trim_start();
        if trimmed.starts_with("```") || trimmed.starts_with("~~~") {
            in_fence = !in_fence;
            continue;
        }
        if in_fence || is_rtl_rule_doc_line(raw_line) {
            continue;
        }
        let cleaned = RE_INLINE_CODE.as_ref().map_or_else(
            || raw_line.to_owned(),
            |re| re.replace_all(raw_line, " ").into_owned(),
        );
        let line_has_persian = has_persian_script(&cleaned);
        let line_no = idx + 1;

        if line_has_persian && let Some(re) = RE_RTL_LITERAL_BARE.as_ref() {
            for m in re.find_iter(&cleaned) {
                let tok = m.as_str();
                if seen.insert(format!("lit:{tok}")) {
                    findings.push(format!(
                        "line {line_no}: literal RTL marker `{tok}` in Persian prose"
                    ));
                }
            }
        }
        if let Some(re) = RE_RTL_LITERAL_ESCAPE.as_ref() {
            for m in re.find_iter(&cleaned) {
                let tok = m.as_str();
                if seen.insert(format!("esc:{}", tok.to_ascii_lowercase())) {
                    findings.push(format!(
                        "line {line_no}: literal RTL escape `{tok}` in Persian text"
                    ));
                }
            }
        }
        if line_has_persian {
            if cleaned
                .chars()
                .any(|ch| ('\u{0590}'..='\u{05FF}').contains(&ch))
                && seen.insert("hebrew".to_owned())
            {
                findings.push(format!(
                    "line {line_no}: stray Hebrew character (U+0590-U+05FF) on Persian line"
                ));
            }
            if cleaned.contains('\u{FFFD}') && seen.insert("fffd".to_owned()) {
                findings.push(format!(
                    "line {line_no}: Unicode replacement character (U+FFFD) on Persian line"
                ));
            }
        }
    }
    findings
}

/// Reads up to `VOICE_READ_BYTES` of a prose file preserving code fences and
/// inline backticks so RTL corruption checks skip code accurately.
pub(super) fn read_prose_file_for_rtl_check(path: &Path) -> String {
    let path_str = path.to_string_lossy();
    if !RE_PROSE_FILE
        .as_ref()
        .is_some_and(|re| re.is_match(&path_str))
        || !path.is_file()
    {
        return String::new();
    }
    let Ok(mut file) = File::open(path) else {
        return String::new();
    };
    let mut buf = vec![0u8; VOICE_READ_BYTES];
    let mut filled = 0usize;
    while filled < VOICE_READ_BYTES {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(_) => return String::new(),
        }
    }
    String::from_utf8_lossy(&buf[..filled]).into_owned()
}

/// Port of `Format-VoiceKeys` (`hooks/Writing-Voice-Check/_voicefiles.ps1:87`).
pub fn format_voice_keys(keys: &[&str]) -> String {
    keys.iter()
        .map(|k| format!("`{k}`"))
        .collect::<Vec<_>>()
        .join(" + ")
}

/// Port of `Get-VoiceCommandProse` (`hooks/Writing-Voice-Check/_voicefiles.ps1:17`).
pub fn get_voice_command_prose(command: &str) -> String {
    if !RE_COMMIT_CMD
        .as_ref()
        .is_some_and(|re| re.is_match(command))
    {
        return String::new();
    }
    let mut parts: Vec<String> = Vec::new();
    if let Some(re) = RE_CMD_FLAG_TEXT.as_ref() {
        for caps in re.captures_iter(command) {
            if let Some(m) = caps.get(1) {
                parts.push(m.as_str().to_owned());
            } else if let Some(m) = caps.get(2) {
                parts.push(m.as_str().to_owned());
            }
        }
    }
    if let Some(re) = RE_HEREDOC_START.as_ref() {
        for caps in re.captures_iter(command) {
            let Some(full) = caps.get(0) else { continue };
            let Some(delim) = caps.get(1).map(|m| m.as_str()) else {
                continue;
            };
            let rest = &command[full.end()..];
            if let Some(body) = extract_heredoc_body(rest, delim) {
                parts.push(body);
            }
        }
    }
    let joined = parts.join("\n");
    match RE_COAUTHOR.as_ref() {
        Some(re) => re.replace_all(&joined, "").into_owned(),
        None => joined,
    }
}

fn extract_heredoc_body(rest: &str, delim: &str) -> Option<String> {
    let mut offset = 0usize;
    for line in rest.split_inclusive('\n') {
        let trimmed_line = line.trim_end_matches(['\r', '\n']);
        let leading_trimmed = trimmed_line.trim_start();
        if let Some(after) = leading_trimmed.strip_prefix(delim)
            && after
                .chars()
                .next()
                .is_none_or(|c| !c.is_alphanumeric() && c != '_')
        {
            let body = rest[..offset].trim_end_matches(['\r', '\n']);
            return Some(body.to_owned());
        }
        offset += line.len();
    }
    None
}

/// Port of `Get-VoiceFileProse` (`hooks/Writing-Voice-Check/_voicefiles.ps1:30`).
pub fn get_voice_file_prose(path: &Path) -> String {
    let path_str = path.to_string_lossy();
    if !RE_PROSE_FILE
        .as_ref()
        .is_some_and(|re| re.is_match(&path_str))
        || !path.is_file()
    {
        return String::new();
    }
    let Ok(mut file) = File::open(path) else {
        return String::new();
    };
    let mut buf = vec![0u8; VOICE_READ_BYTES];
    let mut filled = 0usize;
    while filled < VOICE_READ_BYTES {
        match file.read(&mut buf[filled..]) {
            Ok(0) => break,
            Ok(n) => filled += n,
            Err(_) => return String::new(),
        }
    }
    let text = String::from_utf8_lossy(&buf[..filled]);
    match RE_STRIP_MD.as_ref() {
        Some(re) => re.replace_all(&text, " ").into_owned(),
        None => text.into_owned(),
    }
}

/// Port of `Get-VoiceCommentProse` (`hooks/Writing-Voice-Check/_voicefiles.ps1:52`).
pub fn get_voice_comment_prose(path: &str, added: &str) -> String {
    if added.trim().is_empty() || !RE_CODE_FILE.as_ref().is_some_and(|re| re.is_match(path)) {
        return String::new();
    }
    let mut parts: Vec<String> = Vec::new();
    if let Some(re) = RE_BLOCK_COMMENT.as_ref() {
        for m in re.find_iter(added) {
            let trimmed = m.as_str().trim_matches(['<', '#', '>', '/', '*', '"']);
            parts.push(trimmed.to_owned());
        }
    }
    if let Some(re) = RE_LINE_COMMENT.as_ref() {
        for caps in re.captures_iter(added) {
            // Only an adjacent `#!` is a shebang. A separated `# !`
            // is ordinary prose in the legacy hook.
            if caps.get(1).is_some_and(|marker| {
                marker.as_str() == "#" && added[marker.end()..].starts_with('!')
            }) {
                continue;
            }
            parts.push(caps.get(2).map_or("", |m| m.as_str()).to_owned());
        }
    }
    parts.join("\n")
}

/// Port of `Get-VoiceArtifactLanguages` (`hooks/Writing-Voice-Check/_voicefiles.ps1:63`).
pub fn get_voice_artifact_languages<F>(
    artifacts: &[&TranscriptToolEvent],
    loaded: &HashMap<&'static str, bool>,
    detect: F,
    cwd: &str,
    all: bool,
) -> Vec<&'static str>
where
    F: Fn(&str) -> &'static str,
{
    let mut found: Vec<&'static str> = Vec::new();
    let mut seen: HashSet<String> = HashSet::new();
    let start = artifacts.len().saturating_sub(40);
    for item in &artifacts[start..] {
        let prose = if item.kind == TranscriptEventKind::Write {
            let raw_path = Path::new(&item.value);
            let joined = if !cwd.is_empty() && !raw_path.is_absolute() {
                Path::new(cwd).join(raw_path)
            } else {
                raw_path.to_path_buf()
            };
            let joined_str = joined.to_string_lossy();
            if RE_CODE_FILE
                .as_ref()
                .is_some_and(|re| re.is_match(&joined_str))
            {
                get_voice_comment_prose(&joined_str, &item.added)
            } else {
                let key = if cfg!(windows) {
                    joined_str.to_lowercase()
                } else {
                    joined_str.into_owned()
                };
                if !seen.insert(key) {
                    continue;
                }
                get_voice_file_prose(&joined)
            }
        } else {
            get_voice_command_prose(&item.value)
        };
        if prose.trim().is_empty() {
            continue;
        }
        let lang = detect(&prose);
        if !lang.is_empty()
            && (all || !loaded.get(lang).copied().unwrap_or(false))
            && !found.contains(&lang)
        {
            found.push(lang);
        }
    }
    found
}

/// Returns true when `path` is a user-facing UI, website, app, or locale copy file.
pub(super) fn is_ui_copy_file(path: &str) -> bool {
    !path.trim().is_empty() && RE_UI_COPY_FILE.as_ref().is_some_and(|re| re.is_match(path))
}

/// Returns true when the prompt text or top-level project markers indicate UI/website/app work.
pub(super) fn is_ui_prompt_or_project(prompt: &str, project_root: &str) -> bool {
    if !prompt.trim().is_empty()
        && prompt.len() <= MAX_TELEGRAM_PROMPT_SCAN
        && RE_UI_PROMPT.as_ref().is_some_and(|re| re.is_match(prompt))
    {
        return true;
    }
    if project_root.trim().is_empty() {
        return false;
    }
    let root = Path::new(project_root);
    if !root.is_dir() {
        return false;
    }
    UI_PROJECT_MARKERS.iter().any(|m| root.join(m).is_file())
}

/// Port of `Test-VoiceTelegramBotContext` (`hooks/Writing-Voice-Check/_voicefiles.ps1:96`).
pub fn test_voice_telegram_bot_context(prompt: &str, project_root: &str) -> bool {
    if !prompt.trim().is_empty()
        && prompt.len() <= MAX_TELEGRAM_PROMPT_SCAN
        && RE_TELEGRAM_PROMPT
            .as_ref()
            .is_some_and(|re| re.is_match(prompt))
    {
        return true;
    }
    if project_root.trim().is_empty() || !Path::new(project_root).is_dir() {
        return false;
    }
    let root = Path::new(project_root);
    let mut files: Vec<PathBuf> = [
        "Cargo.toml",
        "package.json",
        "pyproject.toml",
        "requirements.txt",
        "go.mod",
    ]
    .iter()
    .map(|name| root.join(name))
    .filter(|p| p.is_file())
    .collect();

    if let Ok(entries) = fs::read_dir(root) {
        let mut csprojs: Vec<PathBuf> = entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| {
                p.is_file()
                    && p.extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("csproj"))
            })
            .take(5)
            .collect();
        files.append(&mut csprojs);
    }

    for path in files {
        let Ok(mut file) = File::open(&path) else {
            continue;
        };
        let mut buf = vec![0u8; VOICE_READ_BYTES];
        if let Ok(n) = file.read(&mut buf)
            && n > 0
        {
            let text = String::from_utf8_lossy(&buf[..n]);
            if RE_TELEGRAM_DEP
                .as_ref()
                .is_some_and(|re| re.is_match(&text))
            {
                return true;
            }
        }
    }
    false
}
