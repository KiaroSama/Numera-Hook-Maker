//! Port of `hooks/Writing-Voice-Check/` (`Writing-Voice-Check.ps1` + `_voicefiles.ps1`).
//!
//! Enforces language-matched writing-voice skills on `SessionStart`,
//! `UserPromptSubmit`, and `Stop` (reply language, written prose, and code comments).

mod voice_files;

use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use nhm_core::hash::short_hash;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use nhm_protocol::evidence::{
    TranscriptEventKind, TranscriptToolEvent, get_task_closing_evidence,
    get_transcript_tool_evidence, test_closing_declaration, test_new_gate_fingerprint,
};
use regex::Regex;

use crate::common::{
    GateReceiptGuard, StopTarget, hookmaker_state_dir, is_injected_prompt_text, message_output,
    read_hook_env_for, silent_output, stop_block_output, test_stop_stand_down,
};

use voice_files::{
    RE_CODE_FILE, RE_COMMIT_CMD, get_voice_artifact_languages, is_ui_copy_file,
    is_ui_prompt_or_project, read_prose_file_for_rtl_check,
};
pub use voice_files::{
    detect_corrupted_persian_rtl, format_voice_keys, get_voice_command_prose,
    get_voice_comment_prose, get_voice_file_prose, test_voice_telegram_bot_context,
};

const DEFAULT_MAX_TRANSCRIPT_BYTES: u64 = 20_000_000;
const MIN_MAX_TRANSCRIPT_BYTES: u64 = 100_000;

const PERSIAN_FORMAT_NOTE: &str = "Persian lines: emit raw invisible UTF-8 U+200F + U+2067 before leading emoji or English and close with U+2069 (or native dir=\"rtl\"); end with language-matched bold plain-prose paragraphs (**انجام شد: ...** / **باقی‌مانده: ...** on Persian turns, never English DONE:/REMAINING:, never in a code fence). Keep English-only lines plain LTR (no marks). Default font: Vazir (Vazirmatn). Never emit literal RTL/RLM/RLI/PDI tags, Hebrew letters (U+0590-U+05FF), or U+FFFD replacement chars.";

static RE_OWN_VOICE_LINE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?im)^[ \t-]*(?:WRITING VOICE CHECK|VOICE:|WRITING VOICE:)").ok()
});
static RE_AGENT_PRIVATE_DIR: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)(^|[\\/])(\.ai|\.claude|\.codex|\.agents|plans)[\\/]").ok());

#[derive(Clone, Copy)]
struct VoiceSkillSpec {
    key: &'static str,
    read_pattern: &'static str,
}

const AVOID_AI_WRITING_SPEC: VoiceSkillSpec = VoiceSkillSpec {
    key: "avoid-ai-writing:avoid-ai-writing",
    read_pattern: r"(?i)(?:^|[\\/])avoid-ai-writing[\\/](?:.*[\\/])?SKILL\.md$",
};
const UX_WRITING_SPEC: VoiceSkillSpec = VoiceSkillSpec {
    key: "ux-writing:ux-writing",
    read_pattern: r"(?i)(?:^|[\\/])ux-writing[\\/](?:.*[\\/])?SKILL\.md$",
};

fn all_voice_specs() -> impl Iterator<Item = VoiceSkillSpec> {
    ["persian", "russian", "english"]
        .into_iter()
        .flat_map(|lang| voice_specs(lang).iter().copied())
        .chain([AVOID_AI_WRITING_SPEC, UX_WRITING_SPEC])
}

fn voice_specs(lang: &str) -> &'static [VoiceSkillSpec] {
    match lang {
        "persian" => &[
            VoiceSkillSpec {
                key: "anthropic-skills:persian",
                read_pattern: r"(?i)(?:^|[\\/])persian[\\/]SKILL\.md$",
            },
            VoiceSkillSpec {
                key: "persian-writing:persian-writing",
                read_pattern: r"(?i)(?:^|[\\/])persian-writing[\\/](?:.*[\\/])?SKILL\.md$",
            },
        ],
        "russian" => &[VoiceSkillSpec {
            key: "anthropic-skills:great-russian",
            read_pattern: r"(?i)[\\/]great-russian[\\/]SKILL\.md$",
        }],
        "english" => &[VoiceSkillSpec {
            key: "humanizer:humanizer",
            read_pattern: r"(?i)[\\/]humanizer[\\/](?:.*[\\/])?SKILL\.md$",
        }],
        _ => &[],
    }
}

fn voice_display_name(lang: &str) -> &'static str {
    match lang {
        "persian" => "Persian",
        "russian" => "Russian",
        "english" => "English",
        _ => "",
    }
}

/// Port of `Get-VoiceLanguage` (`hooks/Writing-Voice-Check/Writing-Voice-Check.ps1:46`).
pub fn get_voice_language(text: &str) -> &'static str {
    if text.trim().is_empty()
        || RE_OWN_VOICE_LINE
            .as_ref()
            .is_some_and(|re| re.is_match(text))
        || is_injected_prompt_text(text)
    {
        return "";
    }
    let (mut arabic, mut cyrillic, mut latin) = (0usize, 0usize, 0usize);
    for ch in text.chars() {
        let code = ch as u32;
        if matches!(
            code,
            0x0600..=0x06FF | 0x0750..=0x077F | 0x08A0..=0x08FF | 0xFB50..=0xFDFF | 0xFE70..=0xFEFF
        ) {
            arabic += 1;
        } else if (0x0400..=0x04FF).contains(&code) {
            cyrillic += 1;
        } else if ch.is_ascii_alphabetic() {
            latin += 1;
        }
    }
    if arabic > latin && arabic > cyrillic {
        "persian"
    } else if cyrillic > latin && cyrillic > arabic {
        "russian"
    } else if arabic == 0 && cyrillic == 0 && latin > 0 {
        "english"
    } else {
        ""
    }
}

/// Evaluates `Writing-Voice-Check` for the supplied hook payload.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let event_raw = input.event_name_str().trim();
    let event_name = if event_raw.is_empty() {
        "SessionStart"
    } else {
        event_raw
    };
    if !matches!(event_name, "SessionStart" | "UserPromptSubmit" | "Stop") {
        return silent_output(event_name, client);
    }

    let config = read_hook_env_for("Writing-Voice-Check");
    let session_id = input.session_id_str();
    let state_dir = hookmaker_state_dir();
    let persian_keys = format_voice_keys(&[
        "anthropic-skills:persian",
        "persian-writing:persian-writing",
    ]);

    if event_name == "SessionStart" {
        let mut msg = format!(
            "WRITING VOICE (6 mandatory skills): Persian (both): {persian_keys}; Russian: `anthropic-skills:great-russian`; English: `humanizer:humanizer`; ALL prose (chat/docs/UI): `{}`; ALL UI/website/app/product copy & interactive docs: `{}`. Read global-writing-voice-rules.md FULL; load before prose. {PERSIAN_FORMAT_NOTE}",
            AVOID_AI_WRITING_SPEC.key, UX_WRITING_SPEC.key
        );
        match input.source.as_deref().unwrap_or("") {
            source if source.eq_ignore_ascii_case("compact") => {
                msg.push_str(" Session compacted: reload voice skill now.")
            }
            source if source.eq_ignore_ascii_case("resume") => {
                msg.push_str(" Session resumed: reload voice skill now.")
            }
            _ => {}
        }
        return message_output(
            event_name,
            HookResultKind::Context,
            "Writing-Voice-Check",
            msg,
            client,
        );
    }

    if event_name == "UserPromptSubmit" {
        if config.get("PROMPT_REMINDER").map(String::as_str) == Some("0") || session_id.is_empty() {
            return silent_output(event_name, client);
        }
        let prompt = input.prompt_str();
        let lang = get_voice_language(prompt);
        if lang.is_empty() {
            return silent_output(event_name, client);
        }
        let Some(ref sdir) = state_dir else {
            return silent_output(event_name, client);
        };
        let seen_path = sdir.join(format!(
            "WritingVoiceCheck-seen-{}.txt",
            short_hash(session_id)
        ));
        let seen_raw = fs::read_to_string(&seen_path).unwrap_or_default();
        let seen_items: Vec<&str> = seen_raw
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        let is_ui = is_ui_prompt_or_project(prompt, input.cwd_str());
        let need_lang = !seen_items.contains(&lang);
        let need_ui = is_ui && !seen_items.contains(&"ui");
        if !need_lang && !need_ui {
            return silent_output(event_name, client);
        }
        let mut next_items: Vec<&str> = seen_items;
        if need_lang {
            next_items.push(lang);
        }
        if need_ui {
            next_items.push("ui");
        }
        if fs::create_dir_all(sdir).is_err() || fs::write(&seen_path, next_items.join(",")).is_err()
        {
            return silent_output(event_name, client);
        }
        let mut keys: Vec<&str> = voice_specs(lang).iter().map(|s| s.key).collect();
        keys.push(AVOID_AI_WRITING_SPEC.key);
        if is_ui {
            keys.push(UX_WRITING_SPEC.key);
        }
        let mut msg = format!(
            "VOICE: reply in {} -> Skill {} before first sentence; reload after compaction.",
            voice_display_name(lang),
            format_voice_keys(&keys)
        );
        if is_ui {
            msg.push_str(" UI/website/app copy detected: include `ux-writing:ux-writing`.");
        }
        if lang == "persian" {
            msg.push(' ');
            msg.push_str(PERSIAN_FORMAT_NOTE);
        }
        if test_voice_telegram_bot_context(prompt, input.cwd_str()) {
            msg.push_str(" Telegram log channels stay English-only.");
            if lang != "persian" {
                msg.push_str(&format!(" Persian bot copy: both {persian_keys}."));
            }
        }
        return message_output(
            event_name,
            HookResultKind::Context,
            "Writing-Voice-Check",
            msg,
            client,
        );
    }

    let receipt = GateReceiptGuard::start(input, "Writing-Voice-Check");
    if test_stop_stand_down(input, "Writing-Voice-Check") {
        return receipt.finish(silent_output(event_name, client));
    }
    let max_bytes = config
        .get("MAX_TRANSCRIPT_BYTES")
        .and_then(|raw| raw.trim().parse::<u64>().ok())
        .filter(|&v| v >= MIN_MAX_TRANSCRIPT_BYTES)
        .unwrap_or(DEFAULT_MAX_TRANSCRIPT_BYTES);

    let evidence = get_transcript_tool_evidence(Path::new(input.transcript_path_str()), max_bytes);
    if !evidence.ok || evidence.partial {
        return receipt.finish(silent_output(event_name, client));
    }

    let out = evaluate_stop_voice(
        input,
        event_name,
        session_id,
        &evidence.events,
        &config,
        client,
    );
    receipt.finish(out)
}

fn evaluate_stop_voice(
    input: &HookInput,
    event_name: &str,
    session_id: &str,
    events: &[TranscriptToolEvent],
    config: &HashMap<String, String>,
    client: Option<ClientId>,
) -> HookOutput {
    let mut language = "";
    let mut compactions: usize = 0;
    let mut loaded: HashMap<&'static str, bool> = HashMap::new();
    let mut artifacts: Vec<&TranscriptToolEvent> = Vec::new();

    for item in events {
        match item.kind {
            TranscriptEventKind::Prompt => {
                let detected = get_voice_language(&item.value);
                if !detected.is_empty() {
                    language = detected;
                }
            }
            TranscriptEventKind::Compact => {
                compactions += 1;
                loaded.clear();
                artifacts.clear();
            }
            TranscriptEventKind::Write => artifacts.push(item),
            TranscriptEventKind::Shell
                if RE_COMMIT_CMD
                    .as_ref()
                    .is_some_and(|re| re.is_match(&item.value)) =>
            {
                artifacts.push(item);
            }
            TranscriptEventKind::Skill | TranscriptEventKind::Read => {
                record_skill_or_read(item, &mut loaded);
            }
            _ => {}
        }
    }

    let mut missing: HashMap<&'static str, Vec<&'static str>> = HashMap::new();
    let mut language_loaded: HashMap<&'static str, bool> = HashMap::new();
    for lang_name in ["persian", "russian", "english"] {
        let miss: Vec<&'static str> = voice_specs(lang_name)
            .iter()
            .map(|s| s.key)
            .filter(|k| !loaded.get(k).copied().unwrap_or(false))
            .collect();
        language_loaded.insert(lang_name, miss.is_empty());
        missing.insert(lang_name, miss);
    }

    let since = if compactions > 0 {
        "the last compaction"
    } else {
        "start"
    };
    let cwd_text = input.cwd_str();

    let public_artifacts: Vec<&TranscriptToolEvent> = artifacts
        .iter()
        .copied()
        .filter(|item| {
            item.kind != TranscriptEventKind::Write
                || !RE_AGENT_PRIVATE_DIR
                    .as_ref()
                    .is_some_and(|re| re.is_match(&item.value))
        })
        .collect();
    let mut missing_langs = get_voice_artifact_languages(
        &public_artifacts,
        &language_loaded,
        get_voice_language,
        cwd_text,
        false,
    );
    missing_langs.retain(|&l| l != language);
    let mut sorted_missing_langs = missing_langs.clone();
    sorted_missing_langs.sort_unstable();
    let artifact_keys: Vec<&str> = sorted_missing_langs
        .iter()
        .flat_map(|l| missing.get(l).into_iter().flatten().copied())
        .collect();

    let mut artifact_note = String::new();
    if !artifact_keys.is_empty() {
        let afp = short_hash(&format!(
            "{session_id}|{}|{compactions}",
            artifact_keys.join(",")
        ));
        if test_new_gate_fingerprint("WritingVoiceFiles", cwd_text, &afp) {
            let clauses: Vec<String> = missing_langs
                .iter()
                .map(|l| {
                    let keys = missing.get(l).map(Vec::as_slice).unwrap_or(&[]);
                    format!(
                        "{} -> Skill {}",
                        voice_display_name(l),
                        format_voice_keys(keys)
                    )
                })
                .collect();
            artifact_note = format!(
                "VOICE (written text, incl. code comments/docstrings/help): {} not loaded since {since}; load and re-check.",
                clauses.join("; ")
            );
        }
    }

    if let Some(comment_block) = check_code_comment_voice(&StopVoiceCtx {
        input,
        event_name,
        session_id,
        cwd_text,
        compactions,
        artifacts: &artifacts,
        loaded: &loaded,
        language_loaded: &language_loaded,
        config,
        client,
    }) {
        return comment_block;
    }

    let mut rtl_issues = Vec::new();
    if let Some(reply) = input.field_str("last_assistant_message") {
        for hit in detect_corrupted_persian_rtl(reply) {
            rtl_issues.push(format!("reply {hit}"));
        }
    }
    let mut rtl_seen = std::collections::HashSet::new();
    for item in public_artifacts.iter().rev().take(40) {
        if item.kind != TranscriptEventKind::Write {
            continue;
        }
        let raw_path = Path::new(&item.value);
        let joined = if !cwd_text.is_empty() && !raw_path.is_absolute() {
            Path::new(cwd_text).join(raw_path)
        } else {
            raw_path.to_path_buf()
        };
        let key = joined.to_string_lossy().into_owned();
        let key = if cfg!(windows) {
            key.to_lowercase()
        } else {
            key
        };
        if !rtl_seen.insert(key) {
            continue;
        }
        let raw_text = read_prose_file_for_rtl_check(&joined);
        for hit in detect_corrupted_persian_rtl(&raw_text) {
            rtl_issues.push(format!("{} {hit}", item.value));
        }
    }
    let mut rtl_note = String::new();
    if !rtl_issues.is_empty() {
        let rfp = short_hash(&format!("{session_id}|rtl|{}", rtl_issues.join("|")));
        if test_new_gate_fingerprint("WritingVoiceRtl", cwd_text, &rfp) {
            let shown: Vec<&str> = rtl_issues.iter().take(6).map(String::as_str).collect();
            rtl_note = format!(
                "WRITING VOICE CHECK (corrupted Persian RTL): {}. Use raw invisible UTF-8 U+200F/U+2067/U+2069 or native dir=\"rtl\" — never literal RTL/RLM/RLI/PDI tags, Hebrew letters, or U+FFFD.",
                shown.join("; ")
            );
        }
    }

    let avoid_ai_loaded = loaded
        .get(AVOID_AI_WRITING_SPEC.key)
        .copied()
        .unwrap_or(false);
    let ux_loaded = loaded.get(UX_WRITING_SPEC.key).copied().unwrap_or(false);
    let has_ui_write = public_artifacts
        .iter()
        .any(|item| item.kind == TranscriptEventKind::Write && is_ui_copy_file(&item.value));
    let ui_copy_missing = has_ui_write && !ux_loaded;
    let mut missing_for_reply: Vec<&'static str> = if language.is_empty() {
        Vec::new()
    } else {
        let mut list = missing.get(language).cloned().unwrap_or_default();
        if !avoid_ai_loaded {
            list.push(AVOID_AI_WRITING_SPEC.key);
        }
        list
    };
    if ui_copy_missing {
        missing_for_reply.push(UX_WRITING_SPEC.key);
    }

    if missing_for_reply.is_empty() {
        let combined = [artifact_note.as_str(), rtl_note.as_str()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        if !combined.is_empty() {
            return message_output(
                event_name,
                HookResultKind::Advisory,
                "Writing-Voice-Check",
                combined,
                client,
            );
        }
        return silent_output(event_name, client);
    }

    let keys = format_voice_keys(&missing_for_reply);
    let fp = short_hash(&format!("{session_id}|{keys}|{compactions}"));
    if !test_new_gate_fingerprint("WritingVoiceCheck", cwd_text, &fp) {
        let combined = [artifact_note.as_str(), rtl_note.as_str()]
            .into_iter()
            .filter(|s| !s.is_empty())
            .collect::<Vec<_>>()
            .join("\n");
        if !combined.is_empty() {
            return message_output(
                event_name,
                HookResultKind::Advisory,
                "Writing-Voice-Check",
                combined,
                client,
            );
        }
        return silent_output(event_name, client);
    }

    let mut block_msg = if language.is_empty() || (ui_copy_missing && missing_for_reply.len() == 1)
    {
        format!(
            "WRITING VOICE CHECK: UI/website/app/locale files edited; no {keys} load since {since}. Load missing Skill keys (or SKILL.md) and re-check."
        )
    } else {
        let ui_suffix = if ui_copy_missing {
            " UI/website/app/locale files edited."
        } else {
            ""
        };
        format!(
            "WRITING VOICE CHECK: replies are {}; no {keys} load since {since}.{ui_suffix} Load missing Skill keys (or SKILL.md) and re-check.",
            voice_display_name(language)
        )
    };
    if !artifact_note.is_empty() {
        block_msg.push('\n');
        block_msg.push_str(&artifact_note);
    }
    if !rtl_note.is_empty() {
        block_msg.push('\n');
        block_msg.push_str(&rtl_note);
    }
    stop_block_output(
        input,
        StopTarget {
            hook_name: "Writing-Voice-Check",
            event_name,
            finding_fingerprint: &fp,
            condition: "required-workflow",
        },
        block_msg,
        config,
        client,
    )
}

static VOICE_READ_REGEXES: LazyLock<HashMap<&'static str, Option<Regex>>> = LazyLock::new(|| {
    let mut map = HashMap::new();
    for spec in all_voice_specs() {
        map.insert(spec.read_pattern, Regex::new(spec.read_pattern).ok());
    }
    map
});

fn record_skill_or_read(item: &TranscriptToolEvent, loaded: &mut HashMap<&'static str, bool>) {
    for spec in all_voice_specs() {
        if item.kind == TranscriptEventKind::Skill {
            let bare = spec.key.rsplit(':').next().unwrap_or(spec.key);
            if item.value.eq_ignore_ascii_case(spec.key) || item.value.eq_ignore_ascii_case(bare) {
                loaded.insert(spec.key, true);
            }
        } else if item.kind == TranscriptEventKind::Read
            && VOICE_READ_REGEXES
                .get(spec.read_pattern)
                .and_then(Option::as_ref)
                .is_some_and(|re| re.is_match(&item.value))
        {
            loaded.insert(spec.key, true);
        }
    }
}

struct StopVoiceCtx<'a> {
    input: &'a HookInput,
    event_name: &'a str,
    session_id: &'a str,
    cwd_text: &'a str,
    compactions: usize,
    artifacts: &'a [&'a TranscriptToolEvent],
    loaded: &'a HashMap<&'static str, bool>,
    language_loaded: &'a HashMap<&'static str, bool>,
    config: &'a HashMap<String, String>,
    client: Option<ClientId>,
}

fn check_code_comment_voice(ctx: &StopVoiceCtx<'_>) -> Option<HookOutput> {
    let code_writes: Vec<&TranscriptToolEvent> = ctx
        .artifacts
        .iter()
        .copied()
        .filter(|item| {
            item.kind == TranscriptEventKind::Write
                && RE_CODE_FILE
                    .as_ref()
                    .is_some_and(|re| re.is_match(&item.value))
        })
        .collect();
    let mut all_comment_langs = get_voice_artifact_languages(
        &code_writes,
        ctx.language_loaded,
        get_voice_language,
        ctx.cwd_text,
        true,
    );
    if all_comment_langs.is_empty() {
        return None;
    }

    let val = ctx.input.to_value();
    let closing = get_task_closing_evidence(&val);
    let skills_value = if closing.known {
        let decl = test_closing_declaration(&closing.text, r"Skills[ \t]+used", true);
        if decl.present { Some(decl.value) } else { None }
    } else {
        None
    };

    all_comment_langs.sort_unstable();
    let mut comment_keys: Vec<&str> = Vec::new();
    for lang_name in &all_comment_langs {
        for spec in voice_specs(lang_name) {
            let bare = spec.key.rsplit(':').next().unwrap_or(spec.key);
            let is_loaded = ctx.loaded.get(spec.key).copied().unwrap_or(false);
            let omitted = skills_value
                .as_deref()
                .is_some_and(|sv| !contains_skill_token(sv, bare));
            if !is_loaded || omitted {
                comment_keys.push(spec.key);
            }
        }
    }
    if comment_keys.is_empty() {
        return None;
    }
    let cfp = short_hash(&format!(
        "{}|comments|{}|{}|{}",
        ctx.session_id,
        comment_keys.join(","),
        ctx.compactions,
        skills_value.is_some()
    ));
    if !test_new_gate_fingerprint("WritingVoiceComments", ctx.cwd_text, &cfp) {
        return None;
    }
    let cmsg = format!(
        "WRITING VOICE CHECK: code comments/docstrings/help text need {}. Load, re-check, list in \"Skills used:\".",
        format_voice_keys(&comment_keys)
    );
    Some(stop_block_output(
        ctx.input,
        StopTarget {
            hook_name: "Writing-Voice-Check",
            event_name: ctx.event_name,
            finding_fingerprint: &cfp,
            condition: "required-workflow",
        },
        cmsg,
        ctx.config,
        ctx.client,
    ))
}

fn contains_skill_token(skills_value: &str, bare: &str) -> bool {
    if bare.is_empty() || !bare.is_ascii() {
        return false;
    }
    let hay = skills_value.as_bytes();
    let needle = bare.as_bytes();
    if needle.len() > hay.len() {
        return false;
    }
    let is_token_char = |ch: char| ch.is_alphanumeric() || ch == '_' || ch == '-';
    for start in 0..=(hay.len() - needle.len()) {
        let end = start + needle.len();
        if !skills_value.is_char_boundary(start)
            || !skills_value.is_char_boundary(end)
            || !hay[start..end].eq_ignore_ascii_case(needle)
        {
            continue;
        }
        let before_ok = skills_value[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !is_token_char(c));
        let after_ok = skills_value[end..]
            .chars()
            .next()
            .is_none_or(|c| !is_token_char(c));
        if before_ok && after_ok {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_voice_languages_and_ignores_own_banners() {
        assert_eq!(get_voice_language("سلام دنیا چطوری"), "persian");
        assert_eq!(get_voice_language("Привет мир"), "russian");
        assert_eq!(get_voice_language("Hello world"), "english");
        assert_eq!(get_voice_language("VOICE: reply in Persian"), "");
        assert_eq!(
            format_voice_keys(&[
                "anthropic-skills:persian",
                "persian-writing:persian-writing"
            ]),
            "`anthropic-skills:persian` + `persian-writing:persian-writing`"
        );
    }

    #[test]
    fn extracts_command_and_comment_prose() {
        let cmd = r#"git commit -m "Fix parser bug" -m 'Details here'"#;
        let prose = get_voice_command_prose(cmd);
        assert!(prose.contains("Fix parser bug"));
        assert!(prose.contains("Details here"));

        let added =
            "#!/usr/bin/env python3\n# Explain why this runs\nx = 1\n\"\"\"Module docstring\"\"\"";
        let cprose = get_voice_comment_prose("app.py", added);
        assert!(!cprose.contains("/usr/bin/env"));
        assert!(cprose.contains("Explain why this runs"));
        assert!(cprose.contains("Module docstring"));
    }

    #[test]
    fn flags_corrupted_persian_rtl_and_skips_code_and_rule_docs() {
        let bad = "سلام [RLI] دنیا\nمتن با RLM و \\u200f و &rlm;\nسلام \u{05D0} فارسی\nخرابی \u{FFFD} فارسی";
        let hits = detect_corrupted_persian_rtl(bad).join("\n");
        assert!(hits.contains("[RLI]"), "{hits}");
        assert!(hits.contains("`RLM`"), "{hits}");
        assert!(hits.contains("\\u200f"), "{hits}");
        assert!(hits.contains("&rlm;"), "{hits}");
        assert!(hits.contains("U+0590-U+05FF"), "{hits}");
        assert!(hits.contains("U+FFFD"), "{hits}");

        let clean = "سلام دنیا این متن درست است.\n```text\nسلام [RLI] \u{05D0} \u{FFFD}\n```\nمتن سالم با `RLM` داخل کد.\nPersian lines: prefix RLM (U+200F) + RLI (U+2067); never print Hebrew (U+0590-U+05FF) or U+FFFD.";
        assert!(detect_corrupted_persian_rtl(clean).is_empty());
    }

    #[test]
    fn contains_skill_token_checks_word_boundaries() {
        assert!(contains_skill_token(
            "Skills used: persian, humanizer",
            "persian"
        ));
        assert!(!contains_skill_token(
            "Skills used: persian-writing",
            "persian"
        ));
        assert!(contains_skill_token("persian-writing", "persian-writing"));
        assert!(!contains_skill_token("my_persian", "persian"));
    }
}
