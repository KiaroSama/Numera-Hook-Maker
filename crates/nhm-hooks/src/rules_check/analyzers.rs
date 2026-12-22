//! Analyzers for TypeScript-First, Language-Choice, Telegram bot, and claimed-rules checks.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use nhm_core::hash::short_hash;
use nhm_core::paths::{is_path_inside, normalize_path};
use nhm_protocol::client::HookInput;
use nhm_protocol::delivery::{get_delivery_identity, invoke_delivery_claim};
use nhm_protocol::evidence::{TranscriptEventKind, get_transcript_tool_evidence};
use nhm_protocol::stop_ledger_closing::get_evidence_transcript_path;
use regex::Regex;
use serde_json::Value;
use walkdir::WalkDir;

use crate::common::get_suppression_identity;
use crate::skills_check::matching_and_stop::is_android_apk_re;

pub(super) const APK_REVERSE_NOTE: &str = "ANDROID APK RE: BEFORE work read global-apk-reverse-rules.md + global-rea-rules.md FULL. Pair apk-reverse:apk-reverse (R1-R4, G1-G4 gates) + REA (289 tools; Linux absolute paths for WSL REA) alongside reverse-skill:* (43 RE/security skills). Preserve non-signature META-INF/; keep unpacked artifacts inside an ignored project subfolder (never tmp/Program/outside-project). Explicit consent before patch/repack/ADB/Frida.";
pub(super) const TELEGRAM_BOT_NOTE: &str = "TELEGRAM BOT: every bot role (admin/user/sub-user/sibling) exposes /language, immediately localizes setMyCommands (BotCommandScopeChat) + menus, keeps identical menus across roles, and keeps Telegram log channels English-only.";
const TYPESCRIPT_FIRST_ADVICE: &str = "TypeScript-First Development Policy: first-party JS apps/scripts/tests use TS with \"strict\": true; no any or @ts-ignore. Compile to optimized JS. Document tooling-required JS exceptions. Rust/Python/other languages are out of scope.";

pub(super) fn resolve_under_root(root: &str, candidate: &str) -> String {
    let p = Path::new(candidate);
    if p.is_absolute() {
        candidate.to_owned()
    } else {
        Path::new(root).join(p).to_string_lossy().into_owned()
    }
}

pub(super) fn test_typescript_first_path(root: &str, path: &str) -> bool {
    let Ok(ext_re) = Regex::new(r"\.(?:js|jsx|mjs|cjs)$") else {
        return false;
    };
    if !ext_re.is_match(path) {
        return false;
    }
    let full = resolve_under_root(root, path);
    if !is_path_inside(&full, root) {
        return false;
    }
    let norm_full = normalize_path(&full);
    let root_norm = normalize_path(root);
    let rel = norm_full
        .get(root_norm.len()..)
        .unwrap_or("")
        .trim_start_matches(['\\', '/']);
    let vendor_re = Regex::new(
        r"(?:^|[\\/])(?:dist|build|out|\.next|\.nuxt|\.output|node_modules|coverage|\.svelte-kit|vendor)[\\/]",
    )
    .ok();
    let cfg_re = Regex::new(
        r"\.(?:min|generated|bundle)\.(?:js|jsx|mjs|cjs)$|(?:\.config|(?:^|[\\/])\.(?:eslintrc|prettierrc))\.(?:js|cjs|mjs)$",
    )
    .ok();
    !vendor_re.is_some_and(|re| re.is_match(rel)) && !cfg_re.is_some_and(|re| re.is_match(rel))
}

pub(super) fn get_typescript_first_advice(
    input: &HookInput,
    root: &str,
    event_name: &str,
    state_dir: Option<&Path>,
    client_str: &str,
) -> String {
    let session = input.session_id.as_deref().unwrap_or("");
    if session.trim().is_empty() {
        return String::new();
    }
    let root_p = Path::new(root);
    let is_workspace = [
        "package.json",
        "tsconfig.json",
        "jsconfig.json",
        "deno.json",
        "bun.lockb",
    ]
    .iter()
    .any(|f| root_p.join(f).is_file());
    if !is_workspace {
        return String::new();
    }
    let root_path = normalize_path(root);
    let input_val = input.to_value();

    let matches_policy = if event_name == "PreToolUse" {
        let tool = input.tool_name.as_deref().unwrap_or("");
        if !matches!(tool, "Write" | "Edit" | "MultiEdit") {
            return String::new();
        }
        let fp = input
            .tool_input
            .as_ref()
            .and_then(|v| v.get("file_path"))
            .and_then(Value::as_str)
            .unwrap_or("");
        test_typescript_first_path(&root_path, fp)
    } else if matches!(event_name, "Stop" | "SubagentStop") {
        let transcript = get_evidence_transcript_path(&input_val);
        let ev = get_transcript_tool_evidence(Path::new(&transcript), 20_000_000);
        if !ev.ok || ev.partial {
            return String::new();
        }
        ev.events.iter().any(|e| {
            e.kind == TranscriptEventKind::Write && test_typescript_first_path(&root_path, &e.value)
        })
    } else {
        let prompt = input.prompt.as_deref().unwrap_or("");
        Regex::new(r"(?is)\b(?:creat\w*|writ\w*|add\w*|implement\w*|generat\w*|sav\w*)\b.{0,160}(?:\b(?:JavaScript|JS)\b|\.(?:js|jsx|mjs|cjs)\b)")
            .ok()
            .is_some_and(|re| re.is_match(prompt))
    };

    if !matches_policy {
        return String::new();
    }
    let Some(dir) = state_dir else {
        return String::new();
    };
    let seen_path = dir.join(format!(
        "RulesCheck-typescript-{}.json",
        nhm_protocol::stop_ledger::get_ascii_folded_local_project_key(&root_path)
    ));
    let identity = format!("{client_str}|{session}");
    match invoke_delivery_claim(&seen_path, &identity, "typescript-first-v107", -1, false) {
        Ok(c) if c.ok && c.admitted => TYPESCRIPT_FIRST_ADVICE.to_owned(),
        _ => String::new(),
    }
}

pub(super) fn get_language_decision_category(prompt: &str) -> &'static str {
    if prompt.trim().is_empty() || prompt.len() > 32_768 {
        return "";
    }
    let fa_new = "\u{067e}\u{0631}\u{0648}\u{0698}\u{0647}\u{0020}\u{062c}\u{062f}\u{06cc}\u{062f}";
    let fa_lang =
        "\u{0627}\u{0646}\u{062a}\u{062e}\u{0627}\u{0628}\u{0020}\u{0632}\u{0628}\u{0627}\u{0646}";
    let fa_mig = "\u{0645}\u{0647}\u{0627}\u{062c}\u{0631}\u{062a}";
    let mig_re = Regex::new(
        r"(?i)\b(migrate|migration|rewrite)\b.{0,100}\b(language|rust|python|typescript|javascript|kotlin|swift|c#|c\+\+|golang)\b|\bport\b.{0,60}\b(?:from|to)\s+(?:rust|python|typescript|javascript|kotlin|swift|c#|c\+\+|golang)\b",
    )
    .ok();
    if mig_re.is_some_and(|re| re.is_match(prompt)) || prompt.contains(fa_mig) {
        return "migration";
    }
    let lang_re = Regex::new(
        r"(?i)\b(choose|select|pick|which|decide|switch)\b.{0,60}\b(language|stack|framework)\b|\b(language|stack|framework)\b.{0,60}\b(choose|select|pick|decide|switch)\b",
    )
    .ok();
    if lang_re.is_some_and(|re| re.is_match(prompt)) || prompt.contains(fa_lang) {
        return "language";
    }
    let new_re = Regex::new(
        r"(?i)\b(new|start|scaffold|initialize)\b.{0,40}\b(project|application|app|service|cli|website)\b",
    )
    .ok();
    if new_re.is_some_and(|re| re.is_match(prompt)) || prompt.contains(fa_new) {
        return "new-project";
    }
    let plat_re = Regex::new(
        r"(?i)\b(design|choose|build|create|target|support)\b.{0,70}\b(native|cross-platform|tauri|android|ios|macos|windows gui|linux|web ui)\b",
    )
    .ok();
    if plat_re.is_some_and(|re| re.is_match(prompt)) {
        return "platform-boundary";
    }
    ""
}

pub(super) fn get_language_choice_reminder(
    input: &HookInput,
    input_val: &Value,
    client_str: &str,
    project_root: &str,
    state_dir: Option<&Path>,
    policy_entries: &BTreeMap<String, String>,
) -> String {
    if input.hook_event_name.as_deref() != Some("UserPromptSubmit") {
        return String::new();
    }
    let category = get_language_decision_category(input.prompt.as_deref().unwrap_or(""));
    if category.is_empty() {
        return String::new();
    }
    let mut parts: Vec<(&str, &str)> = policy_entries
        .iter()
        .filter_map(|(k, v)| {
            let name = Path::new(k).file_name().and_then(|n| n.to_str())?;
            if matches!(
                name,
                "global-architecture-rules.md"
                    | "global-installed-skill-contracts.md"
                    | "global-skill-routing.md"
            ) {
                Some((k.as_str(), v.as_str()))
            } else {
                None
            }
        })
        .collect();
    parts.sort_by(|a, b| a.0.cmp(b.0));
    let policy_state: String = parts
        .into_iter()
        .map(|(_, v)| v)
        .collect::<Vec<_>>()
        .join("|");

    let note = "LANGUAGE: BEFORE selection global-architecture-rules.md FULL. Narrow fix keeps stack; migration/runtime/framework: separate consent + global-installed-skill-contracts.md FULL (Rust: rust-anything:rust-anything + rust-anything MCP; perf/hot-path: fast-anything:*). No execution.";
    let Some(dir) = state_dir else {
        return "Language reminder unverified; no language decision recorded.".to_owned();
    };
    let path = dir.join(format!(
        "RulesCheck-language-{client_str}-{category}-{}.json",
        nhm_protocol::stop_ledger::get_ascii_folded_local_project_key(project_root)
    ));
    let fp = short_hash(&format!("{category}|{policy_state}|{note}"));
    match invoke_delivery_claim(&path, &get_delivery_identity(input_val), &fp, -1, false) {
        Ok(c) if !c.ok => "Language reminder unverified; no language decision recorded.".to_owned(),
        Ok(c) if c.admitted => note.to_owned(),
        _ => String::new(),
    }
}

pub(super) fn test_telegram_bot_context(prompt: &str, project_root: &str) -> bool {
    let prompt_ok = !prompt.trim().is_empty()
        && prompt.len() <= 32_768
        && Regex::new(r"(?i)telegram\s+bot|bot-clone|setMyCommands|BotCommandScopeChat|/language[^\r\n]{0,40}\bbot\b|telegram[^\r\n]{0,40}log\s+channel|sub-?user\s+bot")
            .ok()
            .is_some_and(|re| re.is_match(prompt));
    if prompt_ok {
        return true;
    }
    let dep_re = Regex::new(
        r"(?i)teloxide|telegraf|grammy|aiogram|python-telegram-bot|pyTelegramBotAPI|node-telegram-bot-api|Telegram\.Bot|telebot|BotCommandScopeChat|setMyCommands",
    )
    .ok();
    let Some(re) = dep_re else {
        return false;
    };
    let root = Path::new(project_root);
    let mut files: Vec<PathBuf> = [
        "Cargo.toml",
        "package.json",
        "pyproject.toml",
        "requirements.txt",
        "go.mod",
    ]
    .iter()
    .map(|n| root.join(n))
    .filter(|p| p.is_file())
    .collect();
    if let Ok(entries) = fs::read_dir(root) {
        for p in entries
            .flatten()
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("csproj"))
            .take(5)
        {
            files.push(p);
        }
    }
    for f in files {
        if let Ok(mut file) = File::open(&f) {
            let mut buf = vec![0u8; 65_536];
            if let Ok(n) = file.read(&mut buf)
                && n > 0
                && re.is_match(&String::from_utf8_lossy(&buf[..n]))
            {
                return true;
            }
        }
    }
    false
}

pub(super) fn get_telegram_bot_reminder(
    input: &HookInput,
    input_val: &Value,
    client_str: &str,
    project_root: &str,
    state_dir: Option<&Path>,
) -> String {
    if input.hook_event_name.as_deref() != Some("UserPromptSubmit") {
        return String::new();
    }
    let prompt = input.prompt.as_deref().unwrap_or("");
    if !test_telegram_bot_context(prompt, project_root) {
        return String::new();
    }
    let Some(dir) = state_dir else {
        return String::new();
    };
    let path = dir.join(format!(
        "RulesCheck-telegram-{client_str}-{}.json",
        nhm_protocol::stop_ledger::get_ascii_folded_local_project_key(project_root)
    ));
    let fp = short_hash(TELEGRAM_BOT_NOTE);
    match invoke_delivery_claim(&path, &get_delivery_identity(input_val), &fp, -1, false) {
        Ok(c) if c.ok && c.admitted => TELEGRAM_BOT_NOTE.to_owned(),
        _ => String::new(),
    }
}

pub(super) fn has_top_level_apk_or_aab(project_root: &str) -> bool {
    if project_root.trim().is_empty() {
        return false;
    }
    let Ok(entries) = fs::read_dir(project_root) else {
        return false;
    };
    entries.flatten().take(128).map(|e| e.path()).any(|p| {
        p.is_file()
            && p.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
                ext.eq_ignore_ascii_case("apk") || ext.eq_ignore_ascii_case("aab")
            })
    })
}

pub(super) fn test_apk_reverse_context(prompt: &str, project_root: &str) -> bool {
    if prompt.trim().is_empty() || prompt.len() > 32_768 {
        return false;
    }
    if is_android_apk_re(prompt) {
        return true;
    }
    if !has_top_level_apk_or_aab(project_root) {
        return false;
    }
    let fa_action = "(?:\u{0631}\u{06CC}\u{0648}\u{0631}\u{0633}|\u{0628}\u{0631}\u{0631}\u{0633}\u{06CC}|\u{062A}\u{062D}\u{0644}\u{06CC}\u{0644}|\u{062F}\u{06CC}\u{06A9}\u{0627}\u{0645}\u{067E}\u{0627}\u{06CC}\u{0644}|\u{0622}\u{0646}\u{067E}\u{06A9}|\u{0631}\u{06CC}\u{067E}\u{06A9}|\u{067E}\u{0686})";
    Regex::new(&format!(
        r"(?i)\b(?:analy[sz]e|inspect|reverse|decompile|repack|re-sign|resign|debloat|unpack|patch|audit|hook|dump|modify|mod)\b|{fa_action}"
    ))
    .ok()
    .is_some_and(|re| re.is_match(prompt))
}

pub(super) fn get_apk_reverse_reminder(
    input: &HookInput,
    input_val: &Value,
    client_str: &str,
    project_root: &str,
    state_dir: Option<&Path>,
) -> String {
    if input.hook_event_name.as_deref() != Some("UserPromptSubmit") {
        return String::new();
    }
    let prompt = input.prompt.as_deref().unwrap_or("");
    if !test_apk_reverse_context(prompt, project_root) {
        return String::new();
    }
    let Some(dir) = state_dir else {
        return String::new();
    };
    let path = dir.join(format!(
        "RulesCheck-apk-reverse-{client_str}-{}.json",
        nhm_protocol::stop_ledger::get_ascii_folded_local_project_key(project_root)
    ));
    let fp = short_hash(APK_REVERSE_NOTE);
    match invoke_delivery_claim(&path, &get_delivery_identity(input_val), &fp, -1, false) {
        Ok(c) if c.ok && c.admitted => APK_REVERSE_NOTE.to_owned(),
        _ => String::new(),
    }
}

pub(super) fn get_unverified_apk_delivery_note(
    closing_text: &str,
    raw_transcript: &str,
) -> Option<String> {
    if closing_text.trim().is_empty() {
        return None;
    }
    let claim_re = Regex::new(
        r"(?i)\b(?:patched|repacked|re-signed|resigned|signed|verified|delivered|rebuilt)\b[^\r\n]{0,60}\b(?:apk|aab)\b|\b(?:apk|aab)\b[^\r\n]{0,60}\b(?:patched|repacked|re-signed|resigned|signed|verified|ready\s+to\s+install)\b",
    )
    .ok()?;
    if !claim_re.is_match(closing_text) {
        return None;
    }
    let disclaimer_re = Regex::new(
        r"(?i)\b(?:not\s+(?:patched|signed|verified|repacked|delivered)|unverified|did\s+not\s+(?:patch|sign|repack)|no\s+(?:apk|aab)\s+(?:patched|delivered))\b",
    )
    .ok()?;
    if disclaimer_re.is_match(closing_text) {
        return None;
    }
    let has_hash = Regex::new(r"(?i)\b(?:sha-?256|sha256sum|get-filehash)\b")
        .is_ok_and(|re| re.is_match(raw_transcript));
    let has_sig = Regex::new(r"(?i)\b(?:apksigner|zipalign|jarsigner)\b[^\r\n]{0,80}\b(?:verify|verified|-c|check)\b|\bapksigner\s+verify\b|\bzipalign\s+-c\b")
        .is_ok_and(|re| re.is_match(raw_transcript));
    let mut missing = Vec::new();
    if !has_hash {
        missing.push("SHA-256 hash");
    }
    if !has_sig {
        missing.push("apksigner/zipalign verification");
    }
    if missing.is_empty() {
        return None;
    }
    Some(format!(
        "RULES CHECK (apk-reverse): delivery claim for patched/signed APK/AAB lacks transcript evidence for: {}. Enforce R1-R4/G1-G4 (global-apk-reverse-rules.md) before claiming verified delivery.",
        missing.join(", ")
    ))
}

pub(super) fn get_unread_claimed_rules(
    value: &str,
    client_str: &str,
    home_dir: &str,
    config: &HashMap<String, String>,
    current_entries: &BTreeMap<String, String>,
    input_val: &Value,
) -> Vec<String> {
    if client_str != "claude"
        || Regex::new(r"^(?i)none\b")
            .ok()
            .is_some_and(|re| re.is_match(value))
    {
        return Vec::new();
    }
    let Ok(md_re) = Regex::new(r"[A-Za-z0-9_.\-]+\.md\b") else {
        return Vec::new();
    };
    let claimed: BTreeSet<String> = md_re
        .find_iter(value)
        .map(|m| m.as_str().to_owned())
        .collect();
    if claimed.is_empty() {
        return Vec::new();
    }
    let mut source_dir = config
        .get("RULES_SOURCE_DIR")
        .map(|s| s.trim().to_owned())
        .unwrap_or_default();
    if source_dir.is_empty() && !home_dir.trim().is_empty() {
        let router = Path::new(home_dir).join(".claude").join("CLAUDE.md");
        if let Ok(txt) = fs::read_to_string(&router)
            && let Ok(re) = Regex::new(r"(?m)RULES[ \t]*=[ \t]*((?:[A-Za-z]:\\|/)[^`\r\n]+)")
            && let Some(caps) = re.captures(&txt)
        {
            source_dir = caps[1].trim().to_owned();
        }
    }
    if source_dir.is_empty() || !Path::new(&source_dir).is_dir() {
        return Vec::new();
    }

    let loaded: HashSet<String> = current_entries
        .keys()
        .filter_map(|k| Path::new(k).file_name().and_then(|n| n.to_str()))
        .map(str::to_ascii_lowercase)
        .collect();

    let mut source_names: HashSet<String> = HashSet::new();
    for entry in WalkDir::new(&source_dir)
        .follow_links(false)
        .into_iter()
        .flatten()
    {
        if entry.file_type().is_file()
            && entry.path().extension().and_then(|e| e.to_str()) == Some("md")
            && let Some(name) = entry.file_name().to_str()
        {
            source_names.insert(name.to_ascii_lowercase());
        }
    }

    let wanted: Vec<String> = claimed
        .into_iter()
        .filter(|c| {
            let lc = c.to_ascii_lowercase();
            source_names.contains(&lc) && !loaded.contains(&lc)
        })
        .collect();
    if wanted.is_empty() {
        return Vec::new();
    }

    let ev = get_transcript_tool_evidence(
        Path::new(&get_evidence_transcript_path(input_val)),
        20_000_000,
    );
    if !ev.ok || ev.partial {
        return Vec::new();
    }
    let read_files: HashSet<String> = ev
        .events
        .into_iter()
        .filter(|e| e.kind == TranscriptEventKind::Read)
        .filter_map(|e| {
            Path::new(&e.value)
                .file_name()
                .and_then(|n| n.to_str())
                .map(str::to_ascii_lowercase)
        })
        .collect();

    wanted
        .into_iter()
        .filter(|w| !read_files.contains(&w.to_ascii_lowercase()))
        .collect()
}

pub(super) fn should_report_closing(
    input: &HookInput,
    gate_path: Option<&Path>,
    event_name: &str,
    token: &str,
) -> bool {
    let Some(gp) = gate_path else {
        return true;
    };
    let mut claims_path = gp.as_os_str().to_os_string();
    claims_path.push(".claims.json");
    let fp = format!("{}|{event_name}|{token}", get_suppression_identity(input));
    let val = input.to_value();
    match invoke_delivery_claim(
        Path::new(&claims_path),
        &get_delivery_identity(&val),
        &fp,
        -1,
        false,
    ) {
        Ok(c) => c.admitted,
        Err(_) => false,
    }
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/rules_advisories.rs"]
mod coverage_advisories;

#[cfg(test)]
mod apk_reverse_tests {
    use nhm_protocol::{
        client::{ClientId, HookInput},
        client_override::push_hook_client_override,
    };
    use serde_json::json;
    use std::fs;
    use tempfile::tempdir;

    use super::{
        get_apk_reverse_reminder, get_unverified_apk_delivery_note, has_top_level_apk_or_aab,
        test_apk_reverse_context,
    };

    #[test]
    fn apk_reverse_reminder_is_bounded_and_deduplicated_per_session() {
        let _client = push_hook_client_override(Some(ClientId::Claude));
        let dir = tempdir().unwrap();
        let root = dir.path().to_str().unwrap();

        // Normal Android prompt without APK files does not trigger.
        assert!(!test_apk_reverse_context(
            "fix Android Gradle build failure",
            root
        ));
        assert!(!has_top_level_apk_or_aab(root));

        // Top-level .apk plus analysis verb triggers; plain unrelated prompt does not.
        fs::write(dir.path().join("sample.apk"), b"PK").unwrap();
        assert!(has_top_level_apk_or_aab(root));
        assert!(test_apk_reverse_context("analyze this package", root));
        assert!(!test_apk_reverse_context("update README typo", root));

        // Deeply nested .apk is ignored by bounded top-level check.
        let nested_root = tempdir().unwrap();
        let sub = nested_root.path().join("a").join("b");
        fs::create_dir_all(&sub).unwrap();
        fs::write(sub.join("deep.apk"), b"PK").unwrap();
        assert!(!has_top_level_apk_or_aab(
            nested_root.path().to_str().unwrap()
        ));

        // Claim file deduplicates once per (client, session, project).
        let value = json!({
            "session_id": "apk-sess",
            "hook_event_name": "UserPromptSubmit",
            "prompt": "reverse engineer sample.apk"
        });
        let input = HookInput::from_json_str(&value.to_string()).unwrap();
        let first = get_apk_reverse_reminder(&input, &value, "claude", root, Some(dir.path()));
        assert!(first.contains("global-apk-reverse-rules.md"));
        let second = get_apk_reverse_reminder(&input, &value, "claude", root, Some(dir.path()));
        assert!(second.is_empty());

        let has_claim_file = fs::read_dir(dir.path()).unwrap().flatten().any(|e| {
            e.file_name()
                .to_string_lossy()
                .starts_with("RulesCheck-apk-reverse-claude-")
        });
        assert!(has_claim_file);
    }

    #[test]
    fn apk_delivery_verification_catches_unverified_claims() {
        let missing = get_unverified_apk_delivery_note(
            "Delivered patched and signed app.apk ready to install.",
            r#"{"name":"Bash","input":{"command":"apktool b app"}}"#,
        );
        assert!(missing.as_deref().is_some_and(|m| m.contains("SHA-256")));
        assert!(missing.as_deref().is_some_and(|m| m.contains("apksigner")));

        let verified = get_unverified_apk_delivery_note(
            "Delivered patched and signed app.apk.",
            "sha256sum app.apk && apksigner verify app.apk && zipalign -c 4 app.apk",
        );
        assert!(verified.is_none());

        let disclaimed = get_unverified_apk_delivery_note("APK is not signed or verified yet.", "");
        assert!(disclaimed.is_none());
    }
}
