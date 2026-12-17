//! Classification and transcript evidence helpers for `Speckit-Check`.

use std::collections::HashSet;
use std::path::{Component, Path};

use nhm_core::hash::short_hash;
use nhm_protocol::evidence::{
    TranscriptEventKind, get_task_closing_evidence, test_closing_declaration,
};
use regex::Regex;
use serde_json::Value;

const INJECTED_MARKERS: &[&str] = &[
    "Base directory for this skill",
    "(Re-invocation of",
    "This session is being continued from a previous conversation",
    "Stop hook feedback:",
    "[HOOKMAKER-CORRECTION:",
    "<system-reminder>",
    "<task-notification>",
    "[SYSTEM NOTIFICATION",
];

pub struct SpecKitClassFinding {
    pub kind: String,
    pub detail: String,
    pub edit_count: usize,
    pub fingerprint: String,
}

/// Port of `Test-SpecKitTypedPrompt` (`hooks/Speckit-Check/_speckitclass.ps1:24`).
pub fn test_spec_kit_typed_prompt(text: &str) -> bool {
    if let Ok(own_re) = Regex::new(r"(?im)^[ \t-]*(?:SPECKIT CHECK|Speckit-Check:)")
        && own_re.is_match(text)
    {
        return false;
    }
    !INJECTED_MARKERS.iter().any(|m| text.contains(m))
}

/// Lexical full-path helper avoiding filesystem canonicalization so nonexistent test paths work.
pub(super) fn lexical_full(path: &Path) -> Option<String> {
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    let mut stack: Vec<String> = Vec::new();
    let mut prefix_part: Option<String> = None;
    let mut has_root = false;
    for comp in joined.components() {
        match comp {
            Component::Prefix(p) => {
                prefix_part = Some(p.as_os_str().to_string_lossy().into_owned())
            }
            Component::RootDir => has_root = true,
            Component::CurDir => {}
            Component::ParentDir => {
                stack.pop();
            }
            Component::Normal(seg) => stack.push(seg.to_string_lossy().into_owned()),
        }
    }
    let sep = if cfg!(windows) { "\\" } else { "/" };
    let mut out = String::new();
    if let Some(pref) = prefix_part {
        out.push_str(&pref);
    }
    if has_root {
        out.push_str(sep);
    }
    out.push_str(&stack.join(sep));
    Some(out)
}

pub(super) fn root_prefix_with_sep(cwd: &str) -> Option<String> {
    let full = lexical_full(Path::new(cwd))?;
    let trimmed = full.trim_end_matches(['\\', '/']);
    let sep = if cfg!(windows) { '\\' } else { '/' };
    Some(format!("{trimmed}{sep}"))
}

pub(super) fn resolve_under_cwd(raw: &str, cwd: &str) -> Option<String> {
    let p = Path::new(raw);
    let candidate = if p.is_absolute() {
        p.to_path_buf()
    } else {
        Path::new(cwd).join(p)
    };
    lexical_full(&candidate)
}

/// Evaluates whether the current turn satisfies Spec Kit classification & edit order (`Get-SpecKitClassFinding`).
pub fn get_spec_kit_class_finding(
    hook_input: &Value,
    events: &[nhm_protocol::evidence::TranscriptToolEvent],
    cwd: &str,
) -> Option<SpecKitClassFinding> {
    let root = root_prefix_with_sep(cwd)?;
    let root_lower = root.to_ascii_lowercase();

    let mut start = 0usize;
    let mut turn_prompt = String::new();
    for (idx, ev) in events.iter().enumerate() {
        if ev.kind == TranscriptEventKind::Prompt && test_spec_kit_typed_prompt(&ev.value) {
            start = idx + 1;
            turn_prompt = ev.value.clone();
        }
    }

    let sensitive_re = Regex::new(
        r"(?i)(^|[\\/])(\.github[\\/]workflows[\\/][^\\/]+|Cargo\.(toml|lock)|package(-lock)?\.json|pnpm-lock\.yaml|yarn\.lock|pyproject\.toml|poetry\.lock|uv\.lock|requirements[^\\/]*\.txt|go\.(mod|sum)|pubspec\.(yaml|lock)|Package\.(swift|resolved)|packages\.lock\.json|[^\\/]+\.csproj|pom\.xml|build\.gradle(\.kts)?|CMakeLists\.txt|rules[\\/][^\\/]+\.md|CLAUDE\.md|AGENTS\.md|constitution\.md)$",
    )
    .ok()?;
    let speckit_skill_re = Regex::new(r"(?i)(^|:)speckit-").ok()?;
    let implement_skill_re = Regex::new(r"(?i)(^|:)speckit-implement$").ok()?;
    let implement_read_re = Regex::new(r"(?i)[\\/]speckit-implement[\\/]SKILL\.md$").ok()?;
    let chain_dir_re = Regex::new(r"^(?i)(specs|\.specify)[\\/]").ok()?;
    let ignored_edit_re = Regex::new(r"^(?i)(\.ai|\.claude|plans)[\\/]").ok()?;

    let mut chain_evidence = false;
    let mut implement_seen = false;
    let mut pre_implement_file = String::new();
    let mut edited: HashSet<String> = HashSet::new();
    let mut sensitive: Vec<String> = Vec::new();

    for (idx, ev) in events.iter().enumerate() {
        match ev.kind {
            TranscriptEventKind::Skill => {
                if speckit_skill_re.is_match(&ev.value) {
                    chain_evidence = true;
                    if implement_skill_re.is_match(&ev.value) {
                        implement_seen = true;
                    }
                }
            }
            TranscriptEventKind::Read => {
                if implement_read_re.is_match(&ev.value) {
                    chain_evidence = true;
                    implement_seen = true;
                }
            }
            TranscriptEventKind::Write => {
                let Some(full) = resolve_under_cwd(&ev.value, cwd) else {
                    continue;
                };
                if !full.to_ascii_lowercase().starts_with(&root_lower) {
                    continue;
                }
                let relative = &full[root.len()..];
                if chain_dir_re.is_match(relative) {
                    chain_evidence = true;
                    continue;
                }
                if idx < start || ignored_edit_re.is_match(relative) {
                    continue;
                }
                let rel_slash = relative.replace('\\', "/");
                if !implement_seen && pre_implement_file.is_empty() {
                    pre_implement_file = rel_slash.clone();
                }
                if edited.insert(full.to_ascii_lowercase()) && sensitive_re.is_match(relative) {
                    sensitive.push(rel_slash);
                }
            }
            _ => {}
        }
    }

    if edited.is_empty() {
        return None;
    }

    let closing = get_task_closing_evidence(hook_input);
    if !closing.known {
        return None;
    }
    let declaration = test_closing_declaration(&closing.text, r"Spec[ \t]*Kit", false);
    let value = declaration.value.trim();

    let class_start_re = Regex::new(r"^(?i)(CHAIN|EXEMPT)\b").ok()?;
    let chain_start_re = Regex::new(r"^(?i)CHAIN\b").ok()?;
    let qr_re = Regex::new(r"(?i)\b(question|review)\b").ok()?;
    let small_re = Regex::new(r"(?i)\bsmall\b").ok()?;

    let mut kind = String::new();
    let mut detail = String::new();
    if !declaration.present || !class_start_re.is_match(value) {
        kind = "missing".to_owned();
    } else if chain_start_re.is_match(value) {
        if !chain_evidence {
            kind = "chain".to_owned();
        } else if !pre_implement_file.is_empty() {
            kind = "order".to_owned();
            detail = pre_implement_file;
        }
    } else if let Some(caps) = qr_re.captures(value)
        && !small_re.is_match(value)
    {
        kind = "exempt".to_owned();
        detail = format!(
            "it is a {} turn that edited {} project file(s)",
            caps[1].to_ascii_lowercase(),
            edited.len()
        );
    } else if edited.len() >= 2 {
        kind = "exempt".to_owned();
        detail = format!("{} project files were edited", edited.len());
    } else if !sensitive.is_empty() {
        kind = "exempt".to_owned();
        detail = format!("{} is CI, a manifest/lockfile or a rule file", sensitive[0]);
    }

    if kind.is_empty() {
        return None;
    }

    let session_id = hook_input
        .get("session_id")
        .and_then(Value::as_str)
        .unwrap_or("");
    let fp = short_hash(&format!("{session_id}|{}|{kind}", short_hash(&turn_prompt)));
    Some(SpecKitClassFinding {
        kind,
        detail,
        edit_count: edited.len(),
        fingerprint: fp,
    })
}
