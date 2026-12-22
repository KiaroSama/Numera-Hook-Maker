//! Declarative custom templates. Descriptors are data, never executable code.

use crate::wizard::create_hook::HOOK_TEMPLATES;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use serde::Deserialize;
use std::io::{Read, Write};
use std::path::Path;

pub const PREFIX: &str = "custom-";

#[derive(Deserialize)]
pub struct CustomHook {
    schema: u32,
    slug: String,
    template: String,
    note: String,
}

impl CustomHook {
    pub fn events(&self) -> &'static [&'static str] {
        HOOK_TEMPLATES
            .iter()
            .find(|t| t.label == self.template)
            .map(|t| t.recommended_events)
            .unwrap_or_default()
    }

    pub fn load(root: &Path, name: &str) -> Result<Self, String> {
        let slug = name.strip_prefix(PREFIX).ok_or("Unknown hook")?;
        if slug.is_empty()
            || slug.len() > 80
            || !slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err("Invalid custom hook identifier".into());
        }
        let path = root.join("state/custom-hooks").join(format!("{slug}.json"));
        let metadata = std::fs::symlink_metadata(&path)
            .map_err(|e| format!("Cannot read custom hook {name}: {e}"))?;
        if !metadata.file_type().is_file() || metadata.len() > 65_536 {
            return Err("Custom hook descriptor must be a regular file of at most 64 KiB".into());
        }
        let mut bytes = Vec::new();
        std::fs::File::open(path)
            .and_then(|f| f.take(65_537).read_to_end(&mut bytes))
            .map_err(|e| e.to_string())?;
        Self::parse(slug, &bytes)
    }

    pub(crate) fn parse(slug: &str, bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > 65_536 {
            return Err("Custom hook descriptor exceeds 64 KiB".into());
        }
        let value: Self =
            serde_json::from_slice(bytes).map_err(|_| "Malformed custom hook JSON or schema")?;
        if value.schema != 1 || value.slug != slug || value.events().is_empty() {
            return Err("Invalid custom hook descriptor".into());
        }
        Ok(value)
    }

    pub fn uses_git_sync(&self) -> bool {
        self.template == "Git sync check"
    }

    pub fn output(
        &self,
        root: &Path,
        input: &HookInput,
        client: Option<ClientId>,
    ) -> Result<HookOutput, String> {
        let event = input.event_name_str();
        let silent = HookOutput::new(event, HookResultKind::Silent);
        let mut result = match self.template.as_str() {
            "Context note" => {
                HookOutput::new(event, HookResultKind::Context).with_message(&self.note)
            }
            "Prompt guard" if event == "UserPromptSubmit" => {
                let prompt = input
                    .prompt
                    .as_deref()
                    .or_else(|| input.extra.get("user_prompt").and_then(|v| v.as_str()))
                    .unwrap_or_default()
                    .to_lowercase();
                match self
                    .note
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .find(|s| prompt.contains(&s.to_lowercase()))
                {
                    Some(word) => HookOutput::new(event, HookResultKind::Block)
                        .with_reason(format!("Prompt contains a forbidden word: {word}")),
                    None => silent,
                }
            }
            "Tool logger" if event == "PreToolUse" => {
                let path = root
                    .join("state/custom-hooks")
                    .join(format!("{}.log", self.slug));
                let _lock = nhm_core::json_io::acquire_file_lock(&path, 5000)?;
                if std::fs::symlink_metadata(&path).is_ok_and(|m| !m.file_type().is_file()) {
                    return Err("Custom hook log must be a regular file".into());
                }
                let row = serde_json::json!({
                    "time": nhm_core::clock::Utc::now().to_rfc3339(),
                    "event": event,
                    "tool": input.tool_name,
                    "cwd": input.cwd
                });
                let row = format!("{row}\n");
                let mut file = std::fs::OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .map_err(|e| e.to_string())?;
                if file
                    .metadata()
                    .map_err(|e| e.to_string())?
                    .len()
                    .saturating_add(row.len() as u64)
                    > 16 * 1024 * 1024
                {
                    return Err(
                        "Custom hook log reached its 16 MiB limit; existing records preserved"
                            .into(),
                    );
                }
                file.write_all(row.as_bytes()).map_err(|e| e.to_string())?;
                silent
            }
            _ => silent,
        };
        result.client = client;
        Ok(result)
    }
}

pub fn names(root: &Path) -> Vec<String> {
    discover_names(root).0
}

pub(crate) fn discover_names(root: &Path) -> (Vec<String>, Vec<String>) {
    let mut names = Vec::new();
    let mut diagnostics = Vec::new();
    let entries = match std::fs::read_dir(root.join("state/custom-hooks")) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (names, diagnostics),
        Err(e) => {
            return (
                names,
                vec![format!("Cannot list custom hooks: {}", e.kind())],
            );
        }
    };
    let mut skipped = 0usize;
    for entry in entries {
        let result = match entry {
            Ok(entry) => {
                let file = entry.file_name();
                let Some(slug) = file.to_str().and_then(|f| f.strip_suffix(".json")) else {
                    continue;
                };
                let name = format!("{PREFIX}{slug}");
                match CustomHook::load(root, &name) {
                    Ok(_) => {
                        names.push(name);
                        continue;
                    }
                    Err(e) => format!("Skipped custom hook {:?}: {e}", file),
                }
            }
            Err(e) => format!("Cannot enumerate custom hook: {}", e.kind()),
        };
        skipped += 1;
        if diagnostics.len() < 10 {
            diagnostics.push(result);
        }
    }
    if skipped > 0 {
        diagnostics.push(format!("Skipped {skipped} custom hook descriptor(s)."));
    }
    names.sort();
    (names, diagnostics)
}

#[cfg(test)]
#[path = "../tests/coverage_cases/custom_hooks.rs"]
mod coverage_custom_hooks;
