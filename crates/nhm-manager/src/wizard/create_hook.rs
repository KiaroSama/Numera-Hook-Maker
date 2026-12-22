//! Guided custom-hook descriptor creation and sync-group profile management.

use crate::ci_tools::{validate_sync_config_file, validate_sync_config_value};
use crate::path_canonical::{resolve_real_directory_path, trim_trailing_dir_sep};
use crate::wizard::presentation::{
    PhaseColor, format_question_prompt, read_answer, read_yes_no, write_error_line, write_field,
    write_menu_line, write_menu_title, write_note_line, write_ok_line, write_phase_header,
};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, Read, Write};
use std::path::Path;

#[derive(Debug, Clone, Copy)]
pub struct HookTemplateSpec {
    pub key: &'static str,
    pub label: &'static str,
    pub hint: &'static str,
    pub recommended_events: &'static [&'static str],
}

pub const HOOK_TEMPLATES: &[HookTemplateSpec] = &[
    HookTemplateSpec {
        key: "1",
        label: "Context note",
        hint: "injects a fixed note into every session/prompt",
        recommended_events: &["SessionStart", "UserPromptSubmit"],
    },
    HookTemplateSpec {
        key: "2",
        label: "Prompt guard",
        hint: "blocks prompts containing forbidden words",
        recommended_events: &["UserPromptSubmit"],
    },
    HookTemplateSpec {
        key: "3",
        label: "Tool logger",
        hint: "logs every tool call to a file",
        recommended_events: &["PreToolUse"],
    },
    HookTemplateSpec {
        key: "4",
        label: "Git sync check",
        hint: "warns when the project is out of sync with its git remote",
        recommended_events: &["SessionStart", "PreToolUse", "Stop", "SubagentStop"],
    },
    HookTemplateSpec {
        key: "5",
        label: "Empty skeleton",
        hint: "structured custom hook descriptor",
        recommended_events: &["SessionStart", "UserPromptSubmit"],
    },
];

pub fn slugify(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_lowercase());
            prev_dash = false;
        } else if !prev_dash && !out.is_empty() {
            out.push('-');
            prev_dash = true;
        }
    }
    out.trim_matches('-').to_owned()
}

pub fn run_create_custom_hook<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    tool_root: &Path,
) -> Result<Option<String>, &'static str> {
    let mut step = 0usize;
    let mut selected_tmpl: Option<&'static HookTemplateSpec> = None;
    let mut name = String::new();
    let mut slug = String::new();
    let mut note = String::new();

    loop {
        match step {
            0 => {
                write_phase_header("Create a Custom Hook", PhaseColor::Input, '=');
                write_menu_title("Template:");
                for (idx, t) in HOOK_TEMPLATES.iter().enumerate() {
                    write_menu_line(idx + 1, t.label, &format!("({})", t.hint));
                }
                let tmpl_prompt =
                    format_question_prompt("Select template", Some("1-5"), None, false);
                let choice = read_answer(reader, writer, &tmpl_prompt)?;
                if choice == "0" || choice.is_empty() {
                    return Ok(None);
                }
                let Some(tmpl) = HOOK_TEMPLATES.iter().find(|t| t.key == choice) else {
                    write_error_line("Invalid template selection.");
                    continue;
                };
                selected_tmpl = Some(tmpl);
                step = 1;
            }
            1 => {
                let name_prompt = format_question_prompt("Custom hook name", None, None, false);
                let raw = read_answer(reader, writer, &name_prompt)?;
                if raw == "0" {
                    step = 0;
                    continue;
                }
                if raw.is_empty() {
                    write_error_line("Enter a custom hook name or '0' to go back.");
                    continue;
                }
                let candidate = slugify(&raw);
                if candidate.is_empty() || candidate.len() > 80 {
                    write_error_line("Hook name must form an ASCII identifier of 1–80 characters.");
                    continue;
                }
                name = raw;
                slug = candidate;
                let needs_note = selected_tmpl.is_some_and(|t| t.key == "1" || t.key == "2");
                if needs_note {
                    step = 2;
                } else {
                    note.clear();
                    step = 3;
                }
            }
            2 => {
                let note_prompt = format_question_prompt("Note or pattern text", None, None, false);
                let raw = read_answer(reader, writer, &note_prompt)?;
                if raw == "0" {
                    step = 1;
                    continue;
                }
                if raw.trim().is_empty() {
                    write_error_line("Enter note or pattern text, or '0' to go back.");
                    continue;
                }
                note = raw;
                step = 3;
            }
            _ => {
                let Some(tmpl) = selected_tmpl else {
                    step = 0;
                    continue;
                };
                let custom_dir = tool_root.join("state").join("custom-hooks");
                let manifest_path = custom_dir.join(format!("{slug}.json"));
                let doc = json!({
                    "schema": 1,
                    "name": name,
                    "slug": slug,
                    "template": tmpl.label,
                    "recommendedEvents": tmpl.recommended_events,
                    "note": note,
                });
                match serde_json::to_string_pretty(&doc) {
                    Ok(s) => {
                        let saved = (|| -> Result<(), String> {
                            crate::custom_hooks::CustomHook::parse(&slug, s.as_bytes())?;
                            fs::create_dir_all(&custom_dir).map_err(|e| e.to_string())?;
                            publish_new(&manifest_path, s.as_bytes())?;
                            Ok(())
                        })();
                        if let Err(e) = saved {
                            write_error_line(&format!("Could not save custom hook manifest: {e}"));
                        } else {
                            write_ok_line(&format!(
                                "Saved custom hook descriptor at {}",
                                manifest_path.display()
                            ));
                            return Ok(Some(format!("{}{}", crate::custom_hooks::PREFIX, slug)));
                        }
                    }
                    Err(e) => write_error_line(&format!("Serialization error: {e}")),
                }
                return Ok(None);
            }
        }
    }
}

pub fn ensure_sync_config_seeded(tool_root: &Path, config_path: &Path) {
    if config_path.is_file() {
        return;
    }
    let example = tool_root.join("sync-hooks.example.json");
    let seed = (|| -> Result<(), String> {
        let bytes = read_config_bytes(&example)?;
        parse_config(&bytes)?;
        match publish_new(config_path, &bytes) {
            Ok(()) => Ok(()),
            Err(_) if config_path.is_file() => Ok(()),
            Err(e) => Err(e),
        }
    })();
    if let Err(e) = seed {
        write_note_line(&format!("Could not seed sync configuration: {e}"));
    }
}

fn publish_new(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let parent = path.parent().ok_or("Missing parent directory")?;
    let mut staged = tempfile::NamedTempFile::new_in(parent).map_err(|e| e.to_string())?;
    staged.write_all(bytes).map_err(|e| e.to_string())?;
    staged.as_file().sync_all().map_err(|e| e.to_string())?;
    staged.persist_noclobber(path).map_err(|e| e.to_string())?;
    Ok(())
}

fn read_config_bytes(path: &Path) -> Result<Vec<u8>, String> {
    const LIMIT: u64 = 4 * 1024 * 1024;
    let mut bytes = Vec::new();
    fs::File::open(path)
        .and_then(|f| f.take(LIMIT + 1).read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > LIMIT {
        return Err("Sync configuration exceeds 4 MiB".into());
    }
    Ok(bytes)
}

fn parse_config(bytes: &[u8]) -> Result<Value, String> {
    let doc = serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes))
        .map_err(|e| e.to_string())?;
    let valid = validate_sync_config_value(&doc);
    if !valid.ok {
        return Err(valid.reason);
    }
    Ok(doc)
}

pub(super) fn wizard_fingerprint(profile: &Value) -> String {
    let mut data = profile.clone();
    if let Some(fields) = data.as_object_mut() {
        fields.remove("numeraWizardFingerprint");
    }
    nhm_core::hash::sha256_hex(data.to_string().as_bytes())
}

pub(super) fn wizard_owned(profile: &Value) -> bool {
    profile
        .get("numeraWizardFingerprint")
        .and_then(Value::as_str)
        .is_some_and(|fingerprint| fingerprint == wizard_fingerprint(profile))
}

pub fn show_configured_profiles(config_path: &Path) {
    write_phase_header("Configured Sync Profiles", PhaseColor::Summary, '-');
    if !config_path.is_file() {
        write_note_line(&format!(
            "No config file found at {}",
            config_path.display()
        ));
        return;
    }
    let Ok(raw) = fs::read_to_string(config_path) else {
        write_error_line(&format!("Could not read {}", config_path.display()));
        return;
    };
    let Ok(doc) = serde_json::from_str::<Value>(raw.trim_start_matches('\u{feff}')) else {
        write_error_line("Configuration file is not valid JSON.");
        return;
    };
    let profiles = doc
        .get("profiles")
        .and_then(Value::as_array)
        .map(|a| a.as_slice())
        .unwrap_or(&[]);
    if profiles.is_empty() {
        write_note_line("No sync profiles configured.");
        return;
    }
    for (idx, p) in profiles.iter().enumerate() {
        let id = p.get("id").and_then(Value::as_str).unwrap_or("(no-id)");
        let name = p.get("name").and_then(Value::as_str).unwrap_or("(unnamed)");
        let routes = p
            .get("routes")
            .and_then(Value::as_array)
            .map(|r| r.len())
            .unwrap_or(0);
        write_field(
            &format!("[{}] {id}", idx + 1),
            &format!("{name} ({routes} route(s))"),
        );
    }
}

pub fn run_reset_sync_groups<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    config_path: &Path,
) -> Result<(), &'static str> {
    write_phase_header("Reset Sync Groups", PhaseColor::Confirm, '-');
    if !config_path.is_file() {
        write_note_line("No sync-hooks.json exists to reset.");
        return Ok(());
    }
    let original = match read_config_bytes(config_path) {
        Ok(bytes) => bytes,
        Err(e) => {
            write_error_line(&e);
            return Ok(());
        }
    };
    let mut doc = match parse_config(&original) {
        Ok(doc) => doc,
        Err(e) => {
            write_error_line(&e);
            return Ok(());
        }
    };
    let Some(profiles) = doc.get_mut("profiles").and_then(Value::as_array_mut) else {
        return Ok(());
    };
    for profile in profiles.iter().filter(|p| wizard_owned(p)) {
        write_field("Remove profile", profile["id"].as_str().unwrap_or_default());
    }
    let count = profiles.len();
    profiles.retain(|p| !wizard_owned(p));
    if profiles.len() == count {
        write_note_line("No verified wizard-created profiles found.");
        return Ok(());
    }
    if !read_yes_no(
        reader,
        writer,
        "Clear wizard-created sync profiles from sync-hooks.json?",
        false,
    )? {
        write_note_line("Reset canceled.");
        return Ok(());
    }
    let result = (|| -> Result<(), String> {
        let lock = nhm_core::json_io::acquire_file_lock(config_path, 5000)?;
        if read_config_bytes(config_path)? != original {
            return Err("Configuration changed during confirmation; retry".into());
        }
        let backup = config_path.with_file_name(format!(
            "{}.backup-{}-{}",
            config_path
                .file_name()
                .ok_or("Missing config filename")?
                .to_string_lossy(),
            nhm_core::clock::Utc::now().format("%Y%m%d-%H%M%S%.9f"),
            std::process::id()
        ));
        publish_new(&backup, &original)?;
        if read_config_bytes(&backup)? != original {
            return Err("Backup verification failed".into());
        }
        let validated = validate_sync_config_value(&doc);
        if !validated.ok {
            return Err(validated.reason);
        }
        lock.write_json_atomic(doc)?;
        Ok(())
    })();
    match result {
        Ok(()) => write_ok_line("Verified wizard-created sync groups cleared."),
        Err(e) => write_error_line(&format!("Failed writing {}: {e}", config_path.display())),
    }
    Ok(())
}

pub fn run_validate_config_flow(config_path: &Path) {
    write_phase_header("Validate Configuration", PhaseColor::Summary, '-');
    match validate_sync_config_file(config_path) {
        Ok(msg) => write_ok_line(&msg),
        Err(err) => write_error_line(&err),
    }
}

pub(super) fn show_reset_preview(config_path: &Path) {
    match read_config_bytes(config_path).and_then(|bytes| parse_config(&bytes)) {
        Ok(doc) => {
            let mut count = 0;
            if let Some(profiles) = doc["profiles"].as_array() {
                for profile in profiles.iter().filter(|p| wizard_owned(p)) {
                    write_field(
                        "Would remove profile",
                        profile["id"].as_str().unwrap_or_default(),
                    );
                    count += 1;
                }
            }
            write_note_line(&format!(
                "Dry run: {count} verified wizard-created profile(s)."
            ));
        }
        Err(e) => write_note_line(&format!("Dry run: sync configuration unavailable ({e}).")),
    }
}

/// Prompts for project roots (at least `min_count`, default 1) and returns canonical paths.
pub fn prompt_project_roots<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    min_count: usize,
) -> Result<Option<Vec<String>>, &'static str> {
    prompt_project_roots_from(reader, writer, min_count, &[])
}

pub(super) fn prompt_project_roots_from<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    min_count: usize,
    initial: &[String],
) -> Result<Option<Vec<String>>, &'static str> {
    write_phase_header("Add Target Projects", PhaseColor::Input, '-');
    write_note_line(&format!(
        "Enter project directory path(s), one per line (at least {min_count}). Type 'done' when finished or '0' to go back."
    ));
    let mut roots = initial.to_vec();
    for root in &roots {
        write_ok_line(&format!("+ {root}"));
    }
    loop {
        let prompt = format_question_prompt(
            &format!("Project #{} path", roots.len() + 1),
            Some("done/undo"),
            None,
            false,
        );
        let ans = read_answer(reader, writer, &prompt)?;
        if ans == "0" {
            return Ok(None);
        }
        if ans.eq_ignore_ascii_case("undo") {
            if let Some(popped) = roots.pop() {
                write_note_line(&format!("Removed {popped}"));
            } else {
                write_note_line("Nothing to undo.");
            }
            continue;
        }
        if ans.eq_ignore_ascii_case("done") {
            if roots.len() < min_count {
                write_error_line(&format!("At least {min_count} project root(s) required."));
                continue;
            }
            return Ok(Some(roots));
        }
        if ans.is_empty() {
            write_error_line("Enter a directory path, or 'done' to continue.");
            continue;
        }
        let cleaned = ans.trim().trim_matches('"').trim_matches('\'').trim();
        let expanded = Path::new(cleaned);
        if !expanded.is_dir() {
            write_error_line(&format!("Directory does not exist: {ans}"));
            continue;
        }
        let real = trim_trailing_dir_sep(&resolve_real_directory_path(cleaned));
        if roots.iter().any(|r| r.eq_ignore_ascii_case(&real)) {
            write_note_line("Project already added.");
            continue;
        }
        write_ok_line(&format!("+ {real}"));
        roots.push(real);
    }
}

#[cfg(test)]
mod ownership_tests {
    use super::*;

    #[test]
    fn reset_preserves_manual_edited_and_unmarked_profiles() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = dir.path().join("sync-hooks.json");
        let mut owned = json!({"id":"owned", "name":"Managed", "routes":[]});
        owned["numeraWizardFingerprint"] = json!(wizard_fingerprint(&owned));
        let mut edited = owned.clone();
        edited["id"] = json!("edited");
        let manual = json!({"id":"sync-group-manual", "name":"Manual", "routes":[]});
        let doc = json!({"profiles":[manual,owned,edited], "metadata":{"retain":true}});
        let original = doc.to_string();
        fs::write(&cfg, &original).unwrap();
        run_reset_sync_groups(&mut std::io::Cursor::new("n\n"), &mut Vec::new(), &cfg).unwrap();
        assert_eq!(fs::read_to_string(&cfg).unwrap(), original);
        run_reset_sync_groups(&mut std::io::Cursor::new("y\n"), &mut Vec::new(), &cfg).unwrap();
        let actual: Value = serde_json::from_slice(&fs::read(&cfg).unwrap()).unwrap();
        assert_eq!(
            actual,
            json!({"profiles":[manual,edited], "metadata":{"retain":true}})
        );
        let backup = fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .find(|entry| entry.file_name().to_string_lossy().contains("backup-"))
            .unwrap();
        assert_eq!(fs::read_to_string(backup.path()).unwrap(), original);
    }
}
