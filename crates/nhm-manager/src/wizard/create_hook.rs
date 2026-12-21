//! Guided custom-hook descriptor creation and sync-group profile management.

use crate::ci_tools::validate_sync_config_file;
use crate::path_canonical::{resolve_real_directory_path, trim_trailing_dir_sep};
use crate::wizard::presentation::{
    PhaseColor, format_question_prompt, read_answer, read_yes_no, write_error_line, write_field,
    write_menu_line, write_menu_title, write_note_line, write_ok_line, write_phase_header,
};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, Write};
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
                if let Err(e) = fs::create_dir_all(&custom_dir) {
                    write_error_line(&format!("Failed creating custom-hooks dir: {e}"));
                    return Ok(None);
                }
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
                        if let Err(e) = fs::OpenOptions::new()
                            .create_new(true)
                            .write(true)
                            .open(&manifest_path)
                            .and_then(|mut f| f.write_all(s.as_bytes()))
                        {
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
    if example.is_file() {
        let _ = fs::copy(example, config_path);
    }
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
    if !read_yes_no(
        reader,
        writer,
        "Clear wizard-created sync profiles from sync-hooks.json?",
        false,
    )? {
        write_note_line("Reset canceled.");
        return Ok(());
    }
    let reset_doc = json!({ "profiles": [] });
    let text = serde_json::to_string_pretty(&reset_doc).unwrap_or_else(|_| "{}".to_owned());
    match fs::write(config_path, text) {
        Ok(()) => write_ok_line("Sync groups cleared."),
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
