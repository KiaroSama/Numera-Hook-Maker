//! Interactive relocated-project detection and multi-select repair (`relocate` flow).

use crate::relocate::{
    get_relocation_candidates, invoke_project_relocation, parse_relocation_selection,
};
use crate::wizard::flows::StepOutcome;
use crate::wizard::presentation::{
    PhaseColor, format_question_prompt, read_answer, write_error_line, write_field,
    write_menu_line, write_note_line, write_ok_line, write_phase_header,
};
use std::io::{BufRead, Write};
use std::path::Path;

/// Runs the multi-select relocated-project repair flow (`2,4`, `3-6`, Enter=`All`, `0`=back one step).
pub fn run_fix_relocated_projects<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    tool_root: &Path,
    config_path: &Path,
) -> Result<StepOutcome, &'static str> {
    write_phase_header("Fix Relocated Projects", PhaseColor::Input, '=');
    let candidates = get_relocation_candidates(tool_root, config_path);
    if candidates.is_empty() {
        write_note_line("No missing or relocated tracked project roots were found.");
        return Ok(StepOutcome::Done);
    }

    let mut selected_indices: Vec<usize> = Vec::new();
    let mut targets: Vec<Option<String>> = Vec::new();
    let mut pos: Option<usize> = None;

    loop {
        if let Some(cursor) = pos {
            let idx = selected_indices[cursor];
            let cand = &candidates[idx - 1];
            write_note_line(&format!(
                "Relocating [{}]: {} ({} record(s))",
                idx,
                cand.old_root,
                cand.records.len()
            ));
            let new_root = loop {
                let prompt = format_question_prompt(
                    &format!("New path for '{}'", cand.old_root),
                    Some("skip"),
                    None,
                    false,
                );
                let input = read_answer(reader, writer, &prompt)?;
                if input == "0" {
                    break Err(());
                }
                if input.eq_ignore_ascii_case("skip") || input.is_empty() {
                    break Ok(None);
                }
                if !Path::new(&input).is_dir() {
                    write_error_line(&format!("Directory does not exist: {input}"));
                    continue;
                }
                break Ok(Some(input));
            };
            match new_root {
                Err(()) => {
                    if cursor == 0 {
                        pos = None;
                    } else {
                        pos = Some(cursor - 1);
                    }
                }
                Ok(target) => {
                    targets[cursor] = target;
                    if cursor + 1 < selected_indices.len() {
                        pos = Some(cursor + 1);
                    } else {
                        break;
                    }
                }
            }
        } else {
            for (idx, c) in candidates.iter().enumerate() {
                write_menu_line(
                    idx + 1,
                    &c.old_root,
                    &format!("({} hook record(s))", c.records.len()),
                );
            }
            let prompt = format_question_prompt(
                "Select project(s)",
                Some("e.g. 2,4 or 3-6"),
                Some("All"),
                false,
            );
            let raw = read_answer(reader, writer, &prompt)?;
            match parse_relocation_selection(&raw, candidates.len()) {
                Ok(sel) if sel.is_cancel() => {
                    write_note_line("Returning to previous menu.");
                    return Ok(StepOutcome::Back);
                }
                Ok(sel) => {
                    selected_indices = sel.indices().to_vec();
                    targets = vec![None; selected_indices.len()];
                    pos = Some(0);
                }
                Err(e) => write_error_line(&e),
            }
        }
    }

    let mut total_reinstalled = 0usize;
    let mut total_failed = 0usize;
    let mut processed = 0usize;

    for (idx, target_opt) in selected_indices.into_iter().zip(targets) {
        let cand = &candidates[idx - 1];
        let Some(target) = target_opt else {
            write_note_line(&format!("Skipped {}", cand.old_root));
            continue;
        };

        let out = invoke_project_relocation(
            &cand.old_root,
            &target,
            &cand.records,
            tool_root,
            config_path,
            false,
        );
        processed += 1;
        total_reinstalled += out.installed;
        total_failed += out.install_failed;
        write_ok_line(&format!(
            "Relocated -> {} (reinstalled={}, failed={}, syncRootsUpdated={})",
            out.new_root, out.installed, out.install_failed, out.config_change.roots
        ));
        for fail in &out.failures {
            write_error_line(&format!("  {fail}"));
        }
    }

    write_phase_header("Relocation Summary", PhaseColor::Done, '-');
    write_field("Projects processed", &processed.to_string());
    write_field("Hooks reinstalled", &total_reinstalled.to_string());
    write_field("Failures", &total_failed.to_string());
    Ok(StepOutcome::Done)
}
