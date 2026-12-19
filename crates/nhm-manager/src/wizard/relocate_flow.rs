//! Interactive relocated-project detection and multi-select repair (`relocate` flow).

use crate::path_canonical::trim_trailing_dir_sep;
use crate::registry::storage::read_install_registry;
use crate::relocate::{
    get_relocation_candidates, guess_relocated_project_roots, invoke_project_relocation,
    parse_relocation_selection,
};
use crate::wizard::flows::StepOutcome;
use crate::wizard::presentation::{
    PhaseColor, format_question_prompt, read_answer, write_error_line, write_field,
    write_menu_line, write_note_line, write_ok_line, write_phase_header,
};
use rayon::prelude::*;
use std::collections::HashSet;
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

    let registered_existing: HashSet<String> = read_install_registry(tool_root)
        .installs
        .into_iter()
        .filter_map(|r| r.into_managed())
        .filter(|m| m.scope == "project" && Path::new(&m.target_project_root).is_dir())
        .map(|m| trim_trailing_dir_sep(&m.target_project_root).to_ascii_lowercase())
        .collect();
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
            let guesses = guess_relocated_project_roots(cand, &registered_existing);
            if guesses.len() == 1 {
                write_note_line(&format!(
                    "  Suggested new path: {} ({})",
                    guesses[0].path, guesses[0].reason
                ));
            } else if guesses.len() > 1 {
                write_note_line("  Suggested new paths:");
                for (gi, g) in guesses.iter().enumerate() {
                    write_menu_line(gi + 1, &g.path, &format!("({})", g.reason));
                }
            }
            let new_root = loop {
                let (hint, default_opt) = if guesses.len() == 1 {
                    (
                        Some("Enter=accept, 'skip' to skip"),
                        Some(guesses[0].path.as_str()),
                    )
                } else if guesses.len() > 1 {
                    (Some("number, path, or 'skip'"), Some("1"))
                } else {
                    (Some("skip"), None)
                };
                let prompt = format_question_prompt(
                    &format!("New path for '{}'", cand.old_root),
                    hint,
                    default_opt,
                    false,
                );
                let input = read_answer(reader, writer, &prompt)?;
                if input == "0" {
                    break Err(());
                }
                if input.eq_ignore_ascii_case("skip") {
                    break Ok(None);
                }
                if input.is_empty() {
                    if let Some(first) = guesses.first() {
                        break Ok(Some(first.path.clone()));
                    }
                    break Ok(None);
                }
                if guesses.len() > 1
                    && let Ok(pick) = input.parse::<usize>()
                    && (1..=guesses.len()).contains(&pick)
                {
                    break Ok(Some(guesses[pick - 1].path.clone()));
                }
                let cleaned = input.trim().trim_matches('"').trim_matches('\'').trim();
                if !Path::new(cleaned).is_dir() {
                    write_error_line(&format!("Directory does not exist: {input}"));
                    continue;
                }
                break Ok(Some(cleaned.to_owned()));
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
    let mut jobs = Vec::new();
    for (idx, target_opt) in selected_indices.into_iter().zip(targets) {
        let cand = &candidates[idx - 1];
        let Some(target) = target_opt else {
            write_note_line(&format!("Skipped {}", cand.old_root));
            continue;
        };
        jobs.push((cand, target));
    }

    // Run independent project hook relocations in parallel; avoid concurrent writes to sync-hooks.json.
    let outcomes = if jobs.len() > 1 {
        let empty_cfg = Path::new("");
        let mut results: Vec<_> = jobs
            .par_iter()
            .map(|(cand, target)| {
                let mut out = invoke_project_relocation(
                    &cand.old_root,
                    target,
                    &cand.records,
                    tool_root,
                    empty_cfg,
                    false,
                );
                if cand.records.is_empty() || out.installed > 0 {
                    // Sync-config updates run serially right below.
                    out.config_change = Default::default();
                }
                out
            })
            .collect();
        for ((cand, target), out) in jobs.iter().zip(results.iter_mut()) {
            if cand.records.is_empty() || out.installed > 0 {
                match crate::relocate::update_sync_config_root(
                    config_path,
                    &cand.old_root,
                    target,
                    false,
                ) {
                    Ok(c) => out.config_change = c,
                    Err(e) => out.failures.push(e),
                }
            }
        }
        results
    } else {
        jobs.iter()
            .map(|(cand, target)| {
                invoke_project_relocation(
                    &cand.old_root,
                    target,
                    &cand.records,
                    tool_root,
                    config_path,
                    false,
                )
            })
            .collect()
    };

    for out in outcomes {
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
