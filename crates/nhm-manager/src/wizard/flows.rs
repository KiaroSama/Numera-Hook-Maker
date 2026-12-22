//! Wizard main subflows: install, create, config install, status scan, relocate, and fleet update.

mod setup;

use self::setup::{
    InstallPreferences, install_selected_hooks, run_install_from_config, run_sync_group_install,
};
use crate::catalog::{HOOK_CATALOG, HookCatalogEntry};
use crate::fleet::run_fleet_update;
use crate::registry::model::RegistryRecord;
use crate::registry::storage::read_install_registry;
use crate::results::OverallResult;
use crate::status::{HookStatusScanRequest, run_hook_status_scan};
use crate::uninstaller::discovered::uninstall_discovered_record;
use crate::uninstaller::uninstall::{RemovalMode, UninstallRequest, uninstall_with_options};
use crate::wizard::create_hook::{run_create_custom_hook, run_reset_sync_groups};
use crate::wizard::presentation::{
    PhaseColor, TagHue, format_question_prompt, read_answer, read_yes_no_back, write_error_line,
    write_field, write_hook_menu_line, write_menu_line, write_menu_title, write_note_line,
    write_ok_line, write_phase_header, write_tagged_menu_line,
};
use crate::wizard::relocate_flow::run_fix_relocated_projects;
use nhm_core::selection::parse_menu_selection;
use std::io::{BufRead, Write};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StepOutcome {
    Back,
    Done,
}

fn shipped_non_sync_hooks() -> Vec<&'static HookCatalogEntry> {
    let mut entries: Vec<&'static HookCatalogEntry> =
        HOOK_CATALOG.iter().filter(|e| !e.is_sync_engine).collect();
    entries.sort_by_key(|e| e.order);
    entries
}

pub fn run_custom_hook_menu<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    tool_root: &Path,
    config_path: &Path,
    no_install: bool,
    backup_stamp: &str,
) -> Result<StepOutcome, &'static str> {
    let shipped_count = shipped_non_sync_hooks().len();
    let update_index = shipped_count + 3;

    loop {
        write_phase_header("Create or Install a Hook", PhaseColor::Input, '=');
        write_menu_title("Options:");
        write_menu_line(
            1,
            "Install an existing hook",
            "(sync group + hooks\\ - interactive)",
        );
        write_menu_line(2, "Create a new hook", "(guided templates)");
        write_menu_line(
            3,
            "Install from config",
            "(reads the hook's .env - no questions)",
        );
        write_menu_line(
            4,
            "Update installed hooks",
            &format!("(same as item {update_index} in the hook list)"),
        );

        let choice = loop {
            let prompt = format_question_prompt("Select an option", Some("1-4"), Some("1"), false);
            let ans = read_answer(reader, writer, &prompt)?;
            if matches!(ans.as_str(), "" | "0" | "1" | "2" | "3" | "4") {
                break ans;
            }
            write_error_line("Enter 1, 2, 3, 4 or 0.");
        };

        match choice.as_str() {
            "" | "1" => {
                if run_install_existing_hook(
                    reader,
                    writer,
                    tool_root,
                    config_path,
                    no_install,
                    backup_stamp,
                )? == StepOutcome::Done
                {
                    return Ok(StepOutcome::Done);
                }
            }
            "2" => {
                if no_install {
                    write_note_line("Dry run: custom hook creation would write a descriptor.");
                    return Ok(StepOutcome::Done);
                }
                let Some(name) = run_create_custom_hook(reader, writer, tool_root)? else {
                    continue;
                };
                match read_yes_no_back(reader, writer, "Install it into projects now?", true)? {
                    None => continue,
                    Some(false) => return Ok(StepOutcome::Done),
                    Some(true) => {}
                }
                if install_selected_hooks(
                    reader,
                    writer,
                    tool_root,
                    config_path,
                    &[name],
                    InstallPreferences {
                        no_install: false,
                        choose_events: false,
                        shared: None,
                    },
                    backup_stamp,
                )? == StepOutcome::Done
                {
                    return Ok(StepOutcome::Done);
                }
            }
            "3" => {
                if run_install_from_config(
                    reader,
                    writer,
                    tool_root,
                    config_path,
                    no_install,
                    backup_stamp,
                )? == StepOutcome::Done
                {
                    return Ok(StepOutcome::Done);
                }
            }
            "4" => {
                if no_install {
                    write_note_line("Dry run: fleet update requires an installation session.");
                } else {
                    run_update_fleet_flow(tool_root, config_path);
                }
                return Ok(StepOutcome::Done);
            }
            "0" => return Ok(StepOutcome::Back),
            _ => unreachable!(),
        }
    }
}

fn run_install_existing_hook<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    tool_root: &Path,
    config_path: &Path,
    no_install: bool,
    backup_stamp: &str,
) -> Result<StepOutcome, &'static str> {
    let hooks = shipped_non_sync_hooks();
    let update_index = hooks.len() + 3;
    let status_index = update_index + 1;
    let uninstall_index = status_index + 1;
    let reset_index = uninstall_index + 1;
    let relocate_index = reset_index + 1;
    let (custom, diagnostics) = crate::custom_hooks::discover_names(tool_root);
    for diagnostic in diagnostics {
        write_note_line(&diagnostic);
    }
    let max_index = relocate_index + custom.len();
    let hook_end = hooks.len() + 2;

    loop {
        write_phase_header("Available Hooks", PhaseColor::Input, '-');
        write_menu_title("Available hooks (hooks\\):");
        write_tagged_menu_line(
            1,
            "Select all hooks",
            "[all]",
            TagHue::Orchid,
            &format!("run the sync group (2) and install every hook below (3-{hook_end})"),
            "",
        );
        write_tagged_menu_line(
            2,
            "Create or update a sync group",
            "[pre-task]",
            TagHue::Mint,
            "sync .ai knowledge across projects",
            "",
        );
        for (i, h) in hooks.iter().enumerate() {
            write_hook_menu_line(i + 3, h, "");
        }
        write_tagged_menu_line(
            update_index,
            "Update installed hooks",
            "[manage]",
            TagHue::Teal,
            "refresh installed hooks from current source",
            "",
        );
        write_tagged_menu_line(
            status_index,
            "Get hook status",
            "[manage]",
            TagHue::Teal,
            "scan a path for installed hooks and track results",
            "",
        );
        write_tagged_menu_line(
            uninstall_index,
            "Uninstall installed hooks",
            "[manage]",
            TagHue::Teal,
            "remove installed hooks (keeps sources)",
            "",
        );
        write_tagged_menu_line(
            reset_index,
            "Reset sync groups",
            "[manage]",
            TagHue::Teal,
            "clear sync groups from config (files untouched)",
            "",
        );
        write_tagged_menu_line(
            relocate_index,
            "Fix a renamed or moved project",
            "[manage]",
            TagHue::Teal,
            "repoint hooks for a moved folder",
            "",
        );
        for (i, name) in custom.iter().enumerate() {
            write_menu_line(relocate_index + 1 + i, name, "(custom template)");
        }
        write_note_line(&format!(
            "  Tip: use lists and ranges, e.g. 3-8 (1 alone runs everything: the sync group AND every hook). Hooks are 3-{hook_end}; {update_index}/{status_index}/{uninstall_index}/{reset_index}/{relocate_index} are management actions - pick one on its own."
        ));

        let prompt = format_question_prompt(
            "Select a hook",
            Some("number, list, or range"),
            Some("2"),
            false,
        );
        let raw = read_answer(reader, writer, &prompt)?;
        if raw == "0" {
            return Ok(StepOutcome::Back);
        }
        let effective = if raw.is_empty() { "2" } else { raw.as_str() };
        let parsed = match parse_menu_selection(effective, max_index) {
            Ok(sel) if sel.is_cancel() => return Ok(StepOutcome::Back),
            Ok(sel) => sel.indices().to_vec(),
            Err(e) => {
                write_error_line(&e);
                continue;
            }
        };

        let mgmt_hits: Vec<usize> = parsed
            .iter()
            .copied()
            .filter(|&n| (update_index..=relocate_index).contains(&n))
            .collect();
        if !mgmt_hits.is_empty() {
            if parsed.len() != 1 {
                write_error_line(&format!(
                    "Select {update_index} (update), {status_index} (status), {uninstall_index} (uninstall), {reset_index} (reset sync groups) or {relocate_index} (fix a renamed project) on its own - it cannot be combined with hook selections or with each other."
                ));
                continue;
            }
            if no_install && parsed[0] != status_index {
                if parsed[0] == reset_index {
                    super::create_hook::show_reset_preview(config_path);
                } else {
                    write_note_line(
                        "Dry run: management action would change or persist configuration.",
                    );
                }
                return Ok(StepOutcome::Done);
            }
            let outcome = match parsed[0] {
                x if x == update_index => {
                    run_update_fleet_flow(tool_root, config_path);
                    StepOutcome::Done
                }
                x if x == status_index => {
                    run_status_scan_flow(reader, writer, tool_root, no_install)?
                }
                x if x == uninstall_index => {
                    run_uninstall_flow(reader, writer, tool_root, backup_stamp)?
                }
                x if x == reset_index => {
                    run_reset_sync_groups(reader, writer, config_path)?;
                    StepOutcome::Done
                }
                _ => run_fix_relocated_projects(reader, writer, tool_root, config_path)?,
            };
            if outcome == StepOutcome::Done {
                return Ok(StepOutcome::Done);
            }
            continue;
        }

        let run_sync_group = parsed.contains(&1) || parsed.contains(&2);
        let selected_hooks: Vec<String> = if parsed.contains(&1) {
            hooks
                .iter()
                .map(|h| h.internal_name.to_owned())
                .chain(custom.iter().cloned())
                .collect()
        } else {
            parsed
                .iter()
                .copied()
                .filter_map(|n| {
                    if (3..=hook_end).contains(&n) {
                        Some(hooks[n - 3].internal_name.to_owned())
                    } else if n > relocate_index {
                        custom.get(n - relocate_index - 1).cloned()
                    } else {
                        None
                    }
                })
                .collect()
        };

        let shared = if run_sync_group {
            let Some(shared) = run_sync_group_install(
                reader,
                writer,
                tool_root,
                config_path,
                no_install,
                backup_stamp,
            )?
            else {
                continue;
            };
            Some(shared)
        } else {
            None
        };
        if !selected_hooks.is_empty()
            && install_selected_hooks(
                reader,
                writer,
                tool_root,
                config_path,
                &selected_hooks,
                InstallPreferences {
                    no_install,
                    choose_events: true,
                    shared: shared.as_ref(),
                },
                backup_stamp,
            )? == StepOutcome::Back
        {
            continue;
        }
        return Ok(StepOutcome::Done);
    }
}

/// Parses the 1-5 target client menu selection supporting single numbers, comma lists (`2,4`),
/// ranges (`2-5`), mixed expressions (`2,4-5`), `1`/`All`/Enter (all 4 clients), and `0` (back).
pub fn parse_client_menu_selection(raw: &str) -> Result<Option<Vec<String>>, String> {
    let trimmed = raw.trim();
    let effective = if trimmed.is_empty() { "1" } else { trimmed };
    let sel = parse_menu_selection(effective, 5)?;
    if sel.is_cancel() {
        return Ok(None);
    }
    let indices = sel.indices();
    if indices.contains(&1) {
        return Ok(Some(vec![
            "claude".to_owned(),
            "codex".to_owned(),
            "antigravity".to_owned(),
            "opencode".to_owned(),
        ]));
    }
    let mut out = Vec::new();
    for &idx in indices {
        let cid = match idx {
            2 => "claude",
            3 => "codex",
            4 => "antigravity",
            5 => "opencode",
            _ => continue,
        };
        if !out.iter().any(|existing: &String| existing == cid) {
            out.push(cid.to_owned());
        }
    }
    if out.is_empty() {
        return Err(
            "Select at least one client (1-5, e.g. 2,4 or 2-5, Enter=All, 0=back).".to_owned(),
        );
    }
    Ok(Some(out))
}

fn prompt_clients_from<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    previous: &[String],
) -> Result<Option<Vec<String>>, &'static str> {
    write_menu_title("Target AI clients:");
    write_menu_line(
        1,
        "All",
        "(Claude + Codex + Antigravity + OpenCode - default)",
    );
    write_menu_line(2, "Claude", "");
    write_menu_line(3, "Codex", "");
    write_menu_line(4, "Antigravity", "");
    write_menu_line(5, "OpenCode", "");
    if !previous.is_empty() {
        write_field("Current clients", &previous.join(", "));
    }
    loop {
        let prompt = format_question_prompt(
            "Select client(s)",
            Some("number, list, or range, e.g. 2,4 or 2-5"),
            Some(if previous.is_empty() { "1" } else { "previous" }),
            false,
        );
        let raw = read_answer(reader, writer, &prompt)?;
        if raw.is_empty() && !previous.is_empty() {
            return Ok(Some(previous.to_vec()));
        }
        match parse_client_menu_selection(&raw) {
            Ok(clients) => return Ok(clients),
            Err(e) => write_error_line(&e),
        }
    }
}

pub fn run_update_fleet_flow(tool_root: &Path, config_path: &Path) {
    write_phase_header(
        "Update Previously Installed Hooks",
        PhaseColor::Process,
        '=',
    );
    let summary = run_fleet_update(tool_root, Some(config_path));
    write_phase_header("Update Summary", PhaseColor::Done, '-');
    write_field("Total records", &summary.total_managed.to_string());
    write_field("Refreshed", &summary.updated.to_string());
    write_field("Current", &summary.current.to_string());
    write_field("Unreachable", &summary.unreachable.to_string());
    write_field("Failed", &summary.failed.to_string());
    write_field("Bridges synced", &summary.bridges_synced.to_string());
    write_field("Legacy runtime files", "Preserved");
    if !summary.errors.is_empty() {
        for err in summary.errors.iter().take(10) {
            write_error_line(err);
        }
    } else {
        write_ok_line("Fleet update finished.");
    }
}

fn run_status_scan_flow<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    tool_root: &Path,
    no_install: bool,
) -> Result<StepOutcome, &'static str> {
    let mut step = 0usize;
    let mut root_input = String::new();
    let include_global = loop {
        match step {
            0 => {
                write_phase_header("Scan for Installed Hooks", PhaseColor::Input, '-');
                let prompt = format_question_prompt("Folder to scan", None, None, false);
                let raw = read_answer(reader, writer, &prompt)?;
                if raw == "0" || raw.is_empty() {
                    return Ok(StepOutcome::Back);
                }
                root_input = raw;
                step = 1;
            }
            _ => {
                let prompt = format_question_prompt(
                    "Include global user settings?",
                    Some("y/n"),
                    Some("n"),
                    false,
                );
                let raw = read_answer(reader, writer, &prompt)?;
                match raw.trim().to_ascii_lowercase().as_str() {
                    "0" => {
                        step = 0;
                    }
                    "" | "n" | "no" => break false,
                    "y" | "yes" => break true,
                    _ => write_error_line("Answer y, n, or 0 to go back."),
                }
            }
        }
    };
    match run_hook_status_scan(&HookStatusScanRequest {
        scan_root: Path::new(&root_input).to_path_buf(),
        include_global,
        tool_root: tool_root.to_path_buf(),
        result_path: None,
        no_persist: no_install,
        max_depth: 0,
    }) {
        Ok(res) => write_ok_line(&res.summary_line),
        Err(e) => write_error_line(&e),
    }
    Ok(StepOutcome::Done)
}

// Apply the same physical resolution to both paths, including Windows 8.3 names.
fn removal_project_key(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let physical = crate::path_canonical::canonical_physical_dir(path);
    if cfg!(windows) {
        physical.to_ascii_lowercase()
    } else {
        physical
    }
}

pub fn run_uninstall_flow<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    tool_root: &Path,
    backup_stamp: &str,
) -> Result<StepOutcome, &'static str> {
    let mut step = 0usize;
    let mut matching_ids = Vec::new();
    let mut groups = std::collections::BTreeMap::<String, Vec<usize>>::new();
    let selected: Vec<usize> = loop {
        match step {
            0 => {
                write_phase_header("Remove Hooks from a Project", PhaseColor::Input, '=');
                let prompt = format_question_prompt(
                    "Project root path",
                    Some("Enter=list all"),
                    None,
                    false,
                );
                let project_input_raw = read_answer(reader, writer, &prompt)?;
                if project_input_raw == "0" {
                    return Ok(StepOutcome::Back);
                }
                let project_input = project_input_raw
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'')
                    .trim()
                    .to_owned();
                let reg = read_install_registry(tool_root);
                let filter_canon = removal_project_key(&project_input);

                matching_ids.clear();
                groups.clear();
                for rec in &reg.installs {
                    let proj = match rec {
                        RegistryRecord::Managed(m) => &m.target_project_root,
                        RegistryRecord::Discovered(d) => &d.target_project_root,
                    };
                    if !filter_canon.is_empty()
                        && !Path::new(&removal_project_key(proj)).starts_with(&filter_canon)
                    {
                        continue;
                    }
                    let (name, scope, details, mode) = match rec {
                        RegistryRecord::Managed(m) => {
                            let mode = if m.scope == "project"
                                && crate::catalog::find_catalog_entry(&m.friendly_name).is_some()
                                && (m.hook_type != "Engine" || !m.profile.is_empty())
                            {
                                RemovalMode::Complete
                            } else {
                                RemovalMode::Ordinary
                            };
                            let details = format!(
                                "{} {} {mode:?}",
                                m.profile,
                                m.installed_client_names().join(",")
                            );
                            (&m.friendly_name, &m.scope, details, mode)
                        }
                        RegistryRecord::Discovered(d) => (
                            &d.friendly_name,
                            &d.scope,
                            format!("discovered {}", d.removal_policy),
                            RemovalMode::Ordinary,
                        ),
                    };
                    let project = if scope == "global" { "global" } else { proj };
                    groups
                        .entry(project.to_owned())
                        .or_default()
                        .push(matching_ids.len() + 1);
                    matching_ids.push((
                        rec.id().to_owned(),
                        format!("{name} [{project}] {details}"),
                        rec.as_discovered().is_some(),
                        mode,
                    ));
                }

                if matching_ids.is_empty() {
                    write_note_line("No matching installed hooks found.");
                    return Ok(StepOutcome::Done);
                }
                step = 1;
            }
            _ => {
                for (idx, (_, label, _, _)) in matching_ids.iter().enumerate() {
                    write_menu_line(idx + 1, label, "");
                }
                for (idx, project) in groups.keys().enumerate() {
                    write_menu_line(
                        matching_ids.len() + idx + 1,
                        &format!("Remove all hooks from {project}"),
                        "",
                    );
                }
                let prompt = format_question_prompt(
                    "Select hook(s) to remove",
                    Some("e.g. 1,3 or 1-4"),
                    Some("All"),
                    false,
                );
                let raw = read_answer(reader, writer, &prompt)?;
                match parse_menu_selection(&raw, matching_ids.len() + groups.len()) {
                    Ok(sel) if sel.is_cancel() => step = 0,
                    Ok(sel) => {
                        let mut ids = std::collections::BTreeSet::new();
                        for &idx in sel.indices() {
                            if idx <= matching_ids.len() {
                                ids.insert(idx);
                            } else if let Some(group) =
                                groups.values().nth(idx - matching_ids.len() - 1)
                            {
                                ids.extend(group);
                            }
                        }
                        let selected: Vec<_> = ids.into_iter().collect();
                        let question = format!("Remove {} selected hook(s)?", selected.len());
                        match read_yes_no_back(reader, writer, &question, false)? {
                            None => continue,
                            Some(false) => return Ok(StepOutcome::Done),
                            Some(true) => break selected,
                        }
                    }
                    Err(e) => write_error_line(&e),
                }
            }
        }
    };

    for idx in selected {
        let (id, label, is_disc, mode) = &matching_ids[idx - 1];
        if *is_disc {
            match uninstall_discovered_record(tool_root, id) {
                Ok(()) => write_ok_line(&format!("Removed discovered {label}")),
                Err(e) => write_error_line(&format!("Failed removing {label}: {e}")),
            }
        } else {
            let r = uninstall_with_options(
                &UninstallRequest {
                    tool_root: tool_root.to_path_buf(),
                    record_id: id.clone(),
                    clients: Vec::new(),
                    retire_sync_routes: true,
                    result_path: None,
                    batch_backup_stamp: backup_stamp.to_owned(),
                    skip_registry_write: false,
                },
                *mode,
                false,
            );
            if r.overall == OverallResult::Ok {
                write_ok_line(&format!("Removed {label}"));
            } else {
                write_error_line(&format!(
                    "Failed removing {label}: {}",
                    r.error.unwrap_or_default()
                ));
            }
        }
    }
    Ok(StepOutcome::Done)
}

#[cfg(test)]
mod tests {
    use super::parse_client_menu_selection;

    #[test]
    fn parses_all_single_list_range_and_cancel_client_selections() {
        let all = vec![
            "claude".to_owned(),
            "codex".to_owned(),
            "antigravity".to_owned(),
            "opencode".to_owned(),
        ];
        assert_eq!(parse_client_menu_selection(""), Ok(Some(all.clone())));
        assert_eq!(parse_client_menu_selection("1"), Ok(Some(all.clone())));
        assert_eq!(parse_client_menu_selection("All"), Ok(Some(all.clone())));
        assert_eq!(parse_client_menu_selection("1,4"), Ok(Some(all)));
        assert_eq!(
            parse_client_menu_selection("2"),
            Ok(Some(vec!["claude".to_owned()]))
        );
        assert_eq!(
            parse_client_menu_selection("4"),
            Ok(Some(vec!["antigravity".to_owned()]))
        );
        assert_eq!(
            parse_client_menu_selection("5"),
            Ok(Some(vec!["opencode".to_owned()]))
        );
        assert_eq!(
            parse_client_menu_selection("2,4"),
            Ok(Some(vec!["claude".to_owned(), "antigravity".to_owned()]))
        );
        assert_eq!(
            parse_client_menu_selection("3-5"),
            Ok(Some(vec![
                "codex".to_owned(),
                "antigravity".to_owned(),
                "opencode".to_owned()
            ]))
        );
        assert_eq!(
            parse_client_menu_selection("2,4-5"),
            Ok(Some(vec![
                "claude".to_owned(),
                "antigravity".to_owned(),
                "opencode".to_owned()
            ]))
        );
        assert_eq!(parse_client_menu_selection("0"), Ok(None));
        assert!(parse_client_menu_selection("6").is_err());
    }
}
