//! Wizard main subflows: install, create, config install, status scan, relocate, and fleet update.

use crate::catalog::{HOOK_CATALOG, HookCatalogEntry};
use crate::fleet::run_fleet_update;
use crate::installer::install::{InstallRequest, install_hook};
use crate::registry::model::RegistryRecord;
use crate::registry::storage::read_install_registry;
use crate::results::OverallResult;
use crate::status::{HookStatusScanRequest, run_hook_status_scan};
use crate::uninstaller::discovered::uninstall_discovered_record;
use crate::uninstaller::uninstall::{UninstallRequest, uninstall_hook};
use crate::wizard::create_hook::{
    prompt_project_roots, run_create_custom_hook, run_reset_sync_groups,
};
use crate::wizard::presentation::{
    PhaseColor, TagHue, format_question_prompt, read_answer, read_yes_no, write_error_line,
    write_field, write_hook_menu_line, write_menu_line, write_menu_title, write_note_line,
    write_ok_line, write_phase_header, write_tagged_menu_line,
};
use crate::wizard::relocate_flow::run_fix_relocated_projects;
use nhm_core::json_io::write_json_file_atomic;
use nhm_core::selection::parse_menu_selection;
use serde_json::json;
use std::fs;
use std::io::{BufRead, Write};
use std::path::Path;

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
) -> Result<(), &'static str> {
    let shipped_count = shipped_non_sync_hooks().len();
    let update_index = shipped_count + 3;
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

    loop {
        let prompt = format_question_prompt("Select an option", Some("1-4"), Some("1"), false);
        let choice = read_answer(reader, writer, &prompt)?;
        match choice.as_str() {
            "" | "1" => {
                run_install_existing_hook(
                    reader,
                    writer,
                    tool_root,
                    config_path,
                    no_install,
                    backup_stamp,
                )?;
                return Ok(());
            }
            "2" => {
                if no_install {
                    write_note_line("Dry run: custom hook creation would write a descriptor.");
                } else if let Some(name) = run_create_custom_hook(reader, writer, tool_root)?
                    && read_yes_no(reader, writer, "Install it into projects now?", true)?
                {
                    install_selected_hooks(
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
                    )?;
                }
                return Ok(());
            }
            "3" => {
                run_install_from_config(
                    reader,
                    writer,
                    tool_root,
                    config_path,
                    no_install,
                    backup_stamp,
                )?;
                return Ok(());
            }
            "4" => {
                run_update_fleet_flow(tool_root, config_path);
                return Ok(());
            }
            "0" => return Ok(()),
            _ => write_error_line("Enter 1, 2, 3, 4 or 0."),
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
) -> Result<(), &'static str> {
    let hooks = shipped_non_sync_hooks();
    let update_index = hooks.len() + 3;
    let status_index = update_index + 1;
    let uninstall_index = status_index + 1;
    let reset_index = uninstall_index + 1;
    let relocate_index = reset_index + 1;
    let custom = crate::custom_hooks::names(tool_root);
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
            return Ok(());
        }
        let effective = if raw.is_empty() { "2" } else { raw.as_str() };
        let parsed = match parse_menu_selection(effective, max_index) {
            Ok(sel) if sel.is_cancel() => return Ok(()),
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
            match parsed[0] {
                x if x == update_index => run_update_fleet_flow(tool_root, config_path),
                x if x == status_index => run_status_scan_flow(reader, writer, tool_root)?,
                x if x == uninstall_index => {
                    run_uninstall_flow(reader, writer, tool_root, backup_stamp)?
                }
                x if x == reset_index => run_reset_sync_groups(reader, writer, config_path)?,
                _ => run_fix_relocated_projects(reader, writer, tool_root, config_path)?,
            }
            return Ok(());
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
                return Ok(());
            };
            Some(shared)
        } else {
            None
        };
        if !selected_hooks.is_empty() {
            install_selected_hooks(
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
            )?;
        }
        return Ok(());
    }
}

fn run_sync_group_install<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    tool_root: &Path,
    config_path: &Path,
    no_install: bool,
    backup_stamp: &str,
) -> Result<Option<InstallTargets>, &'static str> {
    write_phase_header("Create or Update a Sync Group", PhaseColor::Input, '-');
    let prompt = format_question_prompt("Sync group name", None, None, false);
    let group_name = read_answer(reader, writer, &prompt)?;
    if group_name == "0" || group_name.is_empty() {
        return Ok(None);
    }
    let Some(roots) = prompt_project_roots(reader, writer, 2)? else {
        return Ok(None);
    };
    let Some(clients) = prompt_clients(reader, writer)? else {
        return Ok(None);
    };
    if no_install {
        write_note_line("Dry run (-NoInstall): sync group changes skipped.");
        return Ok(Some(InstallTargets { clients, roots }));
    }

    let original = match fs::read(config_path) {
        Ok(bytes) => Some(bytes),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => {
            write_error_line(&format!("Could not read sync config: {e}"));
            return Ok(None);
        }
    };
    let cfg = match original.as_deref() {
        Some(bytes) => {
            match serde_json::from_slice(bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes)) {
                Ok(cfg) => cfg,
                Err(e) => {
                    write_error_line(&format!("Invalid sync config; left unchanged: {e}"));
                    return Ok(None);
                }
            }
        }
        None => json!({ "version": 2, "profiles": [] }),
    };
    let make_plan =
        |expand| crate::wizard::sync_group_plan::plan_group(&cfg, &roots, &group_name, expand);
    let mut plan = match make_plan(true) {
        Ok(plan) => plan,
        Err(e) => {
            write_error_line(&e);
            return Ok(None);
        }
    };
    if !plan.expanded.is_empty() {
        write_field("overlapping groups", &plan.absorbed.join(", "));
        for added in &plan.expanded {
            write_field("would add project", added);
        }
        if !read_yes_no(reader, writer, "Expand into these existing groups?", false)? {
            plan = match make_plan(false) {
                Ok(plan) => plan,
                Err(e) => {
                    write_error_line(&e);
                    return Ok(None);
                }
            };
        }
    }
    write_field("profile", &plan.id);
    for root in &plan.roots {
        write_field("sync project", root);
    }
    if !read_yes_no(
        reader,
        writer,
        "Save this sync profile and install hooks?",
        true,
    )? {
        return Ok(None);
    }
    if fs::read(config_path).ok() != original {
        write_error_line(
            "Sync config changed while confirmation was pending. Retry using the latest file.",
        );
        return Ok(None);
    }
    let mut created = Vec::new();
    let setup = (|| -> Result<(), String> {
        for root in &plan.roots {
            let dir = Path::new(root).join(".ai");
            if dir.is_dir() {
                if crate::path_canonical::path_has_reparse_component(&dir) {
                    return Err(format!(
                        "Refusing linked knowledge directory: {}",
                        dir.display()
                    ));
                }
                continue;
            }
            fs::create_dir(&dir).map_err(|e| format!("Cannot create {}: {e}", dir.display()))?;
            created.push(dir);
        }
        if let Some(bytes) = &original {
            let backup = format!(
                "{}.backup-{}",
                config_path.display(),
                chrono::Utc::now().format("%Y%m%d-%H%M%S%.9f")
            );
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(backup)
                .map_err(|e| e.to_string())?;
            file.write_all(bytes).map_err(|e| e.to_string())?;
        }
        write_json_file_atomic(plan.config, config_path.to_string_lossy().into_owned()).map(|_| ())
    })();
    if let Err(e) = setup {
        for path in created.into_iter().rev() {
            let _ = fs::remove_dir(path); // refuses a directory that gained user content
        }
        write_error_line(&e);
        return Ok(None);
    }
    let profile_id = plan.id;
    let roots = plan.roots;

    if let Some(sync_entry) = HOOK_CATALOG.iter().find(|e| e.is_sync_engine) {
        let events: Vec<String> = sync_entry
            .recommended_events
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        for root in &roots {
            let r = install_hook(&InstallRequest {
                tool_root: tool_root.to_path_buf(),
                hook_name: sync_entry.internal_name.to_owned(),
                scope: "project".to_owned(),
                target_project: root.clone(),
                events: events.clone(),
                clients: clients.clone(),
                timeout: sync_entry.explicit_timeout_seconds,
                profile: profile_id.clone(),
                config_path: config_path.to_string_lossy().into_owned(),
                result_path: None,
                batch_backup_stamp: backup_stamp.to_owned(),
                skip_registry_write: false,
            });
            if matches!(r.overall, OverallResult::Ok | OverallResult::Partial) {
                write_ok_line(&format!("Installed sync profile '{profile_id}' -> {root}"));
            } else {
                write_error_line(&format!(
                    "Failed installing sync profile -> {root}: {}",
                    r.error.unwrap_or_default()
                ));
            }
        }
    }
    Ok(Some(InstallTargets { clients, roots }))
}

#[derive(Clone)]
struct InstallTargets {
    clients: Vec<String>,
    roots: Vec<String>,
}

struct InstallPreferences<'a> {
    no_install: bool,
    choose_events: bool,
    shared: Option<&'a InstallTargets>,
}

fn install_targets<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    shared: Option<&InstallTargets>,
) -> Result<Option<InstallTargets>, &'static str> {
    if let Some(targets) = shared {
        return Ok(Some(targets.clone()));
    }
    let Some(clients) = prompt_clients(reader, writer)? else {
        return Ok(None);
    };
    let Some(roots) = prompt_project_roots(reader, writer, 1)? else {
        return Ok(None);
    };
    Ok(Some(InstallTargets { clients, roots }))
}

fn prompt_install_events<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
) -> Result<Option<Vec<String>>, &'static str> {
    loop {
        write_menu_line(1, "Recommended events", "");
        write_menu_line(2, "Session Start + User Prompt Submit", "");
        write_menu_line(3, "Session Start", "");
        write_menu_line(4, "User Prompt Submit", "");
        write_menu_line(5, "Custom event names", "(comma separated)");
        let choice = read_answer(
            reader,
            writer,
            "Select events [1–5, default 1, 0 to cancel]: ",
        )?;
        let events = match choice.as_str() {
            "0" => return Ok(None),
            "" | "1" => vec![],
            "2" => vec!["SessionStart".to_owned(), "UserPromptSubmit".to_owned()],
            "3" => vec!["SessionStart".to_owned()],
            "4" => vec!["UserPromptSubmit".to_owned()],
            "5" => {
                let raw = read_answer(reader, writer, "Event names: ")?;
                if raw == "0" {
                    continue;
                }
                let events: Option<Vec<_>> = raw
                    .split(',')
                    .map(str::trim)
                    .filter(|e| !e.is_empty())
                    .map(crate::capability::resolve_logical_event)
                    .map(|e| e.map(str::to_owned))
                    .collect();
                match events {
                    Some(v) if !v.is_empty() => v,
                    _ => {
                        write_error_line("Enter at least one supported hook event.");
                        continue;
                    }
                }
            }
            _ => {
                write_error_line("Enter 1 through 5, or 0 to cancel.");
                continue;
            }
        };
        return Ok(Some(events));
    }
}

fn install_selected_hooks<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    tool_root: &Path,
    config_path: &Path,
    hooks: &[String],
    preferences: InstallPreferences<'_>,
    backup_stamp: &str,
) -> Result<(), &'static str> {
    let mut plans = Vec::new();
    let per_hook = if hooks.len() <= 1 || !preferences.choose_events {
        false
    } else {
        write_menu_line(
            1,
            "Shared targets and clients",
            "(recommended events for each hook)",
        );
        write_menu_line(
            2,
            "Configure each hook separately",
            "(events, clients, and projects)",
        );
        loop {
            let choice = read_answer(
                reader,
                writer,
                "Batch setup [1/2, default 1, 0 to cancel]: ",
            )?;
            match choice.as_str() {
                "" | "1" => break false,
                "2" => break true,
                "0" => return Ok(()),
                _ => write_error_line("Select 1 or 2."),
            }
        }
    };
    if per_hook {
        for name in hooks {
            write_menu_title(name);
            let Some(events) = prompt_install_events(reader, writer)? else {
                return Ok(());
            };
            let Some(targets) = install_targets(reader, writer, preferences.shared)? else {
                return Ok(());
            };
            plans.push((name, events, targets));
        }
    } else {
        let events = if hooks.len() == 1 && preferences.choose_events {
            let Some(events) = prompt_install_events(reader, writer)? else {
                return Ok(());
            };
            events
        } else {
            Vec::new()
        };
        let Some(targets) = install_targets(reader, writer, preferences.shared)? else {
            return Ok(());
        };
        plans.extend(
            hooks
                .iter()
                .map(|name| (name, events.clone(), targets.clone())),
        );
    }
    for (name, events, targets) in &plans {
        write_field(
            name,
            &format!(
                "events={}, clients={}, targets={}",
                if events.is_empty() {
                    "recommended".to_owned()
                } else {
                    events.join(",")
                },
                targets.clients.join(","),
                targets.roots.join("; ")
            ),
        );
    }
    if preferences.no_install
        || !read_yes_no(reader, writer, "Install these registrations now?", true)?
    {
        return Ok(());
    }

    let mut ok_count = 0usize;
    let mut fail_count = 0usize;
    for (name, events, targets) in plans {
        for target in &targets.roots {
            let report = install_hook(&InstallRequest {
                tool_root: tool_root.to_path_buf(),
                hook_name: name.to_owned(),
                scope: "project".to_owned(),
                target_project: target.clone(),
                events: events.clone(),
                clients: targets.clients.clone(),
                timeout: None,
                profile: String::new(),
                config_path: config_path.to_string_lossy().into_owned(),
                result_path: None,
                batch_backup_stamp: backup_stamp.to_owned(),
                skip_registry_write: false,
            });
            match report.overall {
                OverallResult::Ok | OverallResult::Partial => {
                    ok_count += 1;
                    write_ok_line(&format!("Installed {} -> {target}", name));
                }
                _ => {
                    fail_count += 1;
                    write_error_line(&format!(
                        "Failed {} -> {target}: {}",
                        name,
                        report.error.unwrap_or_else(|| "install failed".to_owned())
                    ));
                }
            }
        }
    }

    write_phase_header("Install Summary", PhaseColor::Done, '-');
    write_field("Installed", &ok_count.to_string());
    write_field("Failed", &fail_count.to_string());
    Ok(())
}

fn run_install_from_config<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    tool_root: &Path,
    config_path: &Path,
    no_install: bool,
    backup_stamp: &str,
) -> Result<(), &'static str> {
    use crate::capability::resolve_logical_event;
    use crate::installer::settings::normalize_client_ids;
    use crate::path_canonical::{read_utf8_strict, resolve_real_directory_path};

    write_phase_header("Install from Config", PhaseColor::Input, '-');
    let hooks = shipped_non_sync_hooks();
    let mut names: Vec<_> = hooks.iter().map(|h| h.internal_name.to_owned()).collect();
    names.extend(crate::custom_hooks::names(tool_root));
    for (idx, name) in names.iter().enumerate() {
        write_menu_line(idx + 1, name, "");
    }
    let raw = read_answer(
        reader,
        writer,
        &format_question_prompt("Select hook number", None, None, false),
    )?;
    if raw == "0" || raw.is_empty() {
        return Ok(());
    }
    let Some(name) = raw
        .parse::<usize>()
        .ok()
        .and_then(|i| i.checked_sub(1))
        .and_then(|i| names.get(i))
    else {
        write_error_line("Hook index out of range.");
        return Ok(());
    };
    let env_path = tool_root.join("hooks").join(name).join(".env");
    let values = match read_utf8_strict(&env_path, 65_536) {
        Ok(v) => v,
        Err(e) => {
            write_error_line(&format!("Cannot read {}: {e}", env_path.display()));
            return Ok(());
        }
    };
    let fields: std::collections::BTreeMap<_, _> = values
        .trim_start_matches('\u{feff}')
        .lines()
        .map(str::trim)
        .filter(|s| !s.starts_with('#'))
        .filter_map(|s| s.split_once('='))
        .map(|(k, v)| (k.trim().to_ascii_uppercase(), v.trim()))
        .collect();
    let clients_raw = fields
        .get("CLIENTS")
        .copied()
        .unwrap_or("")
        .trim_matches('"');
    let clients = match clients_raw.to_ascii_lowercase().as_str() {
        "" | "both" => vec!["claude".to_owned(), "codex".to_owned()],
        "all" => ["claude", "codex", "antigravity", "opencode"]
            .map(str::to_owned)
            .to_vec(),
        _ => match normalize_client_ids(
            &clients_raw
                .split(',')
                .map(str::trim)
                .map(str::to_owned)
                .collect::<Vec<_>>(),
        ) {
            Ok(v) => v,
            Err(e) => {
                write_error_line(&e);
                return Ok(());
            }
        },
    };
    let events_raw = fields
        .get("EVENTS")
        .copied()
        .unwrap_or("")
        .trim_matches('"');
    let events: Vec<String> = events_raw
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    if (!events_raw.is_empty() && events.is_empty())
        || events.iter().any(|e| resolve_logical_event(e).is_none())
    {
        write_error_line("EVENTS contains an unsupported hook event.");
        return Ok(());
    }
    let mut targets = Vec::new();
    for target in fields
        .get("TARGET_PROJECTS")
        .copied()
        .unwrap_or("")
        .split(';')
        .map(str::trim)
        .map(|p| p.trim_matches('"'))
        .filter(|p| !p.is_empty())
    {
        let path = resolve_real_directory_path(target);
        if !Path::new(&path).is_dir() {
            write_error_line(&format!("Directory not found in TARGET_PROJECTS: {target}"));
            return Ok(());
        }
        if !targets.contains(&path) {
            targets.push(path);
        }
    }
    if targets.is_empty() {
        write_error_line("TARGET_PROJECTS must contain semicolon-separated project directories.");
        return Ok(());
    }
    write_field("config", &env_path.display().to_string());
    write_field("clients", &clients.join(", "));
    write_field(
        "events",
        if events.is_empty() {
            "template defaults"
        } else {
            events_raw
        },
    );
    for target in &targets {
        write_field("target", target);
    }
    if no_install
        || !read_yes_no(
            reader,
            writer,
            "Install these configured registrations now?",
            true,
        )?
    {
        return Ok(());
    }
    for target in targets {
        let r = install_hook(&InstallRequest {
            tool_root: tool_root.to_path_buf(),
            hook_name: name.to_owned(),
            scope: "project".to_owned(),
            target_project: target.clone(),
            events: events.clone(),
            clients: clients.clone(),
            timeout: None,
            profile: String::new(),
            config_path: config_path.to_string_lossy().into_owned(),
            result_path: None,
            batch_backup_stamp: backup_stamp.to_owned(),
            skip_registry_write: false,
        });
        if matches!(r.overall, OverallResult::Ok | OverallResult::Partial) {
            write_ok_line(&format!("Installed {name} -> {target}"));
        } else {
            write_error_line(&format!(
                "Failed {name} -> {target}: {}",
                r.error.unwrap_or_default()
            ));
        }
    }
    Ok(())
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

fn prompt_clients<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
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
    loop {
        let prompt = format_question_prompt(
            "Select client(s)",
            Some("number, list, or range, e.g. 2,4 or 2-5"),
            Some("1"),
            false,
        );
        let raw = read_answer(reader, writer, &prompt)?;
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
    write_field(
        "Legacy scripts cleaned",
        &summary.legacy_scripts_cleaned.to_string(),
    );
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
) -> Result<(), &'static str> {
    write_phase_header("Scan for Installed Hooks", PhaseColor::Input, '-');
    let prompt = format_question_prompt("Folder to scan", None, None, false);
    let root_input = read_answer(reader, writer, &prompt)?;
    if root_input == "0" || root_input.is_empty() {
        return Ok(());
    }
    let include_global = read_yes_no(reader, writer, "Include global user settings?", false)?;
    match run_hook_status_scan(&HookStatusScanRequest {
        scan_root: Path::new(&root_input).to_path_buf(),
        include_global,
        tool_root: tool_root.to_path_buf(),
        result_path: None,
        no_persist: false,
        max_depth: 0,
    }) {
        Ok(res) => write_ok_line(&res.summary_line),
        Err(e) => write_error_line(&e),
    }
    Ok(())
}

pub fn run_uninstall_flow<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    tool_root: &Path,
    backup_stamp: &str,
) -> Result<(), &'static str> {
    write_phase_header("Remove Hooks from a Project", PhaseColor::Input, '=');
    let prompt = format_question_prompt("Project root path", Some("Enter=list all"), None, false);
    let project_input = read_answer(reader, writer, &prompt)?;
    if project_input == "0" {
        return Ok(());
    }

    let reg = read_install_registry(tool_root);
    let filter_canon = if project_input.is_empty() {
        String::new()
    } else {
        fs::canonicalize(&project_input)
            .unwrap_or_else(|_| Path::new(&project_input).to_path_buf())
            .to_string_lossy()
            .into_owned()
    };

    let mut matching_ids: Vec<(String, String, bool)> = Vec::new();
    for rec in &reg.installs {
        let proj = match rec {
            RegistryRecord::Managed(m) => &m.target_project_root,
            RegistryRecord::Discovered(d) => &d.target_project_root,
        };
        if !filter_canon.is_empty()
            && !proj.eq_ignore_ascii_case(&project_input)
            && !proj.eq_ignore_ascii_case(&filter_canon)
        {
            continue;
        }
        let is_disc = rec.as_discovered().is_some();
        let label = match rec {
            RegistryRecord::Managed(m) => {
                format!("{} [{}]", m.friendly_name, m.target_project_root)
            }
            RegistryRecord::Discovered(d) => {
                format!(
                    "{} [discovered: {}]",
                    d.friendly_name, d.target_project_root
                )
            }
        };
        matching_ids.push((rec.id().to_owned(), label, is_disc));
    }

    if matching_ids.is_empty() {
        write_note_line("No matching installed hooks found.");
        return Ok(());
    }
    for (idx, (_, label, _)) in matching_ids.iter().enumerate() {
        write_menu_line(idx + 1, label, "");
    }

    let selected: Vec<usize> = loop {
        let prompt = format_question_prompt(
            "Select hook(s) to remove",
            Some("e.g. 1,3 or 1-4"),
            Some("All"),
            false,
        );
        let raw = read_answer(reader, writer, &prompt)?;
        match parse_menu_selection(&raw, matching_ids.len()) {
            Ok(sel) if sel.is_cancel() => return Ok(()),
            Ok(sel) => break sel.indices().to_vec(),
            Err(e) => write_error_line(&e),
        }
    };

    for idx in selected {
        let (id, label, is_disc) = &matching_ids[idx - 1];
        if *is_disc {
            match uninstall_discovered_record(tool_root, id) {
                Ok(()) => write_ok_line(&format!("Removed discovered {label}")),
                Err(e) => write_error_line(&format!("Failed removing {label}: {e}")),
            }
        } else {
            let r = uninstall_hook(&UninstallRequest {
                tool_root: tool_root.to_path_buf(),
                record_id: id.clone(),
                clients: Vec::new(),
                retire_sync_routes: true,
                result_path: None,
                batch_backup_stamp: backup_stamp.to_owned(),
                skip_registry_write: false,
            });
            if matches!(r.overall, OverallResult::Ok | OverallResult::Partial) {
                write_ok_line(&format!("Removed {label}"));
            } else {
                write_error_line(&format!(
                    "Failed removing {label}: {}",
                    r.error.unwrap_or_default()
                ));
            }
        }
    }
    Ok(())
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
