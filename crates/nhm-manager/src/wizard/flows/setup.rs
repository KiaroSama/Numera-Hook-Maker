//! Interactive registration planning, sync-group setup, and config-based installation.

use super::{prompt_clients, shipped_non_sync_hooks};
use crate::catalog::HOOK_CATALOG;
use crate::installer::install::{InstallRequest, install_hook};
use crate::results::OverallResult;
use crate::wizard::create_hook::prompt_project_roots;
use crate::wizard::presentation::{
    PhaseColor, format_question_prompt, read_answer, read_yes_no, write_error_line, write_field,
    write_menu_line, write_menu_title, write_note_line, write_ok_line, write_phase_header,
};
use nhm_core::json_io::write_json_file_atomic;
use serde_json::json;
use std::fs;
use std::io::{BufRead, Write};
use std::path::Path;

pub(super) fn run_sync_group_install<R: BufRead, W: Write>(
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
pub(super) struct InstallTargets {
    clients: Vec<String>,
    roots: Vec<String>,
}

pub(super) struct InstallPreferences<'a> {
    pub(super) no_install: bool,
    pub(super) choose_events: bool,
    pub(super) shared: Option<&'a InstallTargets>,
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

pub(super) fn install_selected_hooks<R: BufRead, W: Write>(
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

pub(super) fn run_install_from_config<R: BufRead, W: Write>(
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
