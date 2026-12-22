//! Interactive registration planning, sync-group setup, and config-based installation.

use super::{StepOutcome, prompt_clients_from, shipped_non_sync_hooks};
use crate::catalog::HOOK_CATALOG;
use crate::installer::install::{InstallReport, InstallRequest, install_hook};
use crate::results::{ComponentStatus, OverallResult};
use crate::wizard::create_hook::prompt_project_roots_from;
use crate::wizard::presentation::{
    PhaseColor, format_question_prompt, read_answer, read_yes_no_back, write_error_line,
    write_field, write_menu_line, write_menu_title, write_note_line, write_ok_line,
    write_phase_header,
};
use nhm_core::hash::hook_friendly_name;
use nhm_core::json_io::acquire_file_lock;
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
    let mut step = 0usize;
    let mut group_name = String::new();
    let mut roots: Vec<String> = Vec::new();
    let mut clients = Vec::new();
    let (plan, original) = 'review: loop {
        match step {
            0 => {
                write_phase_header("Create or Update a Sync Group", PhaseColor::Input, '-');
                let prompt = format_question_prompt("Sync group name", None, None, false);
                let ans = read_answer(reader, writer, &prompt)?;
                if ans == "0" {
                    return Ok(None);
                }
                if ans.is_empty() && group_name.is_empty() {
                    write_error_line("Enter a sync group name or '0' to go back.");
                    continue;
                }
                if !ans.is_empty() {
                    group_name = ans;
                }
                step = 1;
                continue;
            }
            1 => {
                let Some(chosen_roots) = prompt_project_roots_from(reader, writer, 2, &roots)?
                else {
                    step = 0;
                    continue;
                };
                roots = chosen_roots;
                step = 2;
                continue;
            }
            _ => {
                let Some(chosen_clients) = prompt_clients_from(reader, writer, &clients)? else {
                    step = 1;
                    continue;
                };
                clients = chosen_clients;
            }
        }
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
        loop {
            let mut plan = match make_plan(true) {
                Ok(plan) => plan,
                Err(e) => {
                    write_error_line(&e);
                    return Ok(None);
                }
            };
            let had_expansion = !plan.expanded.is_empty();
            if had_expansion {
                write_field("overlapping groups", &plan.absorbed.join(", "));
                for added in &plan.expanded {
                    write_field("would add project", added);
                }
                match read_yes_no_back(reader, writer, "Expand into these existing groups?", false)?
                {
                    None => continue 'review,
                    Some(true) => {}
                    Some(false) => {
                        plan = match make_plan(false) {
                            Ok(plan) => plan,
                            Err(e) => {
                                write_error_line(&e);
                                return Ok(None);
                            }
                        };
                    }
                }
            }
            write_field("profile", &plan.id);
            for root in &plan.roots {
                write_field("sync project", root);
            }
            match read_yes_no_back(
                reader,
                writer,
                "Save this sync profile and install hooks?",
                true,
            )? {
                Some(true) => break 'review (plan, original),
                Some(false) => return Ok(None),
                None if had_expansion => continue,
                None => continue 'review,
            }
        }
    };
    let lock = match acquire_file_lock(config_path, 5000) {
        Ok(lock) => lock,
        Err(e) => {
            write_error_line(&e);
            return Ok(None);
        }
    };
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
                nhm_core::clock::Utc::now().format("%Y%m%d-%H%M%S%.9f")
            );
            let mut file = fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .open(backup)
                .map_err(|e| e.to_string())?;
            file.write_all(bytes).map_err(|e| e.to_string())?;
        }
        lock.write_json_atomic(plan.config).map(|_| ())
    })();
    if let Err(e) = setup {
        for path in created.into_iter().rev() {
            let _ = fs::remove_dir(path); // refuses a directory that gained user content
        }
        write_error_line(&e);
        return Ok(None);
    }
    drop(lock);
    let profile_id = plan.id;
    let roots = plan.roots;

    if let Some(sync_entry) = HOOK_CATALOG.iter().find(|e| e.is_sync_engine) {
        let events: Vec<String> = sync_entry
            .recommended_events
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let mut counts = InstallCounts::default();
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
            counts.record(&format!("sync profile '{profile_id}'"), root, &r);
        }
        counts.present();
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

fn prompt_install_events<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    previous: &[String],
) -> Result<Option<Vec<String>>, &'static str> {
    loop {
        write_menu_line(1, "Recommended events", "");
        write_menu_line(2, "Session Start + User Prompt Submit", "");
        write_menu_line(3, "Session Start", "");
        write_menu_line(4, "User Prompt Submit", "");
        write_menu_line(5, "Custom event names", "(comma separated)");
        if !previous.is_empty() {
            write_field("Current events", &previous.join(", "));
        }
        let choice = read_answer(
            reader,
            writer,
            if previous.is_empty() {
                "Select events [1–5, default 1, 0 to go back]: "
            } else {
                "Select events [1–5, default previous, 0 to go back]: "
            },
        )?;
        let events = match choice.as_str() {
            "0" => return Ok(None),
            "" => previous.to_vec(),
            "1" => vec![],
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
                write_error_line("Enter 1 through 5, or 0 to go back.");
                continue;
            }
        };
        return Ok(Some(events));
    }
}

const SHARED_LABEL: &str = "Recommended events per hook / same client / projects";
const SHARED_SUFFIX: &str = "(one set of target answers)";
const SEPARATE_LABEL: &str = "Configure each hook separately";
const SEPARATE_SUFFIX: &str = "(ask per hook)";
const QUESTION: &str = "How should they be configured?";
const INVALID: &str = "Enter 1, 2 or 0.";

#[derive(PartialEq, Eq)]
enum BatchMode {
    Shared,
    Separate,
    Back,
    Invalid,
}

fn batch_header(hooks: &[String]) -> String {
    let names = hooks
        .iter()
        .map(|name| hook_friendly_name(name))
        .collect::<Vec<_>>();
    format!("Configuring {} hooks: {}", hooks.len(), names.join(", "))
}

fn batch_mode(answer: &str) -> BatchMode {
    match answer {
        "" | "1" => BatchMode::Shared,
        "2" => BatchMode::Separate,
        "0" => BatchMode::Back,
        _ => BatchMode::Invalid,
    }
}

#[derive(Debug, PartialEq, Eq)]
enum SummaryChoice {
    Apply,
    Edit,
    Cancel,
    Invalid,
}

fn summary_choice(answer: &str) -> SummaryChoice {
    match answer.to_ascii_lowercase().as_str() {
        "" | "y" | "yes" => SummaryChoice::Apply,
        "0" => SummaryChoice::Edit,
        "n" | "no" => SummaryChoice::Cancel,
        _ => SummaryChoice::Invalid,
    }
}

#[derive(Default)]
struct InstallCounts {
    installed: usize,
    partial: usize,
    failed: usize,
}

impl InstallCounts {
    fn record(&mut self, name: &str, target: &str, report: &InstallReport) {
        match report.overall {
            OverallResult::Ok => write_ok_line(&format!("Installed {name} -> {target}")),
            OverallResult::Partial => {
                write_note_line(&format!("Partially installed {name} -> {target}"))
            }
            OverallResult::Failed => write_error_line(&format!(
                "Failed {name} -> {target}: {}",
                report.error.as_deref().unwrap_or("install failed")
            )),
        }
        if report.overall != OverallResult::Ok {
            for entry in report.acc.entries().iter().filter(|entry| {
                matches!(
                    entry.status,
                    ComponentStatus::Failed | ComponentStatus::TrackingFailed
                ) || entry.reason == "degraded"
                    || entry.reason == "postRegistrationError"
            }) {
                write_error_line(&format!(
                    "{}: {} ({})",
                    entry.component, entry.message, entry.reason
                ));
            }
        }
        match report.overall {
            OverallResult::Ok => self.installed += 1,
            OverallResult::Partial => self.partial += 1,
            OverallResult::Failed => self.failed += 1,
        }
    }
    fn present(&self) {
        write_phase_header("Install Summary", PhaseColor::Done, '-');
        write_field("Installed", &self.installed.to_string());
        write_field("Partial", &self.partial.to_string());
        write_field("Failed", &self.failed.to_string());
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
) -> Result<StepOutcome, &'static str> {
    let initial = preferences.shared.cloned().unwrap_or(InstallTargets {
        clients: Vec::new(),
        roots: Vec::new(),
    });
    let mut separate = hooks
        .iter()
        .map(|name| (name, Vec::new(), initial.clone()))
        .collect::<Vec<_>>();
    let mut shared = (Vec::<String>::new(), initial);
    let choose_batch = hooks.len() > 1 && preferences.choose_events;
    let mut last_mode = BatchMode::Shared;
    let plans = 'configuration: loop {
        let per_hook = if !choose_batch {
            false
        } else {
            write_menu_title(&batch_header(hooks));
            println!();
            write_menu_line(1, SHARED_LABEL, SHARED_SUFFIX);
            write_menu_line(2, SEPARATE_LABEL, SEPARATE_SUFFIX);
            let default = if last_mode == BatchMode::Separate {
                "2"
            } else {
                "1"
            };
            let prompt = format_question_prompt(QUESTION, None, Some(default), false);
            loop {
                let answer = read_answer(reader, writer, &prompt)?;
                let mode = if answer.is_empty() {
                    batch_mode(default)
                } else {
                    batch_mode(&answer)
                };
                match mode {
                    BatchMode::Shared | BatchMode::Separate => {
                        last_mode = mode;
                        break last_mode == BatchMode::Separate;
                    }
                    BatchMode::Back => return Ok(StepOutcome::Back),
                    BatchMode::Invalid => write_error_line(INVALID),
                }
            }
        };
        let mut steps = Vec::new();
        for index in 0..if per_hook { hooks.len() } else { 1 } {
            if per_hook || (hooks.len() == 1 && preferences.choose_events) {
                steps.push((index, 0));
            }
            if preferences.shared.is_none() {
                steps.extend([(index, 1), (index, 2)]);
            }
        }
        let mut cursor = 0usize;
        loop {
            if let Some(&(index, question)) = steps.get(cursor) {
                let (events, targets) = if per_hook {
                    let (_, events, targets) = &mut separate[index];
                    (events, targets)
                } else {
                    (&mut shared.0, &mut shared.1)
                };
                let advanced = match question {
                    0 => {
                        if per_hook {
                            write_menu_title(&format!(
                                "Configure for {}",
                                hook_friendly_name(&hooks[index])
                            ));
                        }
                        if let Some(chosen) = prompt_install_events(reader, writer, events)? {
                            *events = chosen;
                            true
                        } else {
                            false
                        }
                    }
                    1 => {
                        if let Some(chosen) = prompt_clients_from(reader, writer, &targets.clients)?
                        {
                            targets.clients = chosen;
                            true
                        } else {
                            false
                        }
                    }
                    _ => {
                        if let Some(roots) =
                            prompt_project_roots_from(reader, writer, 1, &targets.roots)?
                        {
                            targets.roots = roots;
                            true
                        } else {
                            false
                        }
                    }
                };
                if advanced {
                    cursor += 1;
                } else if cursor > 0 {
                    cursor -= 1;
                } else if choose_batch {
                    continue 'configuration;
                } else {
                    return Ok(StepOutcome::Back);
                }
                continue;
            }

            let plans = if per_hook {
                separate.clone()
            } else {
                hooks
                    .iter()
                    .map(|name| (name, shared.0.clone(), shared.1.clone()))
                    .collect()
            };
            write_phase_header("Summary", PhaseColor::Summary, '-');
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
            if preferences.no_install {
                return Ok(StepOutcome::Done);
            }
            write_phase_header("Confirm", PhaseColor::Confirm, '-');
            let prompt = format_question_prompt("Start now?", Some("y/n"), Some("y"), false);
            loop {
                match summary_choice(&read_answer(reader, writer, &prompt)?) {
                    SummaryChoice::Apply => break 'configuration plans,
                    SummaryChoice::Cancel => {
                        write_note_line(if preferences.shared.is_some() {
                            "Canceled. The sync group was applied; the remaining hook(s) were not installed."
                        } else {
                            "Canceled. Nothing was installed."
                        });
                        return Ok(StepOutcome::Done);
                    }
                    SummaryChoice::Edit if !steps.is_empty() => {
                        cursor = steps.len() - 1;
                        break;
                    }
                    SummaryChoice::Edit if choose_batch => continue 'configuration,
                    SummaryChoice::Edit => return Ok(StepOutcome::Back),
                    SummaryChoice::Invalid => {
                        write_error_line("Enter y, n, or 0 to edit. Default on Enter: y")
                    }
                }
            }
        }
    };
    let mut counts = InstallCounts::default();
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
            counts.record(name, target, &report);
        }
    }

    counts.present();
    Ok(StepOutcome::Done)
}

pub(super) fn run_install_from_config<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    tool_root: &Path,
    config_path: &Path,
    no_install: bool,
    backup_stamp: &str,
) -> Result<StepOutcome, &'static str> {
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
    'select: loop {
        let name = loop {
            let raw = read_answer(
                reader,
                writer,
                &format_question_prompt("Select hook number", None, None, false),
            )?;
            if raw == "0" || raw.is_empty() {
                return Ok(StepOutcome::Back);
            }
            let Some(name) = raw
                .parse::<usize>()
                .ok()
                .and_then(|i| i.checked_sub(1))
                .and_then(|i| names.get(i))
            else {
                write_error_line("Hook index out of range.");
                continue;
            };
            break name;
        };
        let env_path = tool_root.join("hooks").join(name).join(".env");
        let values = match read_utf8_strict(&env_path, 65_536) {
            Ok(v) => v,
            Err(e) => {
                write_error_line(&format!("Cannot read {}: {e}", env_path.display()));
                return Ok(StepOutcome::Back);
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
                    return Ok(StepOutcome::Back);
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
            return Ok(StepOutcome::Back);
        }
        let mut targets = Vec::new();
        for target in fields
            .get("TARGET_PROJECTS")
            .copied()
            .unwrap_or("")
            .split(';')
            .map(str::trim)
            .map(|p| p.trim_matches('"').trim_matches('\'').trim())
            .filter(|p| !p.is_empty())
        {
            let path = resolve_real_directory_path(target);
            if !Path::new(&path).is_dir() {
                write_error_line(&format!("Directory not found in TARGET_PROJECTS: {target}"));
                return Ok(StepOutcome::Back);
            }
            if !targets.contains(&path) {
                targets.push(path);
            }
        }
        if targets.is_empty() {
            write_error_line(
                "TARGET_PROJECTS must contain semicolon-separated project directories.",
            );
            return Ok(StepOutcome::Back);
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
        if no_install {
            return Ok(StepOutcome::Done);
        }
        match read_yes_no_back(
            reader,
            writer,
            "Install these configured registrations now?",
            true,
        )? {
            None => continue 'select,
            Some(false) => return Ok(StepOutcome::Done),
            Some(true) => {}
        }
        let mut counts = InstallCounts::default();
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
            counts.record(name, &target, &r);
        }
        counts.present();
        return Ok(StepOutcome::Done);
    }
}
