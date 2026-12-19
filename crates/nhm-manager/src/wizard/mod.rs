//! Interactive `Numera Hook Maker` wizard TUI entrypoint (`Setup-SyncGroup`).

pub mod create_hook;
pub mod flows;
pub mod presentation;
pub mod relocate_flow;
mod sync_group_plan;

use crate::audit::ManagementAuditSession;
use crate::wizard::create_hook::{
    ensure_sync_config_seeded, run_validate_config_flow, show_configured_profiles,
};
use crate::wizard::flows::{StepOutcome, run_custom_hook_menu, run_uninstall_flow};
use crate::wizard::presentation::{
    format_question_prompt, pause_if_interactive, read_answer, reset_question_number, show_banner,
    write_error_line, write_menu_line, write_menu_title, write_note_line,
};
use chrono::Utc;
use serde_json::json;
use std::io::{self, BufRead, Write};
use std::path::PathBuf;

#[derive(Debug, Clone)]
pub struct WizardOptions {
    pub tool_root: PathBuf,
    pub config_path: PathBuf,
    pub no_install: bool,
}

impl Default for WizardOptions {
    fn default() -> Self {
        let tool_root = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let config_path = tool_root.join("sync-hooks.json");
        Self {
            tool_root,
            config_path,
            no_install: false,
        }
    }
}

/// Launches the interactive wizard against stdio (`stdin`/`stdout`).
pub fn run_wizard(opts: &WizardOptions) -> i32 {
    let stdin = io::stdin();
    let stdout = io::stdout();
    let mut reader = stdin.lock();
    let mut writer = stdout.lock();
    run_wizard_with_io(opts, &mut reader, &mut writer)
}

/// Launches the interactive wizard using caller-supplied `BufRead`/`Write` streams (test-friendly).
pub fn run_wizard_with_io<R: BufRead, W: Write>(
    opts: &WizardOptions,
    reader: &mut R,
    writer: &mut W,
) -> i32 {
    let mut audit = ManagementAuditSession::start(&opts.tool_root, "Setup-SyncGroup", None);
    let backup_stamp = Utc::now().format("%Y%m%d-%H%M%S").to_string();
    ensure_sync_config_seeded(&opts.tool_root, &opts.config_path);
    audit.write_event(
        "wizard-start",
        json!({
            "config": opts.config_path.to_string_lossy(),
            "noInstall": opts.no_install,
        }),
    );

    show_banner(audit.log_path());
    loop {
        reset_question_number();
        println!();
        write_menu_title("Main menu:");
        write_menu_line(
            1,
            "Create or install a hook",
            "(sync group + hooks\\ folder)",
        );
        write_menu_line(2, "Show configured profiles", "");
        write_menu_line(3, "Validate configuration", "");
        write_menu_line(
            4,
            "Remove hooks from a project",
            "(enter its folder; individual or all)",
        );

        let prompt = format_question_prompt("Select an option", None, Some("1"), true);
        let choice = match read_answer(reader, writer, &prompt) {
            Ok(s) => s,
            Err(_) => {
                write_note_line("Exiting.");
                return 0;
            }
        };

        let res = match choice.as_str() {
            "" | "1" => run_custom_hook_menu(
                reader,
                writer,
                &opts.tool_root,
                &opts.config_path,
                opts.no_install,
                &backup_stamp,
            )
            .map(|_| ()),
            "2" => {
                show_configured_profiles(&opts.config_path);
                Ok(())
            }
            "3" => {
                run_validate_config_flow(&opts.config_path);
                Ok(())
            }
            "4" => run_uninstall_flow(reader, writer, &opts.tool_root, &backup_stamp)
                .map(|_: StepOutcome| ()),
            "0" => {
                write_note_line("Exiting.");
                return 0;
            }
            _ => {
                write_error_line("Enter 1, 2, 3, 4 or 0.");
                Ok(())
            }
        };

        if let Err("WIZ:EXIT") = res {
            write_note_line("Exiting.");
            pause_if_interactive();
            return 0;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Cursor;
    use tempfile::TempDir;

    #[test]
    fn wizard_handles_validate_profiles_and_exit() {
        let tmp = TempDir::new().expect("temp");
        let cfg = tmp.path().join("sync-hooks.json");
        fs::write(
            &cfg,
            r#"{"profiles":[{"id":"p1","name":"Team","routes":[]}]}"#,
        )
        .expect("cfg");
        let opts = WizardOptions {
            tool_root: tmp.path().to_path_buf(),
            config_path: cfg,
            no_install: true,
        };
        let mut input = Cursor::new(b"2\n3\n0\n".to_vec());
        let mut output = Vec::new();
        let code = run_wizard_with_io(&opts, &mut input, &mut output);
        assert_eq!(code, 0);
    }
}
