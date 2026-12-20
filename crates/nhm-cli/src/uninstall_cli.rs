//! Managed and discovered removal commands.
use super::default_tool_root;
use clap::Args;
use nhm_manager::results::{ComponentStatus, OverallResult, ResultAccumulator};
use nhm_manager::uninstaller::discovered::uninstall_discovered_with_preview;
use nhm_manager::uninstaller::uninstall::{RemovalMode, UninstallRequest, uninstall_with_options};
use std::path::PathBuf;

#[derive(Debug, Args)]
pub struct UninstallArgs {
    #[arg(long)]
    record_id: String,
    /// Validate and report planned changes without applying them.
    #[arg(long)]
    what_if: bool,
    #[arg(long = "clients", value_delimiter = ',')]
    clients: Vec<String>,
    /// Retire the project's unshared operational state.
    #[arg(long, conflicts_with_all=["clients","no_retire_sync_routes"])]
    complete: bool,
    /// Forget only a managed row that fails schema validation.
    #[arg(long, conflicts_with_all=["complete","forget_alias_record","clients","no_retire_sync_routes"])]
    forget_unreadable_record: bool,
    /// Forget only a redundant project alias covered by a physical installation.
    #[arg(long, conflicts_with_all=["complete","clients","no_retire_sync_routes"])]
    forget_alias_record: bool,
    #[arg(long)]
    no_retire_sync_routes: bool,
    #[arg(long)]
    result_path: Option<PathBuf>,
    #[arg(long)]
    tool_root: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct UninstallDiscoveredArgs {
    #[arg(long)]
    record_id: String,
    /// Validate and report planned changes without applying them.
    #[arg(long)]
    what_if: bool,
    #[arg(long)]
    result_path: Option<PathBuf>,
    #[arg(long)]
    tool_root: Option<PathBuf>,
}

impl UninstallArgs {
    pub fn run(self) -> i32 {
        let mode = if self.complete {
            RemovalMode::Complete
        } else if self.forget_unreadable_record {
            RemovalMode::ForgetUnreadable
        } else if self.forget_alias_record {
            RemovalMode::ForgetAlias
        } else {
            RemovalMode::Ordinary
        };
        let report = uninstall_with_options(
            &UninstallRequest {
                tool_root: default_tool_root(self.tool_root.as_ref()),
                record_id: self.record_id,
                clients: self.clients,
                retire_sync_routes: !self.no_retire_sync_routes,
                result_path: self.result_path,
                batch_backup_stamp: String::new(),
                skip_registry_write: false,
            },
            mode,
            self.what_if,
        );
        for m in report.messages {
            println!("{m}");
        }
        if let Some(e) = report.error {
            eprintln!("{e}");
        }
        i32::from(report.overall != OverallResult::Ok)
    }
}

impl UninstallDiscoveredArgs {
    pub fn run(self) -> i32 {
        let mut acc = ResultAccumulator::default();
        let id = &self.record_id;
        match uninstall_discovered_with_preview(
            &default_tool_root(self.tool_root.as_ref()),
            id,
            self.what_if,
        ) {
            Ok(()) => {
                let action = if self.what_if {
                    "Would remove"
                } else {
                    "Removed"
                };
                println!("{action} discovered hook '{id}'.");
                acc.set(
                    "discovered",
                    ComponentStatus::Ok,
                    if self.what_if {
                        "wouldRemove"
                    } else {
                        "removed"
                    },
                    "",
                );
            }
            Err(e) => {
                eprintln!("{e}");
                acc.set("discovered", ComponentStatus::Failed, "removeError", &e);
            }
        }
        i32::from(
            acc.write_uninstall(self.result_path.as_deref(), id, self.what_if) != OverallResult::Ok,
        )
    }
}
