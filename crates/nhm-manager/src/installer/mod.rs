//! Installer, upgrader, event-migration, native git wrapper, and upstream bridges.

pub mod bridges;
pub(crate) mod companion;
pub mod evaluate;
pub mod install;
pub mod migration;
pub mod native_git;
pub mod repair;
pub mod runtime;
pub mod settings;

pub use bridges::{
    BridgeSyncReport, execute_upstream_bridge_event, remove_antigravity_bridge_if_unused,
    remove_opencode_bridge_if_unused, sync_project_upstream_bridges,
};
pub use evaluate::{RecordEvaluation, RecordUpdateState, evaluate_record_update_state};
pub use install::{InstallReport, InstallRequest, install_hook};
pub use migration::{EventMigrationMatch, find_retired_default_migration};
pub use native_git::{
    PRE_PUSH_MARKER, build_pre_push_wrapper_body, compare_pre_push_wrapper_body,
    install_ignore_pre_push,
};
pub use repair::repair_hook_by_id;
pub use settings::{
    SettingsRegistrationSpec, backup_settings_file, build_hook_command,
    build_hook_command_with_profile, handler_belongs_to_install, parse_nhm_command,
    project_has_active_claude_hooks, prune_event_handlers, read_or_create_settings_object,
    resolve_binary_command_path, upsert_client_settings_registration,
};
