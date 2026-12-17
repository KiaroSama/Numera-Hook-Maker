//! Managed and discovered hook uninstallation with strict ownership and bridge cleanup.

pub mod discovered;
pub mod uninstall;

pub use discovered::uninstall_discovered_record;
pub use uninstall::{UninstallReport, UninstallRequest, uninstall_hook};
