//! Managed and discovered hook uninstallation with strict ownership and bridge cleanup.

pub mod discovered;
pub mod uninstall;

pub use discovered::uninstall_discovered_record;
pub use uninstall::{UninstallReport, UninstallRequest, uninstall_hook};

mod residue;
mod sync;

use crate::registry::model::{InstallRegistry, RegistryStateKind};
use crate::registry::storage::{read_install_registry_state, record_path};
use std::path::Path;

fn checked_file(path: &Path) -> Result<bool, String> {
    if crate::path_canonical::path_has_reparse_component(path) || path.is_symlink() {
        return Err(format!(
            "Refusing linked removal target '{}'.",
            path.display()
        ));
    }
    match path.symlink_metadata() {
        Ok(meta) if meta.is_file() => Ok(true),
        Ok(_) => Err(format!("Expected a regular file at '{}'.", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

fn checked_registry(tool: &Path, id: &str) -> Result<InstallRegistry, String> {
    let path = record_path(tool, id)?;
    let state = read_install_registry_state(tool);
    if state.state == RegistryStateKind::Corrupt {
        return Err(format!(
            "Registry requires manual repair. {}",
            state.warning
        ));
    }
    let count = state
        .registry
        .installs
        .iter()
        .filter(|r| r.id() == id)
        .count();
    if count > 1
        || (path.parent().is_some_and(Path::is_dir) && (count == 1) != checked_file(&path)?)
    {
        return Err("Ambiguous registry identity.".into());
    }
    Ok(state.registry)
}
