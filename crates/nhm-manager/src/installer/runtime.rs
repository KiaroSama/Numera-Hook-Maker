//! Resolve per-install settings from managed identities, independent of stdin.
use super::settings::client_runtime_root;
use crate::path_canonical::{path_has_reparse_component, paths_equal_platform};
use crate::registry::model::derive_install_record_id;
use crate::registry::storage::get_install_record_by_id;
use crate::registry::validate::validate_managed_record;
use std::path::{Path, PathBuf};

pub fn installed_runtime(
    tool: &Path,
    id: &str,
    hook: &str,
    client: &str,
) -> Option<(PathBuf, u64)> {
    if id.len() != 10 || !id.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let record = get_install_record_by_id(tool, id)?;
    let name = &record.friendly_name;
    let project = &record.target_project_root;
    let scope_key = if record.scope == "global" {
        "global"
    } else {
        project
    };
    if !name.eq_ignore_ascii_case(hook)
        || crate::catalog::find_catalog_entry(name).is_none()
        || record.id != id
        || derive_install_record_id(name, scope_key, &record.profile) != id
        || !validate_managed_record(&record).ok
    {
        return None;
    }
    let sub = record.clients.get(client)?.as_ref()?;
    let root = client_runtime_root(&record.scope, project, client)?;
    if !sub.installed
        || !sub.enabled
        || !paths_equal_platform(&root, &sub.runtime_root)
        || !sub.command.ends_with(&format!(" --record-id {id}"))
    {
        return None;
    }
    let dir = Path::new(&root).join(name);
    if !dir.is_absolute() || path_has_reparse_component(&dir.join(".env")) {
        return None;
    }
    Some((dir, sub.timeout))
}
