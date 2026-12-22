//! Add or retire one companion in a verified, managed pre-push chain.
use super::native_git::{
    CHAIN_STAGES, build_stage_wrapper, compare_pre_push_wrapper_body, project_hooks_dir,
};
use crate::path_canonical::{path_has_reparse_component, paths_equal_platform};
use crate::registry::model::{InstallRecord, InstallRegistry, RegistryRecord};
use crate::registry::storage::{read_install_registry_state, with_install_registry_lock};
use nhm_core::json_io::{acquire_file_lock, write_json_file_atomic};
use std::fs;
use std::io::Write;
use std::path::Path;

fn replace(path: &Path, body: &str) -> Result<(), String> {
    let mut tmp = tempfile::NamedTempFile::new_in(path.parent().ok_or("Missing hooks folder.")?)
        .map_err(|e| e.to_string())?;
    let permissions = fs::metadata(path).map_err(|e| e.to_string())?.permissions();
    tmp.write_all(body.as_bytes()).map_err(|e| e.to_string())?;
    tmp.as_file()
        .set_permissions(permissions)
        .map_err(|e| e.to_string())?;
    tmp.persist(path).map_err(|e| e.to_string())?;
    Ok(())
}

pub(crate) fn update(
    tool: &Path,
    reg: &InstallRegistry,
    selected: &InstallRecord,
    enabled: bool,
    preview: bool,
) -> Result<bool, String> {
    let name = &selected.friendly_name;
    let root = &selected.target_project_root;
    if selected.scope != "project"
        || !matches!(name.as_str(), "Secrets-Check" | "Utf8-Encoding-Check")
    {
        return Ok(false);
    }
    let mut owners = reg
        .installs
        .iter()
        .filter_map(RegistryRecord::as_managed)
        .filter(|r| {
            r.friendly_name == "Ignore-Rules-Check"
                && paths_equal_platform(&r.target_project_root, root)
                && r.native_git.as_ref().is_some_and(|n| n.installed)
        });
    let Some(owner) = owners.next() else {
        return Ok(false);
    };
    if owners.next().is_some() {
        return Err("Multiple native owners.".into());
    }
    let mut next = owner.clone();
    let native = next
        .native_git
        .as_mut()
        .ok_or("Missing native installation.")?;
    if native.expected_stages.contains(name) == enabled {
        return Ok(false);
    }
    let dir = project_hooks_dir(Path::new(root)).ok_or("Cannot verify native owner.")?;
    let wrapper = dir.join("pre-push");
    if !paths_equal_platform(&native.wrapper_path, &wrapper.to_string_lossy())
        || path_has_reparse_component(&wrapper)
        || !wrapper.is_file()
        || !native
            .expected_stages
            .iter()
            .any(|s| s == "Ignore-Rules-Check")
    {
        return Err("Unexpected native wrapper identity.".into());
    }
    let _guard = (!preview)
        .then(|| acquire_file_lock(&wrapper, 2000))
        .transpose()?;
    super::native_git::preserved_hook_state(&wrapper, native)?;
    let old = fs::read_to_string(&wrapper).map_err(|e| e.to_string())?;
    let expected = build_stage_wrapper(&owner.source_script, &native.expected_stages);
    if !compare_pre_push_wrapper_body(&expected, &old) {
        return Err("Native wrapper has changed.".into());
    }
    native.expected_stages = CHAIN_STAGES
        .iter()
        .map(|(hook, _)| hook.to_string())
        .filter(|s| {
            if s == name {
                enabled
            } else {
                native.expected_stages.contains(s)
            }
        })
        .collect();
    let new = build_stage_wrapper(&owner.source_script, &native.expected_stages);
    let path = crate::registry::storage::find_record_file(tool, &owner.id)?
        .ok_or("Missing managed owner file.")?;
    if !path.is_file() || path_has_reparse_component(&path) {
        return Err("Missing managed owner file.".into());
    }
    if preview {
        return Ok(true);
    }
    with_install_registry_lock(tool, || {
        crate::registry::storage::restore_registry_journal(tool)?;
        let live = read_install_registry_state(tool);
        if live.state != crate::registry::model::RegistryStateKind::Ok
            || !live
                .registry
                .installs
                .iter()
                .any(|r| r.as_managed() == Some(owner))
        {
            return Err("Native owner changed.".into());
        }
        let doc = serde_json::to_value(&next).map_err(|e| e.to_string())?;
        replace(&wrapper, &new)?;
        if let Err(e) = write_json_file_atomic(doc, path.to_string_lossy().into_owned()) {
            replace(&wrapper, &old)?;
            return Err(e);
        }
        Ok(true)
    })
}
