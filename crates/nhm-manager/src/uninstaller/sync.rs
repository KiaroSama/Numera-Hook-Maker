//! Retire one profile membership, preserving peer routes and legacy state.
use super::checked_file;
use crate::{
    installer::settings::read_or_create_settings_object,
    path_canonical::{path_has_reparse_component, paths_equal_platform},
    registry::model::InstallRecord,
};
use nhm_core::{json_io::acquire_file_lock, paths::normalize_path};
use nhm_hooks::cross_project_sync::{
    route_state::{enter_route_state_lock, get_endpoint_roots, get_state_paths},
    sync_paths::{get_scan_stamp_path, test_sync_regular_leaf},
};
use serde_json::Value;
use std::{
    collections::HashSet,
    fs,
    path::{Component, Path, PathBuf},
};

pub(super) fn retire(record: &InstallRecord, complete: bool, preview: bool) -> Result<(), String> {
    let path = Path::new(&record.config_path);
    if !checked_file(path)? {
        return if complete {
            Err("Missing sync configuration.".into())
        } else {
            Ok(())
        };
    }
    let lock = (!preview)
        .then(|| acquire_file_lock(path, 2000))
        .transpose()?;
    let mut doc = read_or_create_settings_object(path)?;
    let profiles = doc
        .get_mut("profiles")
        .and_then(Value::as_array_mut)
        .ok_or("Missing profiles.")?;
    let mut ids = HashSet::new();
    for p in profiles.iter() {
        let id = p["id"]
            .as_str()
            .filter(|id| !id.is_empty())
            .ok_or("Missing sync profile id.")?;
        if !ids.insert(id.to_owned()) {
            return Err("Duplicate sync profile id.".into());
        }
    }
    let selected = profiles
        .iter_mut()
        .find(|p| p["id"].as_str().is_some_and(|id| id == record.profile))
        .ok_or("Missing sync profile.")?;
    let profile = selected["id"]
        .as_str()
        .ok_or("Missing profile identity.")?
        .to_owned();
    let routes = selected["routes"].as_array_mut().ok_or("Missing routes.")?;
    let before = routes.len();
    let mut ids = HashSet::new();
    let mut kept = Vec::new();
    let mut moves = Vec::new();
    let mut guards = Vec::new();
    for route in routes.drain(..) {
        let id = route["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or("Missing route id.")?;
        if !ids.insert(id.to_ascii_lowercase()) {
            return Err("Duplicate route id.".into());
        }
        let source = &route["source"];
        let destination = &route["destination"];
        let src = source["root"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or("Missing source.")?;
        let dst = destination["root"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or("Missing destination.")?;
        if ![source, destination]
            .iter()
            .flat_map(|end| get_endpoint_roots(end))
            .any(|p| paths_equal_platform(&p, &record.target_project_root))
        {
            kept.push(route);
            continue;
        }
        if !complete {
            continue;
        }
        let directory = Path::new(destination["directory"].as_str().unwrap_or(".ai"));
        if !Path::new(dst).is_absolute()
            || directory.as_os_str().is_empty()
            || !directory
                .components()
                .all(|c| matches!(c, Component::Normal(_)))
        {
            return Err("Sync recovery requires a contained destination.".into());
        }
        let dir = Path::new(dst).join(directory);
        let (state, _) =
            get_state_paths(&dir.to_string_lossy(), &profile, id, &normalize_path(src));
        let retired = dir.join(".cross-project-sync/retired").join(&record.id);
        if path_has_reparse_component(&retired) || path_has_reparse_component(Path::new(&state)) {
            return Err("Linked sync recovery location.".into());
        }
        if !preview && Path::new(&state).parent().is_some_and(Path::is_dir) {
            guards.push(enter_route_state_lock(&state)?);
        }
        for item in [&state, &get_scan_stamp_path(&state)?] {
            let file = Path::new(item);
            if !checked_file(file)? {
                continue;
            }
            if !test_sync_regular_leaf(item) {
                return Err("Unverified sync state file.".into());
            }
            if item == &state {
                let meta = read_or_create_settings_object(file)?;
                if meta.get("profileId").and_then(Value::as_str) != Some(&profile)
                    || meta.get("routeId").and_then(Value::as_str) != Some(id)
                    || !meta
                        .get("sourceRoot")
                        .and_then(Value::as_str)
                        .is_some_and(|s| paths_equal_platform(s, src))
                {
                    return Err("Sync state does not belong to selected route.".into());
                }
            }
            let leaf = file
                .file_name()
                .ok_or("Missing state file name.")?
                .to_string_lossy();
            moves.push((
                file.to_path_buf(),
                retired.join(format!("{leaf}-{}", uuid::Uuid::new_v4().simple())),
            ));
        }
    }
    *routes = kept;
    if routes.len() != before
        && let Some(lock) = lock
    {
        let mut moved: Vec<(PathBuf, PathBuf)> = Vec::new();
        let result = (|| -> Result<(), String> {
            for (from, to) in moves {
                fs::create_dir_all(to.parent().ok_or("Missing recovery folder.")?)
                    .map_err(|e| e.to_string())?;
                fs::rename(&from, &to).map_err(|e| e.to_string())?;
                moved.push((from, to));
            }
            lock.write_json_atomic(Value::Object(doc))?;
            Ok(())
        })();
        if let Err(e) = result {
            for (from, to) in moved.into_iter().rev() {
                fs::rename(to, from).map_err(|err| format!("{e}. Restore failed: {err}"))?;
            }
            return Err(e);
        }
    }
    Ok(())
}

#[cfg(test)]
mod boundary_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn sync_retirement_rejects_ambiguous_profile_routes_and_unsafe_paths() {
        let temp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let root = temp.path();
        let config = root.join("sync.json");
        let source = root.join("source");
        let destination = root.join("destination");
        fs::create_dir(&destination).unwrap();
        let record = InstallRecord {
            id: "record".into(),
            profile: "Main".into(),
            config_path: config.to_string_lossy().into_owned(),
            target_project_root: source.to_string_lossy().into_owned(),
            ..InstallRecord::default()
        };
        assert!(retire(&record, false, true).is_ok());
        assert!(retire(&record, true, true).unwrap_err().contains("Missing"));
        let route =
            json!({"id":"route","source":{"root":source},"destination":{"root":destination}});
        let duplicate_profiles =
            json!({"profiles":[{"id":"Main","routes":[route]},{"id":"Main","routes":[]}]});
        fs::write(&config, duplicate_profiles.to_string()).unwrap();
        assert!(
            retire(&record, false, true)
                .unwrap_err()
                .contains("Duplicate sync profile")
        );
        let duplicate_routes = json!({"profiles":[{"id":"Main","routes":[route,route]}]});
        fs::write(&config, duplicate_routes.to_string()).unwrap();
        assert!(
            retire(&record, false, true)
                .unwrap_err()
                .contains("Duplicate route")
        );
        assert_eq!(
            fs::read_to_string(&config).unwrap(),
            duplicate_routes.to_string()
        );
        let mut escaped = route.clone();
        escaped["destination"]["directory"] = json!("../outside");
        let invalid = json!({"profiles":[{"id":"Main","routes":[escaped]}]});
        fs::write(&config, invalid.to_string()).unwrap();
        assert!(
            retire(&record, true, true)
                .unwrap_err()
                .contains("contained destination")
        );
        let peer = json!({"id":"other","source":{"root":root.join("other")},"destination":{"root":destination}});
        let exact = json!({"profiles":[{"id":"Main","routes":[route,peer]},{"id":"main","routes":[route]}]});
        fs::write(&config, exact.to_string()).unwrap();
        retire(&record, false, false).unwrap();
        let updated: Value = serde_json::from_slice(&fs::read(config).unwrap()).unwrap();
        assert_eq!(updated["profiles"][0]["routes"], json!([peer]));
        assert_eq!(updated["profiles"][1]["routes"], json!([route]));
    }
}
