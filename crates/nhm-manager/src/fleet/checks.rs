//! Native equivalents of Update-Fleet's selection and runtime checks.
use super::*;
use crate::registry::model::ClientSubrecord;
use std::fs;

#[derive(Debug, Default)]
pub struct FleetOptions {
    pub only_project: String,
    pub markers: Vec<FleetMarker>,
    pub compare: bool,
    pub log_path: Option<PathBuf>,
}

#[derive(Clone, Debug)]
pub struct FleetMarker {
    file: PathBuf,
    pattern: String,
}

impl std::str::FromStr for FleetMarker {
    type Err = String;
    fn from_str(spec: &str) -> Result<Self, String> {
        let text = spec.trim();
        let (file, pattern) = text.split_once(':').unwrap_or((text, ""));
        let file = file.trim().replace('\\', "/");
        if file.is_empty()
            || file.starts_with('/')
            || file.split('/').any(|c| c == "..")
            || (file.len() == 1
                && file.as_bytes()[0].is_ascii_alphabetic()
                && pattern.starts_with(['/', '\\']))
        {
            return Err("A marker needs a file relative to the hook runtime directory".into());
        }
        Ok(Self {
            file: PathBuf::from(file),
            pattern: pattern.to_owned(),
        })
    }
}

pub(super) fn selected(record: &InstallRecord, wanted: &str) -> bool {
    wanted.trim().is_empty()
        || record.scope == "project" && matches_project(&record.target_project_root, wanted)
}
pub(super) fn matches_project(project: &str, wanted: &str) -> bool {
    let root = project.trim_end_matches(['/', '\\']);
    if wanted.trim().is_empty() {
        return true;
    }
    if root.is_empty() {
        return false;
    }
    let wanted = wanted.trim().trim_end_matches(['/', '\\']);
    let matches = |s: &str| s.to_lowercase() == wanted.to_lowercase();
    if matches(root) || root.rsplit(['/', '\\']).next().is_some_and(matches) {
        return true;
    }
    let full = Path::new(wanted);
    if !full.is_absolute() {
        return false;
    }
    let mut path = PathBuf::new();
    for part in full.components() {
        match part {
            std::path::Component::ParentDir => {
                path.pop();
            }
            _ => path.push(part),
        }
    }
    path.to_string_lossy().to_lowercase() == root.to_lowercase()
}

fn contained_file(root: &Path, file: &Path) -> Option<PathBuf> {
    let root = root.canonicalize().ok()?;
    let path = root.join(file).canonicalize().ok()?;
    (path.starts_with(root) && path.is_file()).then_some(path)
}

fn missing_marker(sub: &ClientSubrecord, markers: &[FleetMarker]) -> bool {
    if markers.is_empty() {
        return false;
    }
    let Some(dir) = Path::new(&sub.runtime_script)
        .parent()
        .filter(|p| p.is_absolute())
    else {
        return true;
    };
    markers.iter().any(|marker| {
        let Some(path) = contained_file(dir, &marker.file) else {
            return true;
        };
        !marker.pattern.is_empty()
            && !fs::read_to_string(path).is_ok_and(|text| text.contains(&marker.pattern))
    })
}

pub(super) fn check_markers(item: &mut FleetRecordEval, markers: &[FleetMarker]) {
    if markers.is_empty()
        || matches!(
            item.eval.state,
            RecordUpdateState::Unreachable | RecordUpdateState::Skipped
        )
    {
        return;
    }
    for id in item.record.installed_client_names() {
        if !item.eval.clients_to_repair.contains(&id)
            && item.record.clients[&id]
                .as_ref()
                .is_some_and(|sub| missing_marker(sub, markers))
        {
            item.eval.clients_to_repair.push(id);
            item.eval.state = RecordUpdateState::Stale;
            item.eval.detail = "runtime marker missing".into();
        }
    }
}

fn runtime_matches(sub: &ClientSubrecord, binary: &Path) -> bool {
    let script = Path::new(&sub.runtime_script);
    if sub.installed_manifest.is_empty() {
        // Native registrations point straight at the managed executable.
        return script.is_file()
            && (script == binary
                || (fs::read(script)
                    .ok()
                    .zip(fs::read(binary).ok())
                    .is_some_and(|(a, b)| a == b)));
    }
    let root = Path::new(&sub.runtime_root);
    root.is_absolute()
        && sub.installed_manifest.iter().all(|entry| {
            contained_file(root, Path::new(&entry.path.replace('\\', "/")))
                .and_then(|path| fs::read(path).ok())
                .is_some_and(|bytes| {
                    nhm_core::hash::sha256_hex(&bytes).eq_ignore_ascii_case(&entry.hash)
                })
        })
}

pub(super) fn verify(
    evals: &[FleetRecordEval],
    tool_root: &Path,
    summary: &mut FleetSummary,
    compare: bool,
) {
    let binary = resolve_binary_command_path(Some(tool_root));
    for item in evals {
        if matches!(
            item.eval.state,
            RecordUpdateState::Unreachable | RecordUpdateState::Skipped
        ) {
            continue;
        }
        for id in item.record.installed_client_names() {
            let drift = item.eval.clients_to_repair.contains(&id)
                || (item.eval.missing_bridges && id != "codex");
            if drift
                || (compare
                    && item.record.clients[&id]
                        .as_ref()
                        .is_none_or(|sub| !runtime_matches(sub, Path::new(&binary))))
            {
                summary.mismatched += 1;
                summary.errors.push(format!(
                    "{} / {id} / {}: {}",
                    item.record.target_project_root,
                    item.record.friendly_name,
                    if drift {
                        item.eval.detail.as_str()
                    } else {
                        "installed runtime differs or is missing"
                    }
                ));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::model::ManifestEntry;

    #[test]
    fn selectors_normalize_absolute_paths_and_reject_marker_escapes() {
        for invalid in ["", ":text", "C:\\escape", "/abs", "../bad", "sub\\..\\bad"] {
            assert!(invalid.parse::<FleetMarker>().is_err(), "{invalid}");
        }
        let folder = tempfile::tempdir().unwrap();
        let root = folder.path().join("Project");
        let name = root.to_str().unwrap();
        assert!(matches_project(
            name,
            folder.path().join("other/../project").to_str().unwrap()
        ));
        assert!(matches_project(name, "PROJECT/"));
        assert!(!matches_project("", "foo"));
        assert!(!matches_project(name, "other/project"));
        let markers = ["version.txt".parse().unwrap()];
        assert!(missing_marker(&ClientSubrecord::default(), &markers));
        #[cfg(unix)]
        {
            fs::create_dir(&root).unwrap();
            let external = folder.path().join("secret");
            fs::write(&external, "v1").unwrap();
            std::os::unix::fs::symlink(external, root.join("version.txt")).unwrap();
            let sub = ClientSubrecord {
                runtime_script: root.join("hook").display().to_string(),
                ..Default::default()
            };
            assert!(missing_marker(&sub, &markers));
        }
    }

    #[test]
    fn compare_checks_copied_binaries_and_every_legacy_manifest_entry() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("binary");
        let script = dir.path().join("hook.ps1");
        let mut sub = ClientSubrecord {
            runtime_root: dir.path().display().to_string(),
            runtime_script: script.display().to_string(),
            ..Default::default()
        };
        fs::write(&bin, "original").unwrap();
        assert!(!runtime_matches(&sub, &bin));
        fs::copy(&bin, &script).unwrap();
        assert!(runtime_matches(&sub, &bin));
        fs::write(&script, "changed").unwrap();
        assert!(!runtime_matches(&sub, &bin));
        sub.installed_manifest.push(ManifestEntry {
            path: "hook.ps1".into(),
            hash: nhm_core::hash::sha256_hex(b"original").to_uppercase(),
        });
        assert!(!runtime_matches(&sub, &bin));
        fs::write(&script, "original").unwrap();
        assert!(runtime_matches(&sub, &bin));
        sub.installed_manifest.push(ManifestEntry {
            path: "missing".into(),
            hash: String::new(),
        });
        assert!(!runtime_matches(&sub, &bin));
    }
}
