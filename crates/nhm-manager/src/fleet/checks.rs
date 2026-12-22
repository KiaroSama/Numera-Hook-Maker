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
    if wanted.trim().is_empty() {
        return true;
    }
    let root = Path::new(project);
    let wanted = Path::new(wanted.trim());
    let matches = |s: &Path| {
        if cfg!(windows) {
            Path::new(&s.to_string_lossy().to_lowercase())
                == Path::new(&wanted.to_string_lossy().to_lowercase())
        } else {
            s == wanted
        }
    };
    if matches(root)
        || root
            .file_name()
            .is_some_and(|name| matches(Path::new(name)))
    {
        return true;
    }
    let full = wanted;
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
    crate::path_canonical::paths_equal_platform(&path.to_string_lossy(), &root.to_string_lossy())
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

#[derive(Clone, Debug, Default, serde::Serialize)]
pub struct Comparison {
    pub registrations: usize,
    pub files: usize,
    pub missing: usize,
    pub different: usize,
    pub errors: usize,
}

impl Comparison {
    fn differences(&self) -> usize {
        self.missing + self.different + self.errors
    }

    fn check(&mut self, sub: &ClientSubrecord, binary: &Path, hook: &str) -> bool {
        self.registrations += 1;
        let before = self.differences();
        if sub.installed_manifest.is_empty() {
            self.files += 1;
            let script = Path::new(&sub.runtime_script);
            if !script.is_file() {
                self.missing += 1;
            } else if script != binary {
                match (fs::read(script), fs::read(binary)) {
                    (Ok(a), Ok(b)) => self.different += usize::from(a != b),
                    _ => self.errors += 1,
                }
            }
        } else {
            self.check_manifest(sub, hook);
        }
        self.differences() == before
    }

    fn check_manifest(&mut self, sub: &ClientSubrecord, hook: &str) {
        let root = Path::new(&sub.runtime_root);
        if !root.is_absolute() {
            self.errors += 1;
            return;
        }
        let mut expected = HashSet::new();
        for entry in &sub.installed_manifest {
            self.files += 1;
            let relative = PathBuf::from(entry.path.replace('\\', "/"));
            if let Some(file) = contained_file(root, &relative) {
                match fs::read(file) {
                    Ok(bytes) => {
                        self.different += usize::from(
                            !nhm_core::hash::sha256_hex(&bytes).eq_ignore_ascii_case(&entry.hash),
                        )
                    }
                    Err(_) => self.errors += 1,
                }
            } else {
                self.missing += 1;
            }
            expected.insert(relative);
        }
        // Legacy installs own one hook folder, never adjacent hooks or user settings.
        if hook.is_empty() || Path::new(hook).file_name() != Some(hook.as_ref()) {
            return;
        }
        let dir = root.join(hook);
        if !dir.is_dir() || dir.is_symlink() {
            return;
        }
        for entry in walkdir::WalkDir::new(&dir).follow_root_links(false) {
            let Ok(entry) = entry else {
                self.errors += 1;
                continue;
            };
            if !entry.file_type().is_file()
                || expected.contains(entry.path().strip_prefix(root).unwrap_or(entry.path()))
            {
                continue;
            }
            if entry.depth() == 1 {
                let name = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if name == ".env"
                    || (hook == "Ci-Status-Check"
                        && matches!(name.as_str(), "_ci-policy.json" | "_docs-policy.json"))
                {
                    continue;
                }
            }
            self.different += 1;
        }
    }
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
            let different = compare
                && item.record.clients[&id].as_ref().is_some_and(|sub| {
                    let project = if item.record.scope == "global" {
                        "<global>"
                    } else {
                        &item.record.target_project_root
                    };
                    !summary
                        .comparison
                        .entry(project.to_owned())
                        .or_default()
                        .check(sub, Path::new(&binary), &item.record.friendly_name)
                });
            if drift || different {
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
            folder.path().join("other/../Project").to_str().unwrap()
        ));
        assert!(matches_project(name, "Project/"));
        assert_eq!(matches_project(name, "PROJECT/"), cfg!(windows));
        assert!(matches_project(name, &format!("{name}/")));
        assert!(matches_project("/", "/"));
        assert!(!matches_project(name, "/"));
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
        assert!(!Comparison::default().check(&sub, &bin, ""));
        fs::copy(&bin, &script).unwrap();
        assert!(Comparison::default().check(&sub, &bin, ""));
        fs::write(&script, "changed").unwrap();
        assert!(!Comparison::default().check(&sub, &bin, ""));
        sub.installed_manifest.push(ManifestEntry {
            path: "hook.ps1".into(),
            hash: nhm_core::hash::sha256_hex(b"original").to_uppercase(),
        });
        assert!(!Comparison::default().check(&sub, &bin, ""));
        fs::write(&script, "original").unwrap();
        assert!(Comparison::default().check(&sub, &bin, ""));
        sub.installed_manifest.push(ManifestEntry {
            path: "missing".into(),
            hash: String::new(),
        });
        assert!(!Comparison::default().check(&sub, &bin, ""));
    }

    #[test]
    fn manifest_totals_include_unexpected_files_but_exclude_user_configuration() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("Ci-Status-Check");
        fs::create_dir_all(dir.join("nested")).unwrap();
        for file in [
            ".env",
            "_ci-policy.json",
            "_docs-policy.json",
            "hook.ps1",
            "other.ps1",
            "nested/.env",
        ] {
            fs::write(dir.join(file), "content").unwrap();
        }
        fs::write(tmp.path().join("sibling"), "other").unwrap();
        let sub = ClientSubrecord {
            runtime_root: tmp.path().display().to_string(),
            installed_manifest: vec![
                ManifestEntry {
                    path: "Ci-Status-Check/hook.ps1".into(),
                    hash: nhm_core::hash::sha256_hex(b"content"),
                },
                ManifestEntry {
                    path: "Ci-Status-Check/missing.ps1".into(),
                    hash: String::new(),
                },
            ],
            ..Default::default()
        };
        let mut c = Comparison::default();
        assert!(!c.check(&sub, tmp.path(), "Ci-Status-Check"));
        assert_eq!((c.files, c.different, c.missing, c.errors), (2, 2, 1, 0));
    }
}

#[cfg(test)]
mod tests_project_selector {
    use super::*;
    #[test]
    fn regression_case_sensitive_selector() {
        assert!(matches_project("root/Case", "Case"));
        assert_eq!(matches_project("root/Case", "case"), cfg!(windows));
        assert!(!matches_project("root/Case", "sibling"));
        assert!(matches_project("root/Case", ""));
    }
}
