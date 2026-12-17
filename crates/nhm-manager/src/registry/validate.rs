//! Managed install-record validation and canonical path resolution.

use crate::capability::get_client_capability;
use crate::path_canonical::trim_trailing_dir_sep;
use crate::registry::model::{InstallRecord, MANAGED_RECORD_SCHEMA_VERSION};
use nhm_core::paths::normalize_path;
use regex::Regex;
use std::path::Path;
use std::sync::OnceLock;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationVerdict {
    pub ok: bool,
    pub reason: String,
}

impl ValidationVerdict {
    pub fn ok() -> Self {
        Self {
            ok: true,
            reason: String::new(),
        }
    }

    pub fn fail(reason: impl Into<String>) -> Self {
        Self {
            ok: false,
            reason: reason.into(),
        }
    }
}

/// Normalizes a filesystem path or returns `None` when the input is blank or unparseable.
pub fn get_canonical_path_or_null(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.contains('\0') {
        return None;
    }
    let norm = normalize_path(trimmed);
    if norm.trim().is_empty() {
        return None;
    }
    Some(trim_trailing_dir_sep(&norm))
}

/// Derives the canonical client settings file path from the client capability table.
pub fn get_canonical_client_settings_path(
    client_name: &str,
    scope: &str,
    target_project_root: &str,
) -> Option<String> {
    let cap = get_client_capability(client_name).ok()?;
    let base = if scope.eq_ignore_ascii_case("project") {
        let trimmed = target_project_root.trim();
        if trimmed.is_empty() {
            return None;
        }
        Path::new(trimmed).to_path_buf()
    } else if scope.eq_ignore_ascii_case("global") {
        dirs::home_dir()?
    } else {
        return None;
    };

    let rel = if scope.eq_ignore_ascii_case("project") {
        cap.project_registration
    } else {
        cap.global_registration
    };
    let joined = base.join(rel);
    get_canonical_path_or_null(&joined.to_string_lossy())
}

pub fn is_valid_sha256_hex(raw: &str) -> bool {
    static RE: OnceLock<Option<Regex>> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"^[0-9a-fA-F]{64}$").ok())
        .as_ref()
        .is_some_and(|re| re.is_match(raw.trim()))
}

pub fn validate_managed_record(record: &InstallRecord) -> ValidationVerdict {
    if record.record_type == "discovered" {
        return ValidationVerdict::fail("record is a discovered record, not a managed install");
    }
    if record.schema > MANAGED_RECORD_SCHEMA_VERSION {
        return ValidationVerdict::fail(format!(
            "record uses unsupported schema version {} (max {})",
            record.schema, MANAGED_RECORD_SCHEMA_VERSION
        ));
    }
    if record.schema < MANAGED_RECORD_SCHEMA_VERSION {
        return ValidationVerdict::fail(format!(
            "record uses old schema version {} and needs migration",
            record.schema
        ));
    }
    if record.id.trim().is_empty() {
        return ValidationVerdict::fail("managed record missing id");
    }
    if record.friendly_name.trim().is_empty() {
        return ValidationVerdict::fail("managed record missing friendlyName");
    }
    if !matches!(record.scope.as_str(), "project" | "global") {
        return ValidationVerdict::fail(format!("managed record invalid scope '{}'", record.scope));
    }
    if record.scope == "project"
        && get_canonical_path_or_null(&record.target_project_root).is_none()
    {
        return ValidationVerdict::fail("project-scoped managed record missing targetProjectRoot");
    }

    for (client_name, maybe_sub) in &record.clients {
        let Some(sub) = maybe_sub else {
            continue;
        };
        if !sub.installed {
            continue;
        }
        if get_canonical_path_or_null(&sub.settings_path).is_none() {
            return ValidationVerdict::fail(format!(
                "managed client '{client_name}' has invalid settingsPath"
            ));
        }
        if sub.events.is_empty() {
            return ValidationVerdict::fail(format!(
                "managed client '{client_name}' has empty events array"
            ));
        }
        for entry in &sub.installed_manifest {
            if entry.path.trim().is_empty() || !is_valid_sha256_hex(&entry.hash) {
                return ValidationVerdict::fail(format!(
                    "managed client '{client_name}' has malformed manifest entry"
                ));
            }
        }
    }

    if let Some(ref native) = record.native_git {
        if native.installed && get_canonical_path_or_null(&native.wrapper_path).is_none() {
            return ValidationVerdict::fail("managed nativeGit record missing wrapperPath");
        }
        for stage in &native.expected_stages {
            if stage.trim().is_empty() {
                return ValidationVerdict::fail("managed nativeGit expectedStages has empty entry");
            }
        }
    }

    ValidationVerdict::ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::registry::model::{ClientSubrecord, InstallRecord};

    #[test]
    fn validates_basic_managed_record() {
        let mut rec = InstallRecord {
            id: "0123456789".to_owned(),
            schema: 2,
            friendly_name: "Secrets-Check".to_owned(),
            scope: "project".to_owned(),
            target_project_root: "g:/tmp/proj".to_owned(),
            record_type: "managed".to_owned(),
            ..InstallRecord::default()
        };
        rec.clients.insert(
            "claude".to_owned(),
            Some(ClientSubrecord {
                settings_path: "g:/tmp/proj/.claude/settings.local.json".to_owned(),
                events: vec!["PreToolUse".to_owned()],
                ..ClientSubrecord::default()
            }),
        );
        assert!(validate_managed_record(&rec).ok);
    }
}
