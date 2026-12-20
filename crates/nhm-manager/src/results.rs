//! Structured install/uninstall component outcomes and overall verdict calculation.

use crate::capability::client_ids;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum ComponentStatus {
    Ok,
    Failed,
    Skipped,
    TrackingFailed,
}

impl ComponentStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Failed => "failed",
            Self::Skipped => "skipped",
            Self::TrackingFailed => "trackingFailed",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OverallResult {
    Ok,
    Partial,
    Failed,
}

impl OverallResult {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Partial => "partial",
            Self::Failed => "failed",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ComponentOutcome {
    pub component: String,
    pub status: ComponentStatus,
    pub reason: String,
    pub message: String,
    pub at_utc: String,
}

#[derive(Debug, Default, Clone)]
pub struct ResultAccumulator {
    entries: Vec<ComponentOutcome>,
}

impl ResultAccumulator {
    pub fn set(
        &mut self,
        component: &str,
        status: ComponentStatus,
        reason_code: &str,
        message: &str,
    ) {
        let entry = ComponentOutcome {
            component: component.to_owned(),
            status,
            reason: reason_code.to_owned(),
            message: message.to_owned(),
            at_utc: Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
        };
        if let Some(slot) = self.entries.iter_mut().find(|e| e.component == component) {
            *slot = entry;
        } else {
            self.entries.push(entry);
        }
    }

    pub fn entries(&self) -> &[ComponentOutcome] {
        &self.entries
    }

    /// Single authoritative calculation of overall install/uninstall outcome.
    ///
    /// Only client components count as landed installation targets; bookkeeping
    /// components (`registry`, `nativeGit`) never mask a total client failure.
    pub fn overall(&self) -> OverallResult {
        let failed = self
            .entries
            .iter()
            .any(|e| e.status == ComponentStatus::Failed);
        let tracking_failed = self
            .entries
            .iter()
            .any(|e| e.status == ComponentStatus::TrackingFailed);
        let degraded = self.entries.iter().any(|e| {
            e.status == ComponentStatus::Ok
                && (e.reason == "degraded" || e.reason == "postRegistrationError")
        });
        let known_clients = client_ids();
        let ok_clients = self.entries.iter().any(|e| {
            e.status == ComponentStatus::Ok && known_clients.contains(&e.component.as_str())
        });

        if failed && !ok_clients {
            OverallResult::Failed
        } else if failed || tracking_failed || degraded {
            OverallResult::Partial
        } else {
            OverallResult::Ok
        }
    }

    /// Best-effort result-file emission; a result-file write failure never fails the install.
    pub fn write_to_path(&self, result_path: Option<&Path>) -> OverallResult {
        self.write_report(result_path, None)
    }

    pub fn write_uninstall(&self, path: Option<&Path>, id: &str, preview: bool) -> OverallResult {
        self.write_report(path, Some((id, preview)))
    }

    fn write_report(
        &self,
        result_path: Option<&Path>,
        removal: Option<(&str, bool)>,
    ) -> OverallResult {
        let overall = self.overall();
        let Some(path) = result_path else {
            return overall;
        };
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            let _ = fs::create_dir_all(parent);
        }
        let mut doc = json!({
            "schema": 1,
            "overall": overall.as_str(),
            "components": self.entries,
            "atUtc": Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Nanos, true),
        });
        if let Some((id, dry_run)) = removal {
            doc["recordId"] = json!(id);
            doc["dryRun"] = json!(dry_run);
            // Never clobber settings or an existing file via the report option.
            if !crate::path_canonical::path_has_reparse_component(path)
                && let Ok(file) = fs::File::create_new(path)
            {
                let _ = serde_json::to_writer_pretty(file, &doc);
            }
        } else if let Ok(text) = serde_json::to_string_pretty(&doc) {
            let _ = fs::write(path, text);
        }
        overall
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_ok_does_not_turn_all_client_failures_into_partial() {
        let mut acc = ResultAccumulator::default();
        acc.set("registry", ComponentStatus::Ok, "", "");
        acc.set("claude", ComponentStatus::Failed, "writeError", "boom");
        assert_eq!(acc.overall(), OverallResult::Failed);
    }

    #[test]
    fn partial_when_one_client_succeeds_and_tracking_fails() {
        let mut acc = ResultAccumulator::default();
        acc.set("claude", ComponentStatus::Ok, "", "");
        acc.set(
            "registry",
            ComponentStatus::TrackingFailed,
            "lockTimeout",
            "busy",
        );
        assert_eq!(acc.overall(), OverallResult::Partial);
    }
}
