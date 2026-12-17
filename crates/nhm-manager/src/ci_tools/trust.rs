//! Exact-root repository owner approval CLI helper (`Set-RepositoryTrust`).

use crate::audit::ManagementAuditSession;
use nhm_core::repo_trust::{
    get_repository_approval_identity, set_repository_root_approval, test_repository_root_approval,
};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrustAction {
    Approve { owner_confirmed: bool },
    Revoke,
    Status,
}

/// Inspects, approves, or revokes exact-root repository owner trust without altering repo contents.
pub fn run_repository_trust(
    tool_root: &Path,
    project_root: &str,
    action: TrustAction,
) -> Result<String, (i32, String)> {
    let mut audit = ManagementAuditSession::start(tool_root, "Set-RepositoryTrust", None);

    let identity = get_repository_approval_identity(project_root).map_err(|e| {
        audit.write_event("trust-error", serde_json::json!({ "error": e }));
        (3, e)
    })?;

    let state = match action {
        TrustAction::Status => {
            if test_repository_root_approval(&identity) {
                "approved"
            } else {
                "not-approved"
            }
        }
        TrustAction::Approve { owner_confirmed } => {
            set_repository_root_approval(project_root, true, false, owner_confirmed).map_err(
                |e| {
                    audit.write_event("trust-error", serde_json::json!({ "error": e }));
                    (3, e)
                },
            )?;
            "approved"
        }
        TrustAction::Revoke => {
            set_repository_root_approval(project_root, false, true, false).map_err(|e| {
                audit.write_event("trust-error", serde_json::json!({ "error": e }));
                (3, e)
            })?;
            "revoked"
        }
    };

    let msg = format!(
        "Repository approval {state}; exact root={}. Global Git configuration and repository contents unchanged.",
        identity.root
    );
    audit.write_event(
        "trust-complete",
        serde_json::json!({ "state": state, "message": msg }),
    );
    Ok(msg)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn status_and_approve_require_owner_confirmation() {
        let tmp = TempDir::new().expect("temp");
        let tool_root = tmp.path().join("tool");
        let repo = tmp.path().join("repo");
        fs::create_dir_all(repo.join(".git")).expect(".git dir");
        fs::create_dir_all(&tool_root).expect("tool root");

        let repo_str = repo.to_string_lossy().into_owned();
        let err = run_repository_trust(
            &tool_root,
            &repo_str,
            TrustAction::Approve {
                owner_confirmed: false,
            },
        )
        .expect_err("must require owner_confirmed");
        assert_eq!(err.0, 3);
        assert!(err.1.contains("owner approval"));
    }
}
