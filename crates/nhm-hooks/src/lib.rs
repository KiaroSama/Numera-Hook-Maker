//! All 31 shipped Numera Hook Maker hooks and unified hook dispatcher.

use nhm_protocol::client::{ClientId, HookInput, HookOutput};

pub mod common;

// Wave 2A
pub mod ai_memory_check;
pub mod ai_memory_load;
pub mod docs_freshness_check;
pub mod feature_request_check;
pub mod session_summary_check;
pub mod writing_voice_check;

// Wave 2B
pub mod cross_project_sync;
pub mod ignore_rules_check;
pub mod install_location_check;
pub mod secrets_check;
pub mod utf8_encoding_check;

// Wave 2C
pub mod dependabot_check;
pub mod dependency_version_check;
pub mod large_file_check;
pub mod rules_check;
pub mod skills_check;
pub mod speckit_check;
pub mod synapse_rules_check;

// Wave 2D
pub mod cbm_read_check;
pub mod cbm_update_check;
pub mod graph_read_check;
pub mod graph_update_check;
pub mod mcp_usage_check;

// Wave 2E
pub mod cloudflare_deploy;
pub mod git_sync_check;
pub mod github_baseline_check;
pub mod test_completion_check;
pub mod test_plan_check;
pub mod test_run_guard;
pub mod test_temp_cleanup;

// Wave 3A
pub mod ci_status_check;

pub const HOOK_NAMES: &[&str] = &[
    "Ai-Memory-Check",
    "Ai-Memory-Load",
    "Cbm-Read-Check",
    "Cbm-Update-Check",
    "Ci-Status-Check",
    "Cloudflare-Deploy",
    "Cross-Project-.ai-Knowledge-Sync",
    "Dependabot-Check",
    "Dependency-Version-Check",
    "Docs-Freshness-Check",
    "Feature-Request-Check",
    "Git-Sync-Check",
    "Github-Baseline-Check",
    "Graph-Read-Check",
    "Graph-Update-Check",
    "Ignore-Rules-Check",
    "Install-Location-Check",
    "Large-File-Check",
    "Mcp-Usage-Check",
    "Rules-Check",
    "Secrets-Check",
    "Session-Summary-Check",
    "Skills-Check",
    "Speckit-Check",
    "Synapse-Rules-Check",
    "Test-Completion-Check",
    "Test-Plan-Check",
    "Test-Run-Guard",
    "Test-Temp-Cleanup",
    "Utf8-Encoding-Check",
    "Writing-Voice-Check",
];

pub fn dispatch_hook(
    hook_name: &str,
    input: &HookInput,
    client: Option<ClientId>,
) -> Result<HookOutput, String> {
    let key = hook_name.trim().to_ascii_lowercase();
    match key.as_str() {
        "ai-memory-check" => Ok(ai_memory_check::execute(input, client)),
        "ai-memory-load" => Ok(ai_memory_load::execute(input, client)),
        "cbm-read-check" => Ok(cbm_read_check::execute(input, client)),
        "cbm-update-check" => Ok(cbm_update_check::execute(input, client)),
        "ci-status-check" => Ok(ci_status_check::execute(input, client)),
        "cloudflare-deploy" => Ok(cloudflare_deploy::execute(input, client)),
        "cross-project-.ai-knowledge-sync" | "cross-project-ai-knowledge-sync" => {
            Ok(cross_project_sync::execute(input, client))
        }
        "dependabot-check" => Ok(dependabot_check::execute(input, client)),
        "dependency-version-check" => Ok(dependency_version_check::execute(input, client)),
        "docs-freshness-check" => Ok(docs_freshness_check::execute(input, client)),
        "feature-request-check" => Ok(feature_request_check::execute(input, client)),
        "git-sync-check" => Ok(git_sync_check::execute(input, client)),
        "github-baseline-check" => Ok(github_baseline_check::execute(input, client)),
        "graph-read-check" => Ok(graph_read_check::execute(input, client)),
        "graph-update-check" => Ok(graph_update_check::execute(input, client)),
        "ignore-rules-check" => Ok(ignore_rules_check::execute(input, client)),
        "install-location-check" => Ok(install_location_check::execute(input, client)),
        "large-file-check" => Ok(large_file_check::execute(input, client)),
        "mcp-usage-check" => Ok(mcp_usage_check::execute(input, client)),
        "rules-check" => Ok(rules_check::execute(input, client)),
        "secrets-check" => Ok(secrets_check::execute(input, client)),
        "session-summary-check" => Ok(session_summary_check::execute(input, client)),
        "skills-check" => Ok(skills_check::execute(input, client)),
        "speckit-check" => Ok(speckit_check::execute(input, client)),
        "synapse-rules-check" => Ok(synapse_rules_check::execute(input, client)),
        "test-completion-check" => Ok(test_completion_check::execute(input, client)),
        "test-plan-check" => Ok(test_plan_check::execute(input, client)),
        "test-run-guard" => Ok(test_run_guard::execute(input, client)),
        "test-temp-cleanup" => Ok(test_temp_cleanup::execute(input, client)),
        "utf8-encoding-check" => Ok(utf8_encoding_check::execute(input, client)),
        "writing-voice-check" => Ok(writing_voice_check::execute(input, client)),
        _ => Err(format!("Unknown hook '{hook_name}'")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatches_all_31_hooks() {
        assert_eq!(HOOK_NAMES.len(), 31);
        let input = HookInput::default();
        for name in HOOK_NAMES {
            assert!(
                dispatch_hook(name, &input, None).is_ok(),
                "failed to dispatch {name}"
            );
        }
        assert!(dispatch_hook("NonExistent-Hook", &input, None).is_err());
    }
}
