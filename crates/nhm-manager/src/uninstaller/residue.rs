//! Only exact operational leaves have a removal contract. Test, CI and session history survive.
use super::checked_file;
use crate::path_canonical::{canonical_path_key, paths_equal_platform};
use crate::registry::model::{
    InstallRecord, InstallRegistry, RegistryRecord, install_record_id_matches,
};
use nhm_core::{hash::short_hash, paths::normalize_path};
use std::path::{Path, PathBuf};

fn leaves(name: &str, root: &str) -> Result<Vec<String>, String> {
    let key = if matches!(
        name,
        "Test-Run-Guard" | "Test-Temp-Cleanup" | "Test-Completion-Check"
    ) {
        nhm_protocol::stop_ledger::get_local_project_key(&normalize_path(root))
    } else {
        short_hash(&normalize_path(root).to_lowercase())
    };
    let mut names = match name {
        "Ai-Memory-Check" => vec![format!("AiMemoryCheck-{key}.txt")],
        "Ai-Memory-Load" => vec![
            format!("AiMemoryLoad-{key}.txt"),
            format!("AiMemoryLoad-dd-{key}.txt"),
        ],
        "Cbm-Read-Check" => vec![format!("CbmReadCheck-{key}.txt")],
        "Cbm-Update-Check" => vec![
            format!("CbmUpdateCheck-{key}.txt"),
            format!("CbmUpdateCheck-gate-{key}.txt"),
        ],
        "Ci-Status-Check" => vec![
            format!("CiStatusCheck-Runner-{key}.txt"),
            format!("CiStatusCheck-Visibility-{key}.claims.json"),
        ],
        "Cloudflare-Deploy" => vec![format!("CloudflareDeploy-{key}.txt")],
        "Cross-Project-.ai-Knowledge-Sync" => vec![],
        "Dependabot-Check" => vec![],
        "Dependency-Version-Check" => vec![
            format!("DependencyVersionCheck-{key}.txt"),
            format!("DependencyVersionCheck-close-{key}.txt"),
        ],
        "Docs-Freshness-Check" => vec![
            format!("DocsFreshnessCheck-baseline-{key}.json"),
            format!("DocsFreshnessCheck-ack-{key}.json"),
            format!("DocsFreshnessCheck-pushdeny-{key}.txt"),
            format!("DocsFreshnessCheck-error-{key}.txt"),
        ],
        "Feature-Request-Check" => vec![
            format!("FeatureRequestCheck-prompt-{key}.txt"),
            format!("FeatureRequestCheck-gate-{key}.txt"),
        ],
        "Git-Sync-Check" => vec![format!("GitSyncCheck-{key}.txt")],
        "Github-Baseline-Check" => vec![
            format!("GithubBaselineCheck-badges-{key}.txt"),
            format!("GithubBaselineCheck-selfhosted-{key}.txt"),
        ],
        "Graph-Read-Check" => vec![format!("GraphReadCheck-prompt-{key}.txt")],
        "Graph-Update-Check" => vec![
            format!("GraphUpdateCheck-{key}.txt"),
            format!("GraphUpdateCheck-gate-{key}.txt"),
        ],
        "Ignore-Rules-Check" => vec![format!("IgnoreRulesCheck-rules-{key}.txt")],
        "Install-Location-Check" => vec![],
        "Large-File-Check" => vec![format!("LargeFileCheckBaseline-{key}.json")],
        "Mcp-Usage-Check" => vec![
            format!("McpUsageCheck-session-{key}.json"),
            format!("McpUsageCheck-gate-{key}.txt"),
            format!("McpUsageCheck-research-{key}.txt"),
            format!("McpUsageCheck-trigger-{key}.json"),
            format!("McpUsageCheck-operation-claude-{key}.claims.json"),
            format!("McpUsageCheck-operation-codex-{key}.claims.json"),
            format!("McpUsageCheck-gate-{key}.txt.claims.json"),
        ],
        "Rules-Check" => vec![
            format!("RulesCheck-typescript-{key}.json"),
            format!("RulesCheck-typescript-{key}.json.lock"),
            format!("RulesCheck-claude-{key}.txt"),
            format!("RulesCheck-close-claude-{key}.txt"),
            format!("RulesCheck-dd-claude-{key}.txt"),
            format!("RulesCheck-research-claude-{key}.claims.json"),
            format!("RulesCheck-close-claude-{key}.txt.claims.json"),
            format!("RulesCheck-language-claude-migration-{key}.json"),
            format!("RulesCheck-language-claude-language-{key}.json"),
            format!("RulesCheck-language-claude-new-project-{key}.json"),
            format!("RulesCheck-language-claude-platform-boundary-{key}.json"),
            format!("RulesCheck-codex-{key}.txt"),
            format!("RulesCheck-close-codex-{key}.txt"),
            format!("RulesCheck-dd-codex-{key}.txt"),
            format!("RulesCheck-research-codex-{key}.claims.json"),
            format!("RulesCheck-close-codex-{key}.txt.claims.json"),
            format!("RulesCheck-language-codex-migration-{key}.json"),
            format!("RulesCheck-language-codex-language-{key}.json"),
            format!("RulesCheck-language-codex-new-project-{key}.json"),
            format!("RulesCheck-language-codex-platform-boundary-{key}.json"),
        ],
        "Secrets-Check" => vec![
            format!("Secrets-Check-{key}.txt"),
            format!("Secrets-Check-Unused-{key}.txt"),
        ],
        "Session-Summary-Check" => {
            let stop = nhm_protocol::stop_ledger::get_stop_project_key(root);
            vec![
                format!("SessionSummary-{stop}.txt"),
                format!("SessionSummary-{stop}.txt.claims.json"),
            ]
        }
        "Skills-Check" => vec![
            format!("SkillsCheck-index-{key}.txt"),
            format!("SkillsCheck-close-{key}.txt"),
            format!("SkillsCheck-deepdebug-{key}.txt"),
            format!("SkillsCheck-prompt-{key}.txt"),
            format!("SkillsCheck-drift-{key}.txt.claims.json"),
            format!("SkillsCheck-research-claude-{key}.claims.json"),
            format!("SkillsCheck-research-codex-{key}.claims.json"),
            format!("SkillsCheck-close-{key}.txt.claims.json"),
            format!("SkillsCheck-deepdebug-{key}.txt.claims.json"),
            format!("SkillsCheck-prompt-{key}.txt.claims.json"),
        ],
        "Speckit-Check" => vec![
            format!("SpeckitCheck-{key}.txt"),
            format!("SpeckitCheck-refresh-{key}.txt"),
            format!("SpeckitCheck-gate-{key}.txt"),
            format!("SpeckitOrder-gate-{key}.txt"),
        ],
        "Synapse-Rules-Check" => vec![
            format!("SynapseRulesCheck-seen-{key}.json"),
            format!("SynapseRulesCheck-mid-{key}.txt"),
            format!("SynapseRulesCheck-gate-{key}.txt"),
        ],
        "Test-Completion-Check" => vec![],
        "Test-Plan-Check" => vec![format!("TestPlanCheck-{key}.json")],
        "Test-Run-Guard" => vec![
            format!("TestRunGuard-report-{key}.txt"),
            format!("TestRunGuard-config-{key}.txt"),
        ],
        "Test-Temp-Cleanup" => vec![format!("TestTempCleanup-result-{key}.json")],
        "Utf8-Encoding-Check" => vec![format!("Utf8EncodingCheck-{key}.json")],
        "Writing-Voice-Check" => vec![format!("WritingVoiceCheck-gate-{key}.txt")],
        _ => return Err("No complete removal contract for this hook.".into()),
    };
    let safe: String = name.chars().filter(char::is_ascii_alphanumeric).collect();
    names.push(format!("StopBlock-{safe}-{key}.txt"));
    if matches!(
        name,
        "Dependabot-Check" | "Github-Baseline-Check" | "Ci-Status-Check"
    ) && let Some(repo) = nhm_core::git_meta::get_git_hub_repository(root)
    {
        if name == "Dependabot-Check" {
            names.extend(nhm_hooks::dependabot_check::cooldown_filenames(
                root,
                &repo.repository,
            ));
            return Ok(names);
        }
        let hash = short_hash(&format!(
            "{}|{}",
            root.to_lowercase(),
            repo.repository.to_lowercase()
        ));
        names.push(match name {
            "Ci-Status-Check" => format!("CiStatusCheck-Auth-{hash}.json"),
            _ => format!("GithubBaselineCheck-{hash}.txt"),
        });
    }
    Ok(names)
}

fn shared(record: &InstallRecord, reg: &InstallRegistry, retiring: bool) -> bool {
    let name = &record.friendly_name;
    reg.installs
        .iter()
        .filter(|r| r.id() != record.id)
        .any(|r| {
            let (scope, root, hook, active, native) = match r {
                RegistryRecord::Managed(m) => (
                    &m.scope,
                    &m.target_project_root,
                    &m.friendly_name,
                    !m.installed_client_names().is_empty(),
                    m.native_git.as_ref(),
                ),
                RegistryRecord::Discovered(d) => (
                    &d.scope,
                    &d.target_project_root,
                    &d.friendly_name,
                    true,
                    None,
                ),
            };
            let same = !root.is_empty()
                && canonical_path_key(root) == canonical_path_key(&record.target_project_root);
            (active && name.eq_ignore_ascii_case(hook) && (scope == "global" || same))
                || (same
                    && !retiring
                    && native.is_some_and(|n| {
                        n.expected_stages.iter().any(|s| {
                            s.split(['/', '\\'])
                                .any(|part| part.eq_ignore_ascii_case(name))
                        })
                    }))
        })
}

pub(super) fn plan(
    record: &InstallRecord,
    reg: &InstallRegistry,
    retiring: bool,
    complete: bool,
) -> Result<Vec<PathBuf>, String> {
    let name = record.friendly_name.as_str();
    let root = record.target_project_root.as_str();
    if record.scope != "project"
        || !Path::new(root).is_dir()
        || !install_record_id_matches(record)
        || record.installed_client_names().is_empty()
        || (name == "Cross-Project-.ai-Knowledge-Sync" && record.hook_type != "Engine")
    {
        return Err("Complete removal requires a managed project installation.".into());
    }
    let state = if matches!(
        name,
        "Test-Run-Guard" | "Test-Temp-Cleanup" | "Test-Completion-Check"
    ) {
        Some(nhm_core::guarded_identity::state_dir(dirs::data_local_dir))
    } else {
        nhm_hooks::common::hookmaker_state_dir()
    }
    .filter(|p| p.is_absolute())
    .ok_or("Missing local state directory.")?;
    let mut names = leaves(name, root)?;
    if !complete {
        names.retain(|name| name.starts_with("TestTempCleanup-result-"));
    }
    if shared(record, reg, retiring) {
        return Ok(Vec::new());
    }
    if name == "Large-File-Check" {
        let mut values = std::collections::BTreeSet::from([800u32]);
        for client in record.installed_client_names() {
            let sub = record.clients[&client].as_ref().ok_or("Missing client")?;
            let dir = crate::installer::settings::client_runtime_root("project", root, &client)
                .ok_or("Unknown client")?;
            if !paths_equal_platform(&dir, &sub.runtime_root) {
                return Err("Unexpected runtime directory.".into());
            }
            let path = Path::new(&dir).join(name).join(".env");
            if checked_file(&path)?
                && let Ok(raw) = std::fs::read_to_string(path)
                && let Some(value) = nhm_hooks::common::parse_hook_env(&raw)
                    .get("LINE_THRESHOLD")
                    .and_then(|v| v.parse::<u32>().ok())
                    .filter(|n| (50..=100000).contains(n))
            {
                values.insert(value);
            }
        }
        for value in values {
            let hash = short_hash(&format!("{}|{value}", root.to_lowercase()));
            names.push(format!("LargeFileCheck-{hash}.txt"));
        }
    }
    if matches!(name, "Skills-Check" | "Cloudflare-Deploy") && state.is_dir() {
        let root = normalize_path(root).to_lowercase();
        let pattern = if name == "Skills-Check" {
            format!(
                r"^SkillsCheck-shortlist-{}-[a-f0-9]{{10}}[.]txt$",
                short_hash(&root)
            )
        } else {
            format!(
                r"^CloudflareDeploy-cooldown-{}-(?:claude|codex)-(?:[a-f0-9]{{40}}|[a-f0-9]{{64}})-[a-f0-9]{{64}}[.]txt$",
                nhm_core::repo_trust::get_repository_identity_hash(&root)
            )
        };
        let re = regex::Regex::new(&pattern).map_err(|e| e.to_string())?;
        for entry in std::fs::read_dir(&state).map_err(|e| e.to_string())? {
            let entry = entry.map_err(|e| e.to_string())?;
            if let Some(s) = entry.file_name().to_str().filter(|s| re.is_match(s)) {
                names.push(s.to_owned());
                if names.len() > 10000 {
                    return Err("State inventory too large.".into());
                }
            }
        }
    }
    let mut paths = Vec::new();
    for leaf in names {
        let path = state.join(leaf);
        if checked_file(&path)? {
            paths.push(path);
        }
    }
    Ok(paths)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dependabot_removal_selects_both_markers_only_for_the_installed_project() {
        let dir = tempfile::tempdir().unwrap();
        let repo = dir.path().join("Équipe");
        let git = repo.join(".git");
        std::fs::create_dir_all(git.join("refs/heads")).unwrap();
        std::fs::write(git.join("HEAD"), "ref: refs/heads/main\n").unwrap();
        std::fs::write(
            git.join("config"),
            "[remote \"origin\"]\n  url = https://github.com/Fixture/Project.git\n",
        )
        .unwrap();
        let root = repo.to_str().unwrap();
        let selected = leaves("Dependabot-Check", root).unwrap();
        let hash = short_hash(&format!("{}|fixture/project", root.to_ascii_lowercase()));
        for suffix in [".txt", ".limited.txt"] {
            assert!(selected.contains(&format!("DependabotCheck-{hash}{suffix}")));
        }
        let other = nhm_hooks::dependabot_check::cooldown_filenames(root, "Fixture/Other");
        assert!(other.iter().all(|file| !selected.contains(file)));
        assert_eq!(
            selected
                .iter()
                .filter(|name| name.starts_with("DependabotCheck-"))
                .count(),
            2
        );
    }

    #[test]
    fn catalog_has_exact_scoped_state_contracts() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().to_str().unwrap();
        for entry in crate::catalog::HOOK_CATALOG {
            let names = leaves(entry.internal_name, root).unwrap();
            assert!(names.iter().any(|name| name.starts_with("StopBlock-")));
            assert!(names.iter().all(|n| !n.contains(['/', '\\', '*'])));
        }
        assert!(leaves("custom", root).is_err());
    }
}
