//! Canonical built-in hook catalog, expected matchers, and versioned event migrations.
//!
//! Single static source of truth embedded into the `Numera Hook Maker` binary so
//! installer, updater, relocator, wizard, and status checks require zero `.ps1`
//! source files on disk after cutover.

use crate::capability::DEFAULT_HOOK_TIMEOUT_SECONDS;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookTimingWhen {
    Pre,
    Post,
    Both,
}

impl HookTimingWhen {
    pub fn tag(self) -> &'static str {
        match self {
            Self::Pre => "[pre-task]",
            Self::Post => "[post-task]",
            Self::Both => "[pre+post-task]",
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct HookCatalogEntry {
    pub internal_name: &'static str,
    pub order: u32,
    pub label: &'static str,
    pub when: HookTimingWhen,
    pub description: &'static str,
    pub recommended_events: &'static [&'static str],
    pub explicit_timeout_seconds: Option<u64>,
    pub is_sync_engine: bool,
    pub supports_native_pre_push: bool,
}

#[derive(Debug, Clone, Copy)]
pub struct EventMigrationRule {
    pub version: u32,
    pub hook: &'static str,
    pub from: &'static [&'static str],
    pub reason: &'static str,
}

pub const SHELL_ONLY_TOOL_HOOKS: &[&str] = &[
    "Git-Sync-Check",
    "Install-Location-Check",
    "Docs-Freshness-Check",
    "Test-Run-Guard",
];

pub const MCP_USAGE_PRETOOL_MATCHER: &str = r"^(mcp__(Scrapling[-_]?Server|plugin_slint_slint-(?:docs|preview)__|Numera-Gen-mcp__|(plugin_[A-Za-z0-9_.\-]*_)?([Pp]laywright|rust[-_]?anything|fast[-_]?anything)|[A-Za-z0-9_.\-]*(computer[-_]?use|[Aa]gent[-_]?[Dd]esktop))|computer$|Edit$|Write$|MultiEdit$)";

pub const INSTALLED_EVENT_MIGRATIONS: &[EventMigrationRule] = &[
    EventMigrationRule {
        version: 1,
        hook: "Session-Summary-Check",
        from: &["Stop", "SubagentStop"],
        reason: "the retired closing-only default; it never delivers the pre-task summary requirement",
    },
    EventMigrationRule {
        version: 2,
        hook: "Session-Summary-Check",
        from: &["SessionStart", "UserPromptSubmit"],
        reason: "the prior shipped default delivered policy but never invoked the silent publication observer",
    },
    EventMigrationRule {
        version: 3,
        hook: "Git-Sync-Check",
        from: &["SessionStart", "Stop", "SubagentStop"],
        reason: "the prior shipped default had no PreToolUse, so the side-branch and push-once reminders never ran",
    },
    EventMigrationRule {
        version: 4,
        hook: "Skills-Check",
        from: &["SessionStart", "UserPromptSubmit", "Stop"],
        reason: "the prior shipped default had no SubagentStop, so a subagent closing never named the skills it used",
    },
    EventMigrationRule {
        version: 5,
        hook: "Rules-Check",
        from: &["SessionStart", "UserPromptSubmit"],
        reason: "the prior shipped default had no Stop, so the closing rules confirmation never ran",
    },
    EventMigrationRule {
        version: 6,
        hook: "Mcp-Usage-Check",
        from: &["SessionStart", "UserPromptSubmit"],
        reason: "the prior shipped default had no Stop, so the closing MCP used line was never checked",
    },
    EventMigrationRule {
        version: 7,
        hook: "Dependency-Version-Check",
        from: &["SessionStart", "UserPromptSubmit"],
        reason: "the prior shipped default had no Stop, so an unanswered finding was never checked at the end",
    },
    EventMigrationRule {
        version: 8,
        hook: "Utf8-Encoding-Check",
        from: &["SessionStart", "Stop"],
        reason: "the prior shipped default had no SubagentStop, so subagent edits were never validated",
    },
    EventMigrationRule {
        version: 9,
        hook: "Synapse-Rules-Check",
        from: &["SessionStart", "Stop", "SubagentStop"],
        reason: "the prior shipped default had no UserPromptSubmit, so the once-per-session mid-session reminder never reached the agent",
    },
    EventMigrationRule {
        version: 10,
        hook: "Docs-Freshness-Check",
        from: &["SessionStart", "Stop"],
        reason: "the prior shipped default had no PreToolUse, so the documentation review arrived only after the push and its CI run",
    },
    EventMigrationRule {
        version: 11,
        hook: "Speckit-Check",
        from: &["SessionStart", "UserPromptSubmit"],
        reason: "the prior shipped default had no Stop, so a multi-file change that skipped the Spec Kit chain was never caught",
    },
    EventMigrationRule {
        version: 12,
        hook: "Mcp-Usage-Check",
        from: &["SessionStart", "UserPromptSubmit", "Stop", "SubagentStop"],
        reason: "the prior shipped default had no PreToolUse, so mid-turn MCP pairing and carryover notices arrived only at Stop after the turn ended",
    },
    EventMigrationRule {
        version: 13,
        hook: "Test-Run-Guard",
        from: &["PreToolUse", "PostToolUse"],
        reason: "the prior shipped default had no UserPromptSubmit, so ::allow-local-ci conversation consent was not persisted before PreToolUse",
    },
];

pub const HOOK_CATALOG: &[HookCatalogEntry] = &[
    HookCatalogEntry {
        internal_name: "Cross-Project-.ai-Knowledge-Sync",
        order: 1,
        label: "Cross-Project-.ai-Knowledge-Sync",
        when: HookTimingWhen::Pre,
        description: "syncs shared .ai knowledge across configured project pairs",
        recommended_events: &["SessionStart", "UserPromptSubmit"],
        explicit_timeout_seconds: None,
        is_sync_engine: true,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Ai-Memory-Check",
        order: 2,
        label: "Ai-Context-Check",
        when: HookTimingWhen::Post,
        description: "reminds to update relevant .ai context files when stale",
        recommended_events: &["Stop"],
        explicit_timeout_seconds: None,
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Ai-Memory-Load",
        order: 3,
        label: "Ai-Context-Load",
        when: HookTimingWhen::Pre,
        description: "loads the .ai context router and file index before work",
        recommended_events: &["SessionStart", "UserPromptSubmit"],
        explicit_timeout_seconds: None,
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Ci-Status-Check",
        order: 4,
        label: "Ci-Status-Check",
        when: HookTimingWhen::Post,
        description: "verifies hosted CI on the exact pushed commit; quiet wait",
        recommended_events: &["Stop"],
        explicit_timeout_seconds: None,
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Dependabot-Check",
        order: 5,
        label: "Dependabot-Check",
        when: HookTimingWhen::Pre,
        description: "reports pending Dependabot pull requests",
        recommended_events: &["SessionStart"],
        explicit_timeout_seconds: None,
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Github-Baseline-Check",
        order: 6,
        label: "Github-Baseline-Check",
        when: HookTimingWhen::Pre,
        description: "checks .github CI/dependabot setup and README badges",
        recommended_events: &["SessionStart"],
        explicit_timeout_seconds: None,
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Git-Sync-Check",
        order: 7,
        label: "Git-Sync-Check",
        when: HookTimingWhen::Both,
        description: "checks remote sync, branch status and commit identity",
        recommended_events: &["SessionStart", "PreToolUse", "Stop", "SubagentStop"],
        explicit_timeout_seconds: None,
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Feature-Request-Check",
        order: 8,
        label: "Feature-Request-Check",
        when: HookTimingWhen::Both,
        description: "runs the grilling chain for feature requests",
        recommended_events: &["UserPromptSubmit", "Stop", "SubagentStop"],
        explicit_timeout_seconds: Some(45),
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Speckit-Check",
        order: 9,
        label: "Speckit-Check",
        when: HookTimingWhen::Both,
        description: "route the task through Spec Kit before writing code",
        recommended_events: &["SessionStart", "UserPromptSubmit", "Stop"],
        explicit_timeout_seconds: Some(45),
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Cbm-Read-Check",
        order: 10,
        label: "Cbm-Read-Check",
        when: HookTimingWhen::Pre,
        description: "query the Codebase Memory index before browsing files",
        recommended_events: &["SessionStart", "UserPromptSubmit"],
        explicit_timeout_seconds: Some(30),
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Cbm-Update-Check",
        order: 11,
        label: "Cbm-Update-Check",
        when: HookTimingWhen::Post,
        description: "requires index_repository after 3+ edited files",
        recommended_events: &["Stop", "SubagentStop"],
        explicit_timeout_seconds: Some(45),
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Docs-Freshness-Check",
        order: 12,
        label: "Docs-Freshness-Check",
        when: HookTimingWhen::Both,
        description: "checks tracked docs after changes; requires ack",
        recommended_events: &["SessionStart", "PreToolUse", "Stop"],
        explicit_timeout_seconds: None,
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Graph-Read-Check",
        order: 13,
        label: "Graph-Read-Check",
        when: HookTimingWhen::Pre,
        description: "suggests graphify queries when a graph fits the task",
        recommended_events: &["SessionStart", "UserPromptSubmit"],
        explicit_timeout_seconds: None,
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Graph-Update-Check",
        order: 14,
        label: "Graph-Update-Check",
        when: HookTimingWhen::Post,
        description: "requires graphify update after 3+ edited files",
        recommended_events: &["Stop"],
        explicit_timeout_seconds: None,
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Large-File-Check",
        order: 15,
        label: "Large-File-Check",
        when: HookTimingWhen::Both,
        description: "small-files policy + oversized-file scan",
        recommended_events: &["SessionStart", "Stop"],
        explicit_timeout_seconds: None,
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Mcp-Usage-Check",
        order: 16,
        label: "Mcp-Usage-Check",
        when: HookTimingWhen::Both,
        description: "MCP and research-first reminders; \"MCP used:\" at end",
        recommended_events: &[
            "SessionStart",
            "UserPromptSubmit",
            "PreToolUse",
            "Stop",
            "SubagentStop",
        ],
        explicit_timeout_seconds: Some(30),
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Rules-Check",
        order: 17,
        label: "Rules-Check",
        when: HookTimingWhen::Both,
        description: "routes rules and language choices; confirms at the end",
        recommended_events: &["SessionStart", "UserPromptSubmit", "Stop", "SubagentStop"],
        explicit_timeout_seconds: Some(45),
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Skills-Check",
        order: 18,
        label: "Skills-Check",
        when: HookTimingWhen::Both,
        description: "finds provider-aware skills, and names those used",
        recommended_events: &["SessionStart", "UserPromptSubmit", "Stop", "SubagentStop"],
        explicit_timeout_seconds: Some(60),
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Secrets-Check",
        order: 19,
        label: "Secrets-Check",
        when: HookTimingWhen::Both,
        description: "keeps secrets.md accurate and checks for leaks",
        recommended_events: &["SessionStart", "Stop"],
        explicit_timeout_seconds: None,
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Ignore-Rules-Check",
        order: 20,
        label: "Ignore-Rules-Check",
        when: HookTimingWhen::Both,
        description: "fixes required local/private gitignore rules",
        recommended_events: &["SessionStart", "Stop"],
        explicit_timeout_seconds: None,
        is_sync_engine: false,
        supports_native_pre_push: true,
    },
    HookCatalogEntry {
        internal_name: "Dependency-Version-Check",
        order: 21,
        label: "Dependency-Version-Check",
        when: HookTimingWhen::Both,
        description: "flags outdated deps; asks for a decision",
        recommended_events: &["SessionStart", "UserPromptSubmit", "Stop", "SubagentStop"],
        explicit_timeout_seconds: None,
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Test-Temp-Cleanup",
        order: 22,
        label: "Test-Temp-Cleanup",
        when: HookTimingWhen::Both,
        description: "reports test residue for review; deletes nothing",
        recommended_events: &["SessionStart", "Stop"],
        explicit_timeout_seconds: None,
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Test-Plan-Check",
        order: 23,
        label: "Test-Plan-Check",
        when: HookTimingWhen::Pre,
        description: "surfaces test-health policy before test or CI work",
        recommended_events: &["SessionStart", "UserPromptSubmit"],
        explicit_timeout_seconds: Some(45),
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Test-Run-Guard",
        order: 24,
        label: "Test-Run-Guard",
        when: HookTimingWhen::Both,
        description: "current local consent; bounded, identity-safe runner",
        recommended_events: &["UserPromptSubmit", "PreToolUse", "PostToolUse"],
        explicit_timeout_seconds: Some(30),
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Test-Completion-Check",
        order: 25,
        label: "Test-Completion-Check",
        when: HookTimingWhen::Post,
        description: "verifies test evidence and cleanup before finishing",
        recommended_events: &["Stop", "SubagentStop"],
        explicit_timeout_seconds: Some(60),
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Utf8-Encoding-Check",
        order: 26,
        label: "Utf8-Encoding-Check",
        when: HookTimingWhen::Both,
        description: "strict UTF-8; blocks invalid text and pushes",
        recommended_events: &["SessionStart", "Stop", "SubagentStop"],
        explicit_timeout_seconds: Some(45),
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Synapse-Rules-Check",
        order: 27,
        label: "Synapse-Rules-Check",
        when: HookTimingWhen::Both,
        description: "Synapse read before edits, write-back at Stop",
        recommended_events: &["SessionStart", "UserPromptSubmit", "Stop", "SubagentStop"],
        explicit_timeout_seconds: Some(30),
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Session-Summary-Check",
        order: 28,
        label: "Session-Summary-Check",
        when: HookTimingWhen::Pre,
        description: "asks the final reply for a done / open summary",
        recommended_events: &["SessionStart", "UserPromptSubmit", "Stop", "SubagentStop"],
        explicit_timeout_seconds: Some(30),
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Install-Location-Check",
        order: 29,
        label: "Install-Location-Check",
        when: HookTimingWhen::Pre,
        description: "install path off the system drive; shell calls only",
        recommended_events: &["PreToolUse"],
        explicit_timeout_seconds: Some(30),
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Writing-Voice-Check",
        order: 30,
        label: "Writing-Voice-Check",
        when: HookTimingWhen::Both,
        description: "requires the voice skill of the reply language",
        recommended_events: &["SessionStart", "UserPromptSubmit", "Stop", "SubagentStop"],
        explicit_timeout_seconds: Some(30),
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
    HookCatalogEntry {
        internal_name: "Cloudflare-Deploy",
        order: 31,
        label: "Cloudflare-Deploy",
        when: HookTimingWhen::Post,
        description: "suggests Cloudflare deploys when release-ready",
        recommended_events: &["Stop"],
        explicit_timeout_seconds: None,
        is_sync_engine: false,
        supports_native_pre_push: false,
    },
];

pub fn find_catalog_entry(name_or_label: &str) -> Option<&'static HookCatalogEntry> {
    let key = name_or_label.trim();
    HOOK_CATALOG
        .iter()
        .find(|e| e.internal_name.eq_ignore_ascii_case(key) || e.label.eq_ignore_ascii_case(key))
}

pub fn effective_timeout_seconds(
    entry: Option<&HookCatalogEntry>,
    recorded_timeout: Option<u64>,
) -> u64 {
    let base = entry
        .and_then(|e| e.explicit_timeout_seconds)
        .unwrap_or(DEFAULT_HOOK_TIMEOUT_SECONDS);
    match recorded_timeout {
        Some(prev) if prev >= base => prev,
        _ => base,
    }
}

pub fn expected_matcher(event_name: &str, client_id: &str, hook_name: &str) -> &'static str {
    if event_name == "SessionStart" {
        return "startup|resume|clear|compact";
    }
    if client_id == "claude"
        && matches!(event_name, "PreToolUse" | "PostToolUse")
        && SHELL_ONLY_TOOL_HOOKS
            .iter()
            .any(|h| h.eq_ignore_ascii_case(hook_name))
    {
        return "Bash";
    }
    if client_id == "claude"
        && event_name == "PreToolUse"
        && hook_name.eq_ignore_ascii_case("Mcp-Usage-Check")
    {
        return MCP_USAGE_PRETOOL_MATCHER;
    }
    ""
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_covers_all_31_hooks_with_unique_orders() {
        assert_eq!(HOOK_CATALOG.len(), 31);
        let catalog_names: std::collections::BTreeSet<_> =
            HOOK_CATALOG.iter().map(|item| item.internal_name).collect();
        let runtime_names: std::collections::BTreeSet<_> =
            nhm_hooks::HOOK_NAMES.iter().copied().collect();
        assert_eq!(catalog_names, runtime_names);
        assert_eq!(catalog_names.len(), HOOK_CATALOG.len());
        let clients = crate::capability::client_ids()
            .iter()
            .map(|client| (*client).to_owned())
            .collect::<Vec<_>>();
        for (idx, item) in HOOK_CATALOG.iter().enumerate() {
            assert_eq!(item.order as usize, idx + 1);
            assert!(!item.recommended_events.is_empty());
            assert_eq!(
                find_catalog_entry(item.label).unwrap().internal_name,
                item.internal_name
            );
            let events = item
                .recommended_events
                .iter()
                .map(|event| (*event).to_owned())
                .collect::<Vec<_>>();
            for event in item.recommended_events {
                assert!(crate::capability::resolve_logical_event(event).is_some());
            }
            let plan = crate::capability::resolve_event_plan(&events, &clients).unwrap();
            assert_eq!(plan.per_client.len(), clients.len());
            for client in plan.per_client {
                assert_eq!(
                    client.supported.len() + client.unsupported.len(),
                    events.len()
                );
            }
        }
        assert_eq!(
            find_catalog_entry("Ai-Context-Check").map(|e| e.internal_name),
            Some("Ai-Memory-Check")
        );
    }
}
