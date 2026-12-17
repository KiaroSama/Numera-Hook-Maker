//! Canonical client and logical event capabilities for Numera Hook Maker.
//!
//! Single source of truth for client selection, logical->physical event mapping,
//! matcher support, blocking support, and managed runtime paths (including legacy
//! `Hook-Maker` runtime paths during relocation/migration/uninstall).

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const CLIENT_IDS: &[&str] = &["claude", "codex", "antigravity", "opencode"];

pub const LOGICAL_EVENTS: &[&str] = &[
    "SessionStart",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "Stop",
    "SubagentStop",
    "PreCompact",
    "SessionEnd",
    "Notification",
    "PermissionRequest",
    "PostCompact",
    "SubagentStart",
];

pub const DEFAULT_HOOK_TIMEOUT_SECONDS: u64 = 60;
pub const MIN_HOOK_TIMEOUT_SECONDS: u64 = 5;
pub const MAX_HOOK_TIMEOUT_SECONDS: u64 = 600;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum RegistrationKind {
    SharedSettingsFile,
    PerHookFile,
}

#[derive(Debug, Clone)]
pub struct ClientCapability {
    pub id: &'static str,
    pub selection_value: &'static str,
    pub display_name: &'static str,
    pub registration_kind: RegistrationKind,
    pub project_registration: &'static str,
    pub global_registration: &'static str,
    pub runtime_relative_root: &'static str,
    pub legacy_runtime_relative_root: &'static str,
    pub timeout_field: &'static str,
    pub timeout_units: &'static str,
    pub matcher_supported: bool,
    pub supported_events: &'static [&'static str],
    pub block_capable_events: &'static [&'static str],
    pub capability_notes: &'static [&'static str],
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PhysicalEventPair {
    pub logical: String,
    pub physical: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ClientEventPlan {
    pub client_id: String,
    pub display_name: String,
    pub supported: Vec<String>,
    pub unsupported: Vec<String>,
    pub physical: Vec<PhysicalEventPair>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HookEventPlan {
    pub per_client: Vec<ClientEventPlan>,
    pub degraded: bool,
}

const CLAUDE_CAP: ClientCapability = ClientCapability {
    id: "claude",
    selection_value: "Claude",
    display_name: "Claude",
    registration_kind: RegistrationKind::SharedSettingsFile,
    project_registration: ".claude/settings.local.json",
    global_registration: ".claude/settings.json",
    runtime_relative_root: ".claude/hooks/Numera-Hook-Maker",
    legacy_runtime_relative_root: ".claude/hooks/Hook-Maker",
    timeout_field: "timeout",
    timeout_units: "seconds",
    matcher_supported: true,
    supported_events: LOGICAL_EVENTS,
    block_capable_events: &[
        "UserPromptSubmit",
        "PreToolUse",
        "PostToolUse",
        "Stop",
        "SubagentStop",
        "PreCompact",
        "PermissionRequest",
    ],
    capability_notes: &[],
};

const CODEX_CAP: ClientCapability = ClientCapability {
    id: "codex",
    selection_value: "Codex",
    display_name: "Codex",
    registration_kind: RegistrationKind::SharedSettingsFile,
    project_registration: ".codex/hooks.json",
    global_registration: ".codex/hooks.json",
    runtime_relative_root: ".codex/hooks/Numera-Hook-Maker",
    legacy_runtime_relative_root: ".codex/hooks/Hook-Maker",
    timeout_field: "timeout",
    timeout_units: "seconds",
    matcher_supported: true,
    supported_events: LOGICAL_EVENTS,
    block_capable_events: &["UserPromptSubmit", "PreToolUse", "Stop", "SubagentStop"],
    capability_notes: &[
        "SessionEnd and Notification support is not confirmed by primary Codex documentation.",
    ],
};

const ANTIGRAVITY_CAP: ClientCapability = ClientCapability {
    id: "antigravity",
    selection_value: "Antigravity",
    display_name: "Antigravity",
    registration_kind: RegistrationKind::SharedSettingsFile,
    project_registration: ".agents/numera-hooks.json",
    global_registration: ".agents/numera-hooks.json",
    runtime_relative_root: ".agents/hooks/Numera-Hook-Maker",
    legacy_runtime_relative_root: ".agents/hooks/Hook-Maker",
    timeout_field: "timeout",
    timeout_units: "seconds",
    matcher_supported: true,
    supported_events: LOGICAL_EVENTS,
    block_capable_events: &["UserPromptSubmit", "PreToolUse", "PostToolUse", "Stop"],
    capability_notes: &[
        "Executed via the thin .agents/hooks.json bridge alongside any active Claude hooks.",
    ],
};

const OPENCODE_CAP: ClientCapability = ClientCapability {
    id: "opencode",
    selection_value: "OpenCode",
    display_name: "OpenCode",
    registration_kind: RegistrationKind::SharedSettingsFile,
    project_registration: ".opencode/numera-hooks.json",
    global_registration: ".opencode/numera-hooks.json",
    runtime_relative_root: ".opencode/hooks/Numera-Hook-Maker",
    legacy_runtime_relative_root: ".opencode/hooks/Hook-Maker",
    timeout_field: "timeout",
    timeout_units: "seconds",
    matcher_supported: true,
    supported_events: LOGICAL_EVENTS,
    block_capable_events: &["UserPromptSubmit", "PreToolUse", "Stop"],
    capability_notes: &[
        "Executed via the thin .opencode/plugins/numera-hook-maker-bridge plugin alongside any active Claude hooks.",
    ],
};

pub fn client_ids() -> &'static [&'static str] {
    CLIENT_IDS
}

pub fn logical_events() -> &'static [&'static str] {
    LOGICAL_EVENTS
}

pub fn client_selection_values() -> &'static [&'static str] {
    &["All", "Claude", "Codex", "Antigravity", "OpenCode"]
}

/// Returns canonical PascalCase event name when recognized case-insensitively.
pub fn resolve_logical_event(name: &str) -> Option<&'static str> {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return None;
    }
    LOGICAL_EVENTS
        .iter()
        .copied()
        .find(|e| e.eq_ignore_ascii_case(trimmed))
}

pub fn get_client_capability(client_id: &str) -> Result<&'static ClientCapability, String> {
    match client_id.trim().to_ascii_lowercase().as_str() {
        "claude" => Ok(&CLAUDE_CAP),
        "codex" => Ok(&CODEX_CAP),
        "antigravity" | "agy" => Ok(&ANTIGRAVITY_CAP),
        "opencode" => Ok(&OPENCODE_CAP),
        _ => Err(format!(
            "Unknown client '{client_id}'. Known clients: {}.",
            CLIENT_IDS.join(", ")
        )),
    }
}

/// Fail-closed resolution of All / Claude / Codex / Antigravity / OpenCode selections.
pub fn resolve_client_set(value: &str) -> Result<Vec<&'static str>, String> {
    let raw = value.trim();
    if raw.is_empty() {
        return Err(
            "A client selection is required. Accepted values: All, Claude, Codex, Antigravity, OpenCode (legacy: Both = Claude + Codex)."
                .to_owned(),
        );
    }
    let mut out: Vec<&'static str> = Vec::new();
    for part in raw.split(',') {
        let token = part.trim().to_ascii_lowercase();
        if token.is_empty() {
            return Err(format!(
                "Empty client token in '{raw}'. Accepted values: All, Claude, Codex, Antigravity, OpenCode."
            ));
        }
        let expanded: &[&'static str] = match token.as_str() {
            "all" => CLIENT_IDS,
            "both" => &["claude", "codex"],
            "claude" => &["claude"],
            "codex" => &["codex"],
            "antigravity" | "agy" => &["antigravity"],
            "opencode" => &["opencode"],
            _ => {
                return Err(format!(
                    "Unknown client selection '{part}'. Accepted values: All, Claude, Codex, Antigravity, OpenCode (legacy: Both = Claude + Codex)."
                ));
            }
        };
        for &cid in expanded {
            if !out.contains(&cid) {
                out.push(cid);
            }
        }
    }
    Ok(out)
}

pub fn resolve_event_plan(
    events: &[String],
    client_ids: &[String],
) -> Result<HookEventPlan, String> {
    let physical_map: BTreeMap<&str, &str> = BTreeMap::new();
    let mut per_client = Vec::with_capacity(client_ids.len());
    let mut degraded = false;

    for client_id in client_ids {
        let cap = get_client_capability(client_id)?;
        let mut supported = Vec::new();
        let mut unsupported = Vec::new();
        let mut physical = Vec::new();

        for event_name in events {
            if cap.supported_events.iter().any(|e| e == event_name) {
                supported.push(event_name.clone());
                let mapped = physical_map
                    .get(event_name.as_str())
                    .copied()
                    .unwrap_or(event_name.as_str());
                physical.push(PhysicalEventPair {
                    logical: event_name.clone(),
                    physical: mapped.to_owned(),
                });
            } else {
                unsupported.push(event_name.clone());
                degraded = true;
            }
        }

        per_client.push(ClientEventPlan {
            client_id: cap.id.to_owned(),
            display_name: cap.display_name.to_owned(),
            supported,
            unsupported,
            physical,
        });
    }

    Ok(HookEventPlan {
        per_client,
        degraded,
    })
}

pub fn test_event_matcher(client_id: &str, event_name: &str) -> Result<bool, String> {
    let cap = get_client_capability(client_id)?;
    if !cap.matcher_supported {
        return Ok(false);
    }
    Ok(cap.supported_events.iter().any(|e| e == &event_name))
}

pub fn test_event_blocking(client_id: &str, event_name: &str) -> Result<bool, String> {
    let cap = get_client_capability(client_id)?;
    Ok(cap.block_capable_events.iter().any(|e| e == &event_name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_clients_fail_closed() {
        assert_eq!(resolve_client_set("Claude"), Ok(vec!["claude"]));
        assert_eq!(resolve_client_set("both"), Ok(vec!["claude", "codex"]));
        assert_eq!(
            resolve_client_set("ALL"),
            Ok(vec!["claude", "codex", "antigravity", "opencode"])
        );
        assert_eq!(resolve_client_set("Antigravity"), Ok(vec!["antigravity"]));
        assert_eq!(resolve_client_set("OpenCode"), Ok(vec!["opencode"]));
        assert_eq!(
            resolve_client_set("claude,opencode"),
            Ok(vec!["claude", "opencode"])
        );
        assert!(resolve_client_set("Cluade").is_err());
        assert!(resolve_client_set("").is_err());
    }

    #[test]
    fn resolves_logical_events_canonically() {
        assert_eq!(resolve_logical_event("sessionstart"), Some("SessionStart"));
        assert_eq!(
            resolve_logical_event("permissionrequest"),
            Some("PermissionRequest")
        );
        assert_eq!(resolve_logical_event("bogus"), None);
    }
}
