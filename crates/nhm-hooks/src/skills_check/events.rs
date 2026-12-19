//! Event handlers (`Stop`/`SubagentStop`, `UserPromptSubmit`, `SessionStart`) for `Skills-Check`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use nhm_core::hash::short_hash;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use nhm_protocol::delivery::{get_delivery_identity, invoke_delivery_claim};
use nhm_protocol::evidence::get_task_closing_evidence;
use nhm_protocol::scope::{get_research_workflow_reminder, test_explicit_research_prompt};
use nhm_protocol::stop_ledger_closing::get_evidence_transcript_path;
use regex::Regex;

use crate::common::{
    StopTarget, message_output, read_transcript_tail, silent_output, stop_block_output,
};

use super::discovery_core::{self, DiscoveredSkill, SkillDiscoveryConfig, SkillIndex};
use super::index_drift::{
    get_skill_catalogue_drift, get_skill_drift_lines, get_skill_rules_directory,
};
use super::matching_and_stop::{is_android_apk_re, match_prompt_skills};
use super::stop_gate::{
    get_apk_re_pair_decision, get_skill_accounted, get_skill_closing_decision, get_skill_shortlist,
    get_skill_shortlist_path, has_apk_re_session_marker, is_apk_re_pair_disabled,
    mark_apk_re_session, save_skill_accounted, save_skill_shortlist,
};
use super::{
    HOOK_NAME, IMPORT_GUIDANCE, LocalSkillEntry, SKILL_ROUTING_LINES, SKILLS_REQUIREMENT,
    SPECKIT_ROUTING, should_report_closing,
};

pub(super) struct ClosingCtx<'a> {
    pub input: &'a HookInput,
    pub event_name: &'a str,
    pub client: Option<ClientId>,
    pub client_str: &'a str,
    pub config: &'a HashMap<String, String>,
    pub state_dir: &'a Path,
    pub project_key: &'a str,
    pub session_id: &'a str,
}

pub(super) fn handle_closing(ctx: &ClosingCtx<'_>) -> HookOutput {
    let ClosingCtx {
        input,
        event_name,
        client,
        client_str,
        config,
        state_dir,
        project_key,
        session_id,
    } = *ctx;
    let enforcement = match config
        .get("SKILLS_SUMMARY_ENFORCEMENT")
        .map(|s| s.trim().to_ascii_lowercase())
        .as_deref()
    {
        Some("block") => "block",
        Some("off") => return silent_output(event_name, client),
        _ => "advisory",
    };
    let val = input.to_value();
    let ev = get_task_closing_evidence(&val);
    if !ev.known {
        return silent_output(event_name, client);
    }
    let tp = get_evidence_transcript_path(&val);
    let raw_tail = read_transcript_tail(Path::new(&tp), 262_144).unwrap_or_default();
    let shortlist_path = get_skill_shortlist_path(state_dir, project_key, session_id);
    let shortlist = get_skill_shortlist(&shortlist_path);
    let accounted = get_skill_accounted(&shortlist_path);
    let invoked = Regex::new(r#""name"[ \t]*:[ \t]*"Skill""#).is_ok_and(|r| r.is_match(&raw_tail));
    let base_decision = get_skill_closing_decision(
        &ev.text, &raw_tail, &shortlist, &accounted, invoked, client_str,
    );
    let apk_re_active = has_apk_re_session_marker(state_dir, project_key, session_id)
        || is_android_apk_re(&raw_tail);
    let pair_disabled = is_apk_re_pair_disabled(input.cwd_str(), config);
    let decision = get_apk_re_pair_decision(
        base_decision,
        &ev.text,
        &raw_tail,
        apk_re_active,
        pair_disabled,
    );
    save_skill_accounted(&shortlist_path, &decision.answered);
    if decision.kind == "silent" {
        return silent_output(event_name, client);
    }
    let gate_path = state_dir.join(format!("SkillsCheck-close-{project_key}.txt"));
    if !should_report_closing(input, &gate_path, event_name, &decision.token) {
        return silent_output(event_name, client);
    }
    if decision.kind == "block" && enforcement == "block" {
        return stop_block_output(
            input,
            StopTarget {
                hook_name: HOOK_NAME,
                event_name,
                finding_fingerprint: &decision.token,
                condition: "advisory",
            },
            decision.text,
            config,
            client,
        );
    }
    message_output(
        event_name,
        HookResultKind::Advisory,
        HOOK_NAME,
        decision.text,
        client,
    )
}

pub(super) struct PromptSubmitCtx<'a> {
    pub input: &'a HookInput,
    pub client: Option<ClientId>,
    pub client_str: &'a str,
    pub policy_file: &'a str,
    pub state_dir: &'a Path,
    pub project_key: &'a str,
    pub session_id: &'a str,
    pub prompt: &'a str,
    pub by_name: &'a BTreeMap<String, LocalSkillEntry>,
    pub index: &'a SkillIndex,
    pub plugin_names: &'a HashSet<String>,
    pub installed_names: &'a HashSet<String>,
    pub plugin_override_advisory: &'a str,
    pub has_library: bool,
    pub library_dir: &'a str,
    pub has_record: bool,
    pub project_skills_str: &'a str,
}

pub(super) fn handle_prompt_submit(ctx: &PromptSubmitCtx<'_>) -> HookOutput {
    let PromptSubmitCtx {
        input,
        client,
        client_str,
        policy_file,
        state_dir,
        project_key,
        session_id,
        prompt,
        by_name,
        index,
        plugin_names,
        installed_names,
        plugin_override_advisory,
        has_library,
        library_dir,
        has_record,
        project_skills_str,
    } = *ctx;
    let mut sig = String::new();
    for (key, e) in by_name {
        let mut h = e.hashes.clone();
        h.sort();
        sig.push_str(&format!("{key}:{};", h.join(",")));
    }
    let val = input.to_value();
    let del_id = get_delivery_identity(&val);

    if test_explicit_research_prompt(prompt) {
        let mut route = get_research_workflow_reminder(true).to_owned();
        if !index.partial.is_empty() {
            route.push_str(
                "\nDiscovery PARTIAL; inspect matching catalogue, no completeness claim.",
            );
        }
        let claim_path = state_dir.join(format!(
            "SkillsCheck-research-{client_str}-{project_key}.claims.json"
        ));
        let fp = short_hash(&format!("{}|{sig}|{route}", prompt.trim()));
        if invoke_delivery_claim(&claim_path, &del_id, &fp, -1, false).is_ok_and(|c| c.admitted) {
            return message_output(
                "UserPromptSubmit",
                HookResultKind::Context,
                HOOK_NAME,
                route,
                client,
            );
        }
        return silent_output("UserPromptSubmit", client);
    }

    if Regex::new(r"(?i)(^|\s)::deep-debug([\s.,;:!?]|$)").is_ok_and(|r| r.is_match(prompt)) {
        let dd_fp = short_hash(&format!("{session_id}|deepdebug|{client_str}|{sig}"));
        let dd_claims = state_dir.join(format!(
            "SkillsCheck-deepdebug-{project_key}.txt.claims.json"
        ));
        if !invoke_delivery_claim(&dd_claims, &del_id, &dd_fp, -1, false).is_ok_and(|c| c.admitted)
        {
            return silent_output("UserPromptSubmit", client);
        }
        let ponytail_ref = if client_str == "codex" {
            "verified installed ponytail-audit via this client's supported invocation"
        } else {
            "native /ponytail:ponytail-audit"
        };
        let mut not_visible = Vec::new();
        for cap in [
            "systematic-debugging",
            "test-driven-development",
            "requesting-code-review",
            "verification-before-completion",
        ] {
            let suffix = format!(":{cap}");
            let found = by_name.keys().any(|k| k == cap || k.ends_with(&suffix))
                || plugin_names
                    .iter()
                    .any(|k| k == cap || k.ends_with(&suffix));
            if !found {
                not_visible.push(cap);
            }
        }
        let mut dd = vec![
            format!("SKILL POLICY CHECK ({client_str}): ::deep-debug; exact loadable SKILL.md key/exposure, no mutation."),
            "- EVERY bug/phase: WORKFLOWS.md Deep Debug/skill-policy-deep-debug.md FULL.".to_owned(),
            "- Ledger bugs/phases first; ::multi-agent: dispatching-parallel-agents, subagent-driven-development. Dedupe/acyclic, no nesting.".to_owned(),
            "- Large/unfamiliar/security: Codebase-Memory-mcp/Graphify + SOFA (sofa:sofa); brainstorming: ambiguity; writing-plans: complex repair.".to_owned(),
            "- Bug: systematic-debugging/test-driven-development/verification-before-completion; runtime: DAP/debug-live.".to_owned(),
            "- Plan: executing-plans, test-driven-development, requesting-code-review, verification-before-completion.".to_owned(),
            "- Security: security-audit-skill:security-audit FIRST, then Snyk + Semgrep (fix EVERY valid finding before push), codeql/sarif-parsing, rust-review, claude-bughunter:*, reverse-skill:* (43 RE/security skills paired with REA + apk-reverse:apk-reverse). Active needs ownership/consent/scope.".to_owned(),
            "- UI/product review: product-engineer:* (ux-review, happy-path-audit, unhappy-paths, accessibility-audit, flow-test); JS/TS lint: oxlint-config:migrate-oxlint-config; perf/ports: fast-anything:*.".to_owned(),
            format!("- {ponytail_ref} ONCE; then safe cuts/targeted tests/final proof only."),
        ];
        if !not_visible.is_empty() {
            dd.push(format!(
                "- NOT VISIBLE (project/global/plugin): {}. Verify elsewhere; required gap=BLOCKED/PARTIAL.",
                not_visible.join(", ")
            ));
        }
        dd.push("- Subset/client syntax only; hook invokes nothing.".to_owned());
        dd.push(SKILLS_REQUIREMENT.to_owned());
        return message_output(
            "UserPromptSubmit",
            HookResultKind::Context,
            HOOK_NAME,
            dd.join("\n"),
            client,
        );
    }

    if is_android_apk_re(prompt) {
        mark_apk_re_session(state_dir, project_key, session_id);
    }
    let (top_installed, top_library) = match_prompt_skills(prompt, by_name, index, installed_names);
    let offered_names: Vec<String> = top_installed.iter().map(|m| m.name.clone()).collect();
    save_skill_shortlist(
        &get_skill_shortlist_path(state_dir, project_key, session_id),
        &offered_names,
    );

    let inst_sig: Vec<String> = top_installed
        .iter()
        .map(|m| format!("{}@{}", m.name, m.score))
        .collect();
    let lib_sig: Vec<String> = top_library
        .iter()
        .map(|m| format!("{}@{}", m.name, m.score))
        .collect();
    let match_sig = format!(
        "{}#{plugin_override_advisory}#{}#{}",
        index.partial.join(";"),
        inst_sig.join(","),
        lib_sig.join(",")
    );
    let fp = short_hash(&format!(
        "{session_id}|{client_str}|{has_library}|{library_dir}|{has_record}|{sig}|{match_sig}"
    ));
    let prompt_claims = state_dir.join(format!("SkillsCheck-prompt-{project_key}.txt.claims.json"));
    if !invoke_delivery_claim(&prompt_claims, &del_id, &fp, -1, false).is_ok_and(|c| c.admitted) {
        return silent_output("UserPromptSubmit", client);
    }

    let mut lines = Vec::new();
    if !index.partial.is_empty() {
        let mut uniq = Vec::new();
        for p in &index.partial {
            if !uniq.contains(p) {
                uniq.push(p.clone());
                if uniq.len() >= 6 {
                    break;
                }
            }
        }
        lines.push(format!("Skill discovery was PARTIAL: {}", uniq.join("; ")));
    }
    if !plugin_override_advisory.is_empty() {
        lines.push(plugin_override_advisory.to_owned());
    }
    lines.push(format!(
        "SKILL POLICY CHECK ({client_str}): advisory; library copy->project/.ai/SKILLS.md; feature: grilling/domain-modeling then Spec Kit. Sources: project/global/plugin/library."
    ));
    if !top_installed.is_empty() {
        lines.push("INSTALLED matches: verify source/exposure/SKILL.md key:".to_owned());
        for m in &top_installed {
            let where_path = if m.path.trim().is_empty() {
                String::new()
            } else {
                format!(" -> {}", Path::new(&m.path).join("SKILL.md").display())
            };
            let id_tag = if m.installation_key.is_empty() {
                String::new()
            } else {
                format!("; package={}", m.installation_key)
            };
            lines.push(format!(
                "- {} [{}]{where_path}{id_tag}",
                m.name, m.where_src
            ));
        }
    }
    if !top_library.is_empty() {
        lines.push(format!(
            "Library!=installed; BEFORE copy {policy_file} FULL. Hook never copies."
        ));
        lines.push(format!("Project destination: {project_skills_str}"));
        for m in &top_library {
            lines.push(format!(
                "- {} -> Copy-Item -LiteralPath \"{}\" -Destination \"{}\" -Recurse -Force",
                m.name, m.path, project_skills_str
            ));
        }
        lines.push(format!(
            "(Mkdir if absent: \"{project_skills_str}\"; invoke SKILL.md name:.)"
        ));
        lines.push(IMPORT_GUIDANCE.to_owned());
    }
    if top_installed.is_empty() && top_library.is_empty() {
        lines.push("Four sources: no name match != irrelevant.".to_owned());
        if has_library {
            lines.push(format!("Library: {library_dir}"));
        }
    }
    for rl in SKILL_ROUTING_LINES {
        lines.push((*rl).to_owned());
    }
    lines.push(SPECKIT_ROUTING.to_owned());
    lines.push(SKILLS_REQUIREMENT.to_owned());
    message_output(
        "UserPromptSubmit",
        HookResultKind::Context,
        HOOK_NAME,
        lines.join("\n"),
        client,
    )
}

pub(super) struct SessionStartCtx<'a> {
    pub input: &'a HookInput,
    pub client: Option<ClientId>,
    pub client_str: &'a str,
    pub policy_file: &'a str,
    pub state_dir: &'a Path,
    pub project_key: &'a str,
    pub skill_lines: &'a [String],
    pub conflict_lines: &'a [String],
    pub project_skills_str: &'a str,
    pub index: &'a SkillIndex,
    pub plugins_by_plugin: &'a BTreeMap<String, usize>,
    pub plugin_root: &'a str,
    pub has_plugin_root: bool,
    pub plugin_override_advisory: &'a str,
    pub has_record: bool,
    pub has_library: bool,
    pub library_dir: &'a str,
    pub by_name: &'a BTreeMap<String, LocalSkillEntry>,
    pub skill_folders: &'a [(&'static str, PathBuf, String)],
    pub discovery: &'a SkillDiscoveryConfig,
    pub config: &'a HashMap<String, String>,
}

pub(super) fn handle_session_start(ctx: &SessionStartCtx<'_>) -> HookOutput {
    let SessionStartCtx {
        input,
        client,
        client_str,
        policy_file,
        state_dir,
        project_key,
        skill_lines,
        conflict_lines,
        project_skills_str,
        index,
        plugins_by_plugin,
        plugin_root,
        has_plugin_root,
        plugin_override_advisory,
        has_record,
        has_library,
        library_dir,
        by_name,
        skill_folders,
        discovery,
        config,
    } = *ctx;
    let mut lines = vec![format!(
        "SKILL POLICY CHECK ({client_str}): advisory; use installed keys; changes by policy consent."
    )];
    if !skill_lines.is_empty() {
        lines.push("Project + global (by name:):".to_owned());
        lines.extend(skill_lines.iter().cloned());
        lines.extend(conflict_lines.iter().cloned());
    } else {
        lines.push(format!("Project ({project_skills_str}): none."));
    }
    if !index.plugin.is_empty() {
        let mut psum: Vec<String> = plugins_by_plugin
            .iter()
            .map(|(k, v)| format!("{k} ({v})"))
            .collect();
        let total_p = psum.len();
        let shown: Vec<String> = psum.drain(..total_p.min(24)).collect();
        let suffix = if total_p > shown.len() {
            format!(", +{} more plugins", total_p - shown.len())
        } else {
            String::new()
        };
        lines.push(format!(
            "Plugin skills: {}/{} plugins: {}{suffix}; verify key.",
            index.plugin.len(),
            total_p,
            shown.join(", ")
        ));
        let disabled_c = index
            .plugin
            .iter()
            .filter(|p| p.status == "disabled")
            .count();
        let explicit_c = index.plugin.iter().filter(|p| p.explicit == "1").count();
        let unknown_c = index
            .plugin
            .iter()
            .filter(|p| p.status == "unknown")
            .count();
        let enabled_c = index
            .plugin
            .len()
            .saturating_sub(disabled_c)
            .saturating_sub(unknown_c);
        lines.push(format!(
            "Of these: {enabled_c} enabled, {disabled_c} disabled; {explicit_c} user-explicit-only."
        ));
        if unknown_c > 0 {
            lines.push(format!(
                "Unknown availability: {unknown_c} (not shortlisted)."
            ));
        }
    } else if has_plugin_root {
        lines.push(format!("Plugin skills: none found under {plugin_root}."));
    }
    if !index.partial.is_empty() {
        let mut uniq = Vec::new();
        for p in &index.partial {
            if !uniq.contains(p) {
                uniq.push(p.clone());
                if uniq.len() >= 6 {
                    break;
                }
            }
        }
        lines.push(format!("Skill discovery was PARTIAL: {}", uniq.join("; ")));
    }
    if !plugin_override_advisory.is_empty() {
        lines.push(plugin_override_advisory.to_owned());
    }
    lines.push("- Exact SKILL.md name:, not folder.".to_owned());
    if has_record {
        lines.push("- Changes: .ai/SKILLS.md; local, secret-free.".to_owned());
    }
    if has_library {
        lines.push(format!(
            "- Library: {library_dir} ({}) -> {project_skills_str}.",
            index.library.len()
        ));
        lines.push(format!("- {IMPORT_GUIDANCE}"));
    }
    lines.push(format!("- Minimal set (1-5). Policy: {policy_file}."));
    for rl in SKILL_ROUTING_LINES {
        lines.push((*rl).to_owned());
    }
    let agent_surface = if client_str == "claude" {
        ".claude/agents"
    } else {
        "native agents"
    };
    lines.push(format!(
        "Agents: global-agent-rules.md FULL; {agent_surface}; Steering V107: 7 base agents, 41 plugin agents (ecc 33, impeccable 5, rust-review 3); 45 live plugins, 16 Desktop skills. Verify local roster."
    ));

    let mut drift_names: Vec<String> = index
        .plugin
        .iter()
        .filter(|p| p.status == "enabled")
        .map(|p| p.name.clone())
        .collect();
    for entry in by_name.values() {
        if entry.sources.iter().any(|s| s == "global") {
            drift_names.push(entry.name.clone());
        }
    }
    let home_dir = std::env::var("USERPROFILE")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_default();
    let rules_dir = get_skill_rules_directory(config, client_str, &discovery.codex_home, &home_dir);
    let global_defs: Vec<DiscoveredSkill> = skill_folders
        .iter()
        .filter(|(lbl, _, _)| *lbl == "global")
        .map(|(_, path, _)| {
            discovery_core::new_discovered_skill(
                "",
                path,
                "user-global",
                "",
                true,
                client_str,
                false,
            )
        })
        .collect();
    let drift =
        get_skill_catalogue_drift(&rules_dir, &drift_names, index, &global_defs, client_str);
    let drift_lines = get_skill_drift_lines(drift.as_ref(), &rules_dir);
    if !drift_lines.is_empty() {
        let drift_print = drift
            .as_ref()
            .map(|d| d.fingerprint.clone())
            .unwrap_or_else(|| format!("not-checked|{}", rules_dir.display()));
        let claim_path = state_dir.join(format!("SkillsCheck-drift-{project_key}.txt.claims.json"));
        let val = input.to_value();
        if invoke_delivery_claim(
            &claim_path,
            &get_delivery_identity(&val),
            &drift_print,
            -1,
            false,
        )
        .is_ok_and(|c| c.admitted)
        {
            lines.extend(drift_lines);
        }
    }
    lines.push(SPECKIT_ROUTING.to_owned());
    lines.push(SKILLS_REQUIREMENT.to_owned());
    message_output(
        "SessionStart",
        HookResultKind::Context,
        HOOK_NAME,
        lines.join("\n"),
        client,
    )
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/skills_advice.rs"]
mod skills_advice;

#[cfg(test)]
#[path = "../../tests/coverage_cases/skills_events_stop.rs"]
mod coverage_events_stop;
