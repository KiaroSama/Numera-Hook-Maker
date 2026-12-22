//! Port of `hooks/Feature-Request-Check/Feature-Request-Check.ps1`.
//!
//! Advises on `UserPromptSubmit` when a prompt reads as a feature request and
//! gates `Stop`/`SubagentStop` once per distinct feature-prompt set when the
//! complete Claude transcript lacks Skill calls to `grilling` and `domain-modeling`.

use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use nhm_core::cbm_transcript::parse_claude_transcript;
use nhm_core::hash::short_hash;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use nhm_protocol::scope::test_feature_request_prompt;
use regex::Regex;

use crate::common::{
    GateReceiptGuard, StopTarget, hookmaker_state_dir, message_output, read_hook_env_for,
    silent_output, stop_block_output, test_stop_stand_down,
};

const DEFAULT_MAX_TRANSCRIPT_BYTES: i64 = 20_000_000;
const MIN_MAX_TRANSCRIPT_BYTES: i64 = 100_000;

const CHAIN_NOTE: &str = "Feature-Request-Check: advisory feature intake; grilling + domain-modeling first; speckit-specify/clarify/plan/tasks/analyze/implement, TDD/review/Git. Delta: dated IDs/AC, amend specs, refresh gates. Other-project exact consent or English handoff; global-project-lifecycle-rules.md. BEFORE feature/delta/setup: global-spec-kit-rules.md/global-skill-routing.md FULL; only dependents wait.";

static RE_OWN_BANNER: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?im)^[ \t]*(?:FEATURE REQUEST CHECK|Feature-Request-Check:)").ok()
});
static RE_GRILLING: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)(^|:)grilling$").ok());
static RE_DOMAIN_MODELING: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)(^|:)domain-modeling$").ok());
static RE_WS: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"\s+").ok());

/// Evaluates `Feature-Request-Check` for the supplied hook payload.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let event_raw = input.event_name_str().trim();
    let event_name = if event_raw.is_empty() {
        "UserPromptSubmit"
    } else {
        event_raw
    };

    let receipt = GateReceiptGuard::start(input, "Feature-Request-Check");
    let is_prompt_submit = event_name.eq_ignore_ascii_case("UserPromptSubmit");
    if !is_prompt_submit && !matches!(event_name, "Stop" | "SubagentStop") {
        return receipt.finish(silent_output(event_name, client));
    }

    let cwd = input.cwd_str();
    let session_id = input.session_id_str();
    let project_key = nhm_protocol::stop_ledger::get_local_project_key(cwd);
    let state_dir = hookmaker_state_dir();
    let client_label = nhm_protocol::client::client_label(
        client.or_else(nhm_protocol::client::get_hook_client_id),
    );
    let config = read_hook_env_for("Feature-Request-Check");

    if is_prompt_submit {
        let prompt = input.prompt_str();
        if !test_feature_request_prompt(prompt) {
            return receipt.finish(silent_output(event_name, client));
        }
        let fingerprint = short_hash(&format!("{session_id}|{prompt}"));
        let state_path = state_dir.as_ref().map(|d| {
            d.join(format!(
                "FeatureRequestCheck-prompt-{client_label}-{project_key}.txt"
            ))
        });
        if let Some(ref sp) = state_path
            && sp.is_file()
            && let Ok(prev) = fs::read_to_string(sp)
            && prev.trim() == fingerprint
        {
            return receipt.finish(silent_output(event_name, client));
        }
        return receipt.finish(
            message_output(
                event_name,
                HookResultKind::Context,
                "Feature-Request-Check",
                CHAIN_NOTE.to_owned(),
                client,
            )
            .with_delivery_marker(state_path.map(|path| (path, fingerprint))),
        );
    }

    if test_stop_stand_down(input, "Feature-Request-Check") {
        return receipt.finish(silent_output(event_name, client));
    }

    let transcript_path = input.transcript_path_str();
    if transcript_path.trim().is_empty() {
        return receipt.finish(silent_output(event_name, client));
    }

    let max_bytes = config
        .get("MAX_TRANSCRIPT_BYTES")
        .and_then(|raw| raw.trim().parse::<i64>().ok())
        .filter(|&v| v >= MIN_MAX_TRANSCRIPT_BYTES)
        .unwrap_or(DEFAULT_MAX_TRANSCRIPT_BYTES);

    let transcript = parse_claude_transcript(Path::new(transcript_path), max_bytes);
    if !transcript.ok || transcript.partial {
        return receipt.finish(silent_output(event_name, client));
    }

    let mut feature_prompts: Vec<String> = Vec::new();
    let mut ran_grilling = false;
    let mut ran_domain_modeling = false;

    for entry in &transcript.entries {
        if entry.role == "user" {
            let is_own_banner = RE_OWN_BANNER
                .as_ref()
                .is_some_and(|re| re.is_match(&entry.text));
            if !is_own_banner && test_feature_request_prompt(&entry.text) {
                feature_prompts.push(entry.text.clone());
            }
        }
        for skill in &entry.skill_calls {
            if RE_GRILLING.as_ref().is_some_and(|re| re.is_match(skill)) {
                ran_grilling = true;
            }
            if RE_DOMAIN_MODELING
                .as_ref()
                .is_some_and(|re| re.is_match(skill))
            {
                ran_domain_modeling = true;
            }
        }
    }

    let chain_ran = ran_grilling && ran_domain_modeling;
    if feature_prompts.is_empty() || chain_ran {
        return receipt.finish(silent_output(event_name, client));
    }

    let mut prompt_hashes: Vec<String> = feature_prompts.iter().map(|p| short_hash(p)).collect();
    prompt_hashes.sort();
    let fingerprint = short_hash(&format!("{session_id}|{}", prompt_hashes.join(",")));

    let gate_path = state_dir.as_ref().map(|d| {
        d.join(format!(
            "FeatureRequestCheck-gate-{client_label}-{project_key}.txt"
        ))
    });
    if let Some(ref gp) = gate_path
        && gp.is_file()
        && let Ok(prev) = fs::read_to_string(gp)
        && prev.trim() == fingerprint
    {
        return receipt.finish(silent_output(event_name, client));
    }

    let mut first_prompt = if feature_prompts[0].chars().count() > 120 {
        let prefix: String = feature_prompts[0].chars().take(120).collect();
        format!("{prefix}...")
    } else {
        feature_prompts[0].clone()
    };
    if let Some(re) = RE_WS.as_ref() {
        first_prompt = re.replace_all(&first_prompt, " ").into_owned();
    }

    let mut missing: Vec<&str> = Vec::new();
    if !ran_grilling {
        missing.push("\"grilling\"");
    }
    if !ran_domain_modeling {
        missing.push("\"domain-modeling\"");
    }
    let missing_names = missing.join(" and ");

    let block_message = format!(
        "FEATURE REQUEST CHECK: first match \"{first_prompt}\"; no Skill call to {missing_names} in transcript.\nBEFORE feature work: global-spec-kit-rules.md FULL; grilling+domain-modeling first.\nOr explain why this was not a feature."
    );

    let out = stop_block_output(
        input,
        StopTarget {
            hook_name: "Feature-Request-Check",
            event_name,
            finding_fingerprint: &fingerprint,
            condition: "advisory",
        },
        block_message,
        &config,
        client,
    );
    receipt.finish(out.with_delivery_marker(gate_path.map(|path| (path, fingerprint))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn non_feature_prompt_is_silent() {
        let input = HookInput {
            hook_event_name: Some("UserPromptSubmit".to_owned()),
            prompt: Some("List the files in this project".to_owned()),
            cwd: Some("C:\\repo".to_owned()),
            session_id: Some("s1".to_owned()),
            ..Default::default()
        };
        let out = execute(&input, Some(ClientId::Claude));
        assert_eq!(out.kind, HookResultKind::Silent);
    }

    #[test]
    fn stop_without_transcript_is_silent() {
        let Ok(dir) = tempdir() else {
            return;
        };
        let input = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(dir.path().to_string_lossy().into_owned()),
            session_id: Some("s1".to_owned()),
            ..Default::default()
        };
        let out = execute(&input, Some(ClientId::Codex));
        assert_eq!(out.kind, HookResultKind::Silent);
    }
}
