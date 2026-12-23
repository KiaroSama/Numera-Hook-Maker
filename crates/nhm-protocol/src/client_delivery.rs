//! Delivery admission, client output and committed notification markers.

use super::*;
use crate::delivery::{
    DeliveryClaimOutcome, get_delivery_hash, get_delivery_identity, hookmaker_state_dir,
    invoke_delivery_claim_then, legacy_delivery_duplicate,
};
use crate::stop_ledger::get_local_project_key;
use crate::task_identity::{register_task_continuation, retire_task_continuation};
use std::io::Write;
use std::path::{Path, PathBuf};

const HARD_DENY_CONDITIONS: &[&str] = &[
    "skill-manifest-parity",
    "bare-cargo-clean",
    "rust-stable-channel",
    "desktop-headed",
    "local-ci-consent",
];

fn resolve_normalized_emitted_text(output: &HookOutput) -> String {
    let raw_text = if output.kind == HookResultKind::Block {
        if output.reason.trim().is_empty() {
            &output.message
        } else {
            &output.reason
        }
    } else if output.message.trim().is_empty() {
        &output.reason
    } else {
        &output.message
    };
    if !output.hook_name.is_empty() && !raw_text.trim().is_empty() {
        normalize_hook_prose(raw_text, output.kind, &output.hook_name)
    } else {
        raw_text.to_owned()
    }
}

fn claim_scope(
    state_dir: &Path,
    output: &HookOutput,
    input: &HookInput,
    text: &str,
) -> Option<(PathBuf, String, String)> {
    if input.cwd_str().trim().is_empty() || input.extra.contains_key("hookmaker_identity_error") {
        return None;
    }
    let identity = get_delivery_identity(&input.to_value());
    if identity.is_empty() {
        return None;
    }
    // Session partitions prevent older actors from consuming another actor's capacity.
    let project = get_local_project_key(&nhm_core::paths::normalize_path(input.cwd_str()));
    let actor = get_delivery_hash(&identity);
    let basis = output.delivery_fingerprint.as_deref().unwrap_or(text);
    let fp = if output.delivery_fingerprint.is_some() {
        get_delivery_hash(&format!(
            "{}|{}|{basis}",
            output.hook_name, output.event_name
        ))
    } else {
        get_delivery_hash(&format!(
            "{}|{}|{basis}|{:?}",
            output.hook_name, output.event_name, output.delivery_markers
        ))
    };
    let path = state_dir.join(format!(
        "HookFinding-v2-{project}-{actor}-{}.json",
        &fp[..2]
    ));
    let claim_id = format!("{identity}|{}|{}|{fp}", output.hook_name, output.event_name);
    Some((path, claim_id, fp))
}

fn check_legacy_claim(
    dir: &Path,
    output: &HookOutput,
    input: &HookInput,
) -> Result<bool, &'static str> {
    if !cfg!(windows) || output.delivery_fingerprint.is_some() {
        return Ok(false);
    }
    let identity = get_delivery_identity(&input.to_value());
    if identity.is_empty() {
        return Ok(false);
    }
    let norm = nhm_core::paths::normalize_path(input.cwd_str());
    let legacy = dir.join(format!("HookFinding-{}.json", get_local_project_key(&norm)));
    let fp = nhm_core::hash::short_hash(&resolve_normalized_emitted_text(output));
    let claim_id = format!("{identity}|{}|{}|{fp}", output.hook_name, output.event_name);
    legacy_delivery_duplicate(&legacy, &claim_id, &fp)
}

#[cfg(test)]
pub(super) fn claim_hook_finding_in(
    state_dir: &Path,
    output: &HookOutput,
    input: &HookInput,
    text: &str,
) -> bool {
    let Some((path, identity, fp)) = claim_scope(state_dir, output, input, text) else {
        return false;
    };
    crate::delivery::invoke_delivery_claim(&path, &identity, &fp, -1, false)
        .is_ok_and(|claim| claim.ok && claim.admitted)
}

/// Admits a result and commits delivery state only after the sink reports success.
pub fn deliver_hook_result(
    output: &HookOutput,
    hook_input: Option<&HookInput>,
    mut sink: impl FnMut(&WriteHookResultOutcome) -> io::Result<()>,
) -> io::Result<WriteHookResultOutcome> {
    let _client_scope = crate::client_override::push_hook_client_override(
        output.client.or_else(get_hook_client_id),
    );
    let mut outcome = format_hook_result(output, hook_input);
    if !outcome.emitted {
        return Ok(outcome);
    }
    let skip_claim = output.kind == HookResultKind::Allow
        || output.hook_name.trim().is_empty()
        || (output.kind == HookResultKind::Deny
            && HARD_DENY_CONDITIONS.contains(&output.condition.as_str()));
    let mut delivered = false;
    let legacy = if !skip_claim {
        hook_input
            .zip(hookmaker_state_dir())
            .map_or(Ok(false), |(input, dir)| {
                check_legacy_claim(&dir, output, input)
            })
    } else {
        Ok(false)
    };
    if legacy == Ok(true) {
        return Ok(format_hook_result(
            &HookOutput::new(&output.event_name, HookResultKind::Silent),
            hook_input,
        ));
    }
    let claim = {
        let mut send =
            |result: &mut WriteHookResultOutcome, continuation: bool| -> io::Result<()> {
                let mut issued_correction = None;
                if continuation
                    && result.shape == "decisionBlock"
                    && output.event_name == "Stop"
                    && matches!(
                        output.client.or_else(get_hook_client_id),
                        Some(ClientId::Claude | ClientId::Codex)
                    )
                    && let Some(input) = hook_input
                {
                    let correction = register_task_continuation(
                        &input.to_value(),
                        &resolve_normalized_emitted_text(output),
                        true,
                    );
                    if correction.ok
                        && let Some(text) = correction.text
                    {
                        result.stdout_json =
                            Some(json!({"decision": "block", "reason": text}).to_string());
                        issued_correction = Some((input, text));
                    }
                }
                if let Err(error) = sink(result) {
                    if let Some((input, text)) = issued_correction {
                        retire_task_continuation(&input.to_value(), &text);
                    }
                    return Err(error);
                }
                delivered = true;
                Ok(())
            };
        if let Err(reason) = legacy {
            Some(DeliveryClaimOutcome::failed(reason))
        } else if skip_claim || hook_input.is_none() {
            send(&mut outcome, false)?;
            None
        } else if let Some((path, identity, fp)) = hookmaker_state_dir().and_then(|dir| {
            claim_scope(
                &dir,
                output,
                hook_input.unwrap(),
                &resolve_normalized_emitted_text(output),
            )
        }) {
            Some(
                invoke_delivery_claim_then(&path, &identity, &fp, -1, false, || {
                    send(&mut outcome, true)
                })
                .map_err(io::Error::other)?,
            )
        } else {
            Some(DeliveryClaimOutcome::failed(
                "identity-or-state-unavailable",
            ))
        }
    };
    if let Some(claim) = claim {
        if claim.ok && !claim.admitted {
            return Ok(format_hook_result(
                &HookOutput::new(&output.event_name, HookResultKind::Silent),
                hook_input,
            ));
        }
        if !claim.ok {
            let reason = format!("delivery unverified: {}", claim.reason);
            if !delivered {
                // Preserve the documented silent fallback for unidentified non-blocking advisories.
                if claim.reason == "identity-or-state-unavailable"
                    && output.kind == HookResultKind::Advisory
                {
                    outcome = format_hook_result(
                        &HookOutput::new(&output.event_name, HookResultKind::Silent),
                        hook_input,
                    );
                } else {
                    let degraded = HookOutput::new(
                        &output.event_name,
                        if output.kind == HookResultKind::Deny {
                            HookResultKind::Deny
                        } else {
                            HookResultKind::Advisory
                        },
                    )
                    .with_message(format!(
                        "{reason}. {}",
                        resolve_normalized_emitted_text(output)
                    ));
                    let mut degraded = degraded;
                    degraded.client = output.client;
                    outcome = format_hook_result(&degraded, hook_input);
                    if outcome.emitted {
                        sink(&outcome)?;
                    }
                }
            }
            outcome.degraded = true;
            outcome.degraded_reason = reason;
            return Ok(outcome);
        }
    }

    if delivered {
        for (path, contents) in &output.delivery_markers {
            if let Some(parent) = path.parent()
                && std::fs::create_dir_all(parent).is_ok()
                && nhm_core::paths::check_state_file(path).is_ok()
            {
                let _ = crate::delivery::write_utf8_no_bom(path, contents);
            }
        }
    }
    Ok(outcome)
}

pub fn write_hook_result(
    output: &HookOutput,
    hook_input: Option<&HookInput>,
) -> io::Result<WriteHookResultOutcome> {
    deliver_hook_result(output, hook_input, |outcome| {
        if let Some(ref json_line) = outcome.stdout_json {
            let mut stdout = io::stdout().lock();
            writeln!(stdout, "{json_line}")?;
            stdout.flush()?;
        }
        if let Some(ref err_line) = outcome.stderr_line {
            let mut stderr = io::stderr().lock();
            writeln!(stderr, "{err_line}")?;
            stderr.flush()?;
        }
        Ok(())
    })
}
