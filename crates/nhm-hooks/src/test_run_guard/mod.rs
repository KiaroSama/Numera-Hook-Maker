//! Port of `hooks/Test-Run-Guard/` (all 11 `.ps1` modules).
//!
//! `PreToolUse` acts as the gate: refuses unbounded raw test commands, invalid guarded bindings,
//! ad-hoc blind waits, unconsented local CI/builds, wildcard runner stops, and visible-window
//! test invocations. `PostToolUse` acts as the detector: reads per-run receipts, defers live
//! async owners, and reports timeouts, non-zero exits, or leaked processes once per run.

pub mod blind_wait;
pub mod command_analysis;
pub mod data_blocks;
mod fast_checks;
pub mod guards;
pub mod invocation_identity;
pub mod local_build;
pub mod local_consent;
pub mod post_tool_use;
pub mod ps_literal;
pub mod state_io;

#[cfg(test)]
mod tests;

pub use blind_wait::{BlindWaitFinding, convert_to_literal_seconds, get_blind_wait_finding};
pub use command_analysis::{
    CommandVerdict, CommandVerdictKind, GuardedInvocationArgs, GuardedRunner,
    RecognizedTestCommand, convert_to_utc_date, find_guarded_runner, get_command_fingerprint,
    get_command_verdict, get_recognized_test_command, get_safe_run_id, new_guarded_invocation,
    test_guarded_runner_marker, test_literal_identity_token, test_result_matches_observed,
    test_segment_is_guarded,
};
pub use data_blocks::{
    get_receiving_segment_tokens, remove_inline_data_blocks, remove_power_shell_here_strings,
    split_command_text_lines, test_is_own_hook_script,
};
pub use guards::{
    RunnerStopFinding, StateEntry, VisibleInvocationFinding, get_bound_execution_session_id,
    get_deferring_active_run, get_runner_repository_slug, get_runner_segment_program_index,
    get_runner_stop_finding, get_runner_stop_replacement, get_visible_invocation_finding,
    test_active_marker_owner_live, test_runner_image_token, test_runner_service_wildcard,
    test_token_in,
};
pub use invocation_identity::{
    BindingFindingKind, GuardedBindingFinding, GuardedInvocationIdentity, RawCommandInput,
    get_guarded_binding_finding, get_guarded_invocation_identity,
};
pub use local_build::{
    LocalBuildFinding, expand_semicolon_tokens, get_local_ci_operation,
    get_local_heavy_build_finding, test_local_ci_context_change, test_scoped_cargo_clean,
};
pub use local_consent::{
    get_local_ci_consent, record_local_ci_consent_from_input, record_local_ci_consent_from_value,
};
pub use state_io::{
    get_list_setting, get_per_run_state_entries, get_per_run_state_path, get_state_fingerprint_for,
    test_should_report, write_observed_record,
};

use std::path::Path;

use nhm_core::git_meta::get_repository_state_evidence;
use nhm_core::hash::short_hash;
use nhm_core::json_io::field;
use nhm_core::paths::normalize_path;
use nhm_core::tokens::{program_name, tokenize_command};
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use nhm_protocol::reply_lang::get_reply_language_line;
use serde_json::Value;
use uuid::Uuid;

use crate::common::{message_output, read_hook_env_for, silent_output};

use post_tool_use::handle_post_tool_use;
use state_io::{GuardConfig, guard_state_dir, load_guard_config, write_observed_record_with_state};

pub(crate) const HOOK_NAME: &str = "Test-Run-Guard";

pub(crate) struct GuardRunContext<'a> {
    pub input: &'a HookInput,
    pub client: Option<ClientId>,
    pub raw_command: &'a RawCommandInput,
    pub tokens: &'a [String],
    pub project_root: &'a str,
    pub project_key: &'a str,
    pub state_dir: &'a Path,
    pub report_state_path: &'a Path,
    pub cfg: &'a GuardConfig,
    pub config_note: &'a str,
    pub verdict: &'a CommandVerdict,
}

fn deny_output(
    input: &HookInput,
    condition: &str,
    mut message: String,
    client: Option<ClientId>,
) -> HookOutput {
    let val = input.to_value();
    message.push_str(&get_reply_language_line(Some(&val), "\n"));
    let mut out = HookOutput::new("PreToolUse", HookResultKind::Deny)
        .with_hook_name(HOOK_NAME)
        .with_condition(condition)
        .with_reason(message);
    if let Some(c) = client {
        out = out.with_client(c);
    }
    out
}

pub(crate) fn extract_raw_command_and_tokens(
    input: &HookInput,
) -> Option<(RawCommandInput, Vec<String>)> {
    let tool_input = input.tool_input.as_ref()?;
    let raw_val = field(Some(tool_input), "command").or_else(|| field(Some(tool_input), "cmd"))?;
    match raw_val {
        Value::String(s) => {
            if s.trim().is_empty() {
                return None;
            }
            let tokens = tokenize_command(&remove_inline_data_blocks(s));
            if tokens.is_empty() {
                return None;
            }
            Some((RawCommandInput::Text(s.clone()), tokens))
        }
        Value::Array(arr) => {
            let mut tokens = Vec::with_capacity(arr.len());
            for v in arr {
                let s = match v {
                    Value::String(s) => s.clone(),
                    Value::Number(n) => n.to_string(),
                    Value::Bool(true) => "True".to_owned(),
                    Value::Bool(false) => "False".to_owned(),
                    _ => String::new(),
                };
                if !s.is_empty() {
                    tokens.push(s);
                }
            }
            if tokens.is_empty() {
                return None;
            }
            Some((RawCommandInput::Argv(tokens.clone()), tokens))
        }
        _ => None,
    }
}

fn resolve_project_root(input: &HookInput) -> String {
    let cwd = input.cwd_str().trim();
    if !cwd.is_empty() {
        return cwd.to_owned();
    }
    if let Ok(env_dir) = std::env::var("CLAUDE_PROJECT_DIR")
        && !env_dir.trim().is_empty()
    {
        return env_dir;
    }
    std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Executes the `Test-Run-Guard` hook for `UserPromptSubmit` (consent capture),
/// `PreToolUse` (gate), and `PostToolUse` (detector).
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let _client_guard =
        client.map(|c| nhm_protocol::client_override::push_hook_client_override(Some(c)));
    let event_name = input.event_name_str().trim();
    if event_name == "UserPromptSubmit" {
        let _ = record_local_ci_consent_from_input(input, client);
        return silent_output("UserPromptSubmit", client);
    }
    if event_name != "PreToolUse" && event_name != "PostToolUse" {
        return silent_output(
            if event_name.is_empty() {
                "PreToolUse"
            } else {
                event_name
            },
            client,
        );
    }

    let Some((raw_command, tokens)) = extract_raw_command_and_tokens(input) else {
        return silent_output(event_name, client);
    };
    let project_root = resolve_project_root(input);
    let raw_env = read_hook_env_for(HOOK_NAME);
    let cfg = load_guard_config(&raw_env);

    let state_dir = guard_state_dir();
    let project_key =
        nhm_protocol::stop_ledger::get_local_project_key(&normalize_path(&project_root));
    let report_state_path = state_dir.join(format!("TestRunGuard-report-{project_key}.txt"));
    let config_state_path = state_dir.join(format!("TestRunGuard-config-{project_key}.txt"));

    let mut config_note = String::new();
    if !cfg.issues.is_empty() {
        let issues = format!("Guard config: {}.", cfg.issues.join("; "));
        if test_should_report(&config_state_path, &short_hash(&issues)) {
            config_note = format!(" {issues}");
        }
    }

    let verdict = get_command_verdict(&tokens, &cfg.extra_fragments, &cfg.never_guard);
    let ctx = GuardRunContext {
        input,
        client,
        raw_command: &raw_command,
        tokens: &tokens,
        project_root: &project_root,
        project_key: &project_key,
        state_dir: &state_dir,
        report_state_path: &report_state_path,
        cfg: &cfg,
        config_note: &config_note,
        verdict: &verdict,
    };

    if event_name == "PreToolUse" {
        return handle_pre_tool_use(&ctx);
    }

    handle_post_tool_use(&ctx)
}

fn handle_pre_tool_use(ctx: &GuardRunContext<'_>) -> HookOutput {
    let input = ctx.input;
    let client = ctx.client;
    let raw_command = ctx.raw_command;
    let tokens = ctx.tokens;
    let project_root = ctx.project_root;
    let project_key = ctx.project_key;
    let state_dir = ctx.state_dir;
    let cfg = ctx.cfg;
    let config_note = ctx.config_note;
    let verdict = ctx.verdict;

    let local_build = get_local_heavy_build_finding(
        tokens,
        project_root,
        Some(input),
        cfg.headed_approved,
        &cfg.extra_fragments,
    );
    if let Some(ref hit) = local_build
        && !hit.allow_bypass
    {
        return deny_output(
            input,
            hit.kind,
            format!("{}{config_note}", hit.reason),
            client,
        );
    }

    if let Some(blind_wait) = get_blind_wait_finding(tokens, cfg.max_blind_sleep_seconds) {
        let mut blind_msg = format!(
            "{}. {}{config_note}",
            blind_wait.reason, blind_wait.safe_pattern
        );
        if tokens.iter().any(|t| program_name(t) == "gh") {
            blind_msg
                .push_str(" For hosted CI: attach one silent -WaitForCi watcher (jq + gh --jq).");
        }
        if cfg.advisory_only {
            return message_output(
                "PreToolUse",
                HookResultKind::Advisory,
                HOOK_NAME,
                format!("ADVISORY ONLY (TEST_GUARD_ADVISORY_ONLY=1) - {blind_msg}"),
                client,
            );
        }
        return deny_output(input, "advisory", blind_msg, client);
    }

    if let Some(hit) = local_build {
        return deny_output(
            input,
            "local-ci-consent",
            format!(
                "LOCAL CI POLICY: {}. {}{config_note}",
                hit.command_summary, hit.reason
            ),
            client,
        );
    }

    if let Some(runner_stop) = get_runner_stop_finding(tokens, project_root) {
        let msg = format!("{}{config_note}", runner_stop.message);
        if runner_stop.deny && !cfg.advisory_only {
            return deny_output(input, "data-loss", msg, client);
        }
        return message_output(
            "PreToolUse",
            HookResultKind::Advisory,
            HOOK_NAME,
            msg,
            client,
        );
    }

    if let Some(visible) = get_visible_invocation_finding(tokens) {
        let launches_test = verdict.kind != CommandVerdictKind::None
            || visible.inner_tokens.as_ref().is_some_and(|inner| {
                !inner.is_empty()
                    && get_recognized_test_command(inner, &cfg.extra_fragments).is_some()
            });
        if launches_test {
            let visible_msg = format!(
                "{}. All task processes hidden. {}{config_note}",
                visible.reason, visible.safe_form
            );
            if cfg.advisory_only {
                return message_output(
                    "PreToolUse",
                    HookResultKind::Advisory,
                    HOOK_NAME,
                    format!("ADVISORY ONLY (TEST_GUARD_ADVISORY_ONLY=1) - {visible_msg}"),
                    client,
                );
            }
            return deny_output(input, "advisory", visible_msg, client);
        }
    }

    if verdict.kind == CommandVerdictKind::None {
        if !config_note.is_empty() {
            return message_output(
                "PreToolUse",
                HookResultKind::Advisory,
                HOOK_NAME,
                config_note.trim().to_owned(),
                client,
            );
        }
        return silent_output("PreToolUse", client);
    }

    let repo_state = get_repository_state_evidence(project_root);
    if repo_state.state == "unavailable" {
        let msg = format!(
            "Test-Run-Guard: repository UNKNOWN; diagnosis={}; key={project_key}. Authorized read/retry only; no identity/ACL/owner edits.",
            repo_state.diagnosis
        );
        if cfg.advisory_only {
            return message_output(
                "PreToolUse",
                HookResultKind::Advisory,
                HOOK_NAME,
                msg,
                client,
            );
        }
        return deny_output(input, "advisory", msg, client);
    }
    let state_fp = &repo_state.binding_fingerprint;

    let mut result_path = String::new();
    let mut run_id = String::new();
    if verdict.kind == CommandVerdictKind::Raw {
        if let Some(ref cmd) = verdict.command {
            run_id = Uuid::new_v4().simple().to_string();
            let observed_path = get_per_run_state_path(state_dir, "observed", project_key, &run_id);
            result_path = get_per_run_state_path(state_dir, "result", project_key, &run_id)
                .to_string_lossy()
                .into_owned();
            let cmd_fp = get_command_fingerprint(&cmd.file_path, &cmd.arguments);
            write_observed_record_with_state(
                &observed_path,
                project_root,
                false,
                &run_id,
                true,
                (&cmd_fp, state_fp),
                &repo_state,
            );
        }
    } else if verdict.kind == CommandVerdictKind::Guarded {
        let identity = get_guarded_invocation_identity(tokens, Some(raw_command));
        if let Some(binding) =
            get_guarded_binding_finding(&identity, Some(raw_command), project_root, state_fp)
        {
            let msg = format!("{}{config_note}", binding.message);
            if binding.kind == BindingFindingKind::Unknown || cfg.advisory_only {
                return message_output(
                    "PreToolUse",
                    HookResultKind::Advisory,
                    HOOK_NAME,
                    msg,
                    client,
                );
            }
            return deny_output(input, "advisory", msg, client);
        }
        let run_id_controlled = !identity.run_id.trim().is_empty();
        let obs_run_id = if run_id_controlled {
            identity.run_id.clone()
        } else {
            Uuid::new_v4().simple().to_string()
        };
        let observed_path = get_per_run_state_path(state_dir, "observed", project_key, &obs_run_id);
        write_observed_record_with_state(
            &observed_path,
            project_root,
            true,
            &obs_run_id,
            run_id_controlled,
            (&identity.command_fingerprint, &identity.project_fingerprint),
            &repo_state,
        );
    }

    if verdict.kind != CommandVerdictKind::Raw {
        if !config_note.is_empty() {
            return message_output(
                "PreToolUse",
                HookResultKind::Advisory,
                HOOK_NAME,
                config_note.trim().to_owned(),
                client,
            );
        }
        return silent_output("PreToolUse", client);
    }

    let Some(ref cmd) = verdict.command else {
        return silent_output("PreToolUse", client);
    };
    let runner = find_guarded_runner(project_root);
    if runner == GuardedRunner::Missing {
        return message_output(
            "PreToolUse",
            HookResultKind::Advisory,
            HOOK_NAME,
            format!(
                "test ({}) unbounded; guarded runner absent for {project_root}; use \"Numera Hook Maker\" run-tests-guarded for wall/idle timeouts and process-tree cleanup.{config_note}",
                cmd.label
            ),
            client,
        );
    }

    let replacement = new_guarded_invocation(&GuardedInvocationArgs {
        runner: &runner,
        file_path: &cmd.file_path,
        arguments: &cmd.arguments,
        wall_seconds: cfg.wall_seconds,
        idle_seconds: cfg.idle_seconds,
        heartbeat_seconds: cfg.heartbeat_seconds,
        max_memory_mb: cfg.max_memory_mb,
        max_workers: cfg.max_workers,
        result_path: &result_path,
        run_id: &run_id,
        project_fingerprint: state_fp,
        assignment_prefix: &cmd.assignments,
    });

    let worker_note = if cfg.max_workers > 0 {
        format!(
            " Workers={} (HOOKMAKER_MAX_TEST_WORKERS); pass flag <={}.",
            cfg.max_workers, cfg.max_workers
        )
    } else {
        String::new()
    };
    let dd_note = " CI first: exact pushed-SHA result; cache-free checks only unless the user approves this local task. Bounds: wall+idle, shared workers, tree cleanup, no blind sleeps, native timeout. Final CI after edits; global-test-rules.md FULL, no detached owner.";

    let mut utf8_note = String::new();
    for (ti, tok) in tokens.iter().enumerate() {
        let tok_lower = tok.to_ascii_lowercase();
        let is_file_redirect = if (tok == ">" || tok == ">>") && ti + 1 < tokens.len() {
            let target = tokens[ti + 1].to_ascii_lowercase();
            !matches!(target.as_str(), "$null" | "nul" | "/dev/null")
        } else {
            matches!(
                tok_lower.as_str(),
                "out-file" | "set-content" | "tee-object" | "tee"
            )
        };
        if is_file_redirect {
            utf8_note = " Text UTF-8: documented -Encoding utf8/PYTHONUTF8=1/PYTHONIOENCODING=utf-8; Utf8-Encoding-Check validates.".to_owned();
            break;
        }
    }

    let message = format!(
        "Test-Run-Guard: advisory, {} unowned/unbounded:\n{replacement}\nExit 124=timeout; PostToolUse reads -ResultPath.{worker_note}{dd_note}{utf8_note}{config_note}",
        cmd.label
    );

    if cfg.advisory_only {
        return message_output(
            "PreToolUse",
            HookResultKind::Advisory,
            HOOK_NAME,
            format!("ADVISORY ONLY (TEST_GUARD_ADVISORY_ONLY=1) - {message}"),
            client,
        );
    }
    deny_output(input, "advisory", message, client)
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/run_guard_coverage.rs"]
mod coverage_run_guard;
