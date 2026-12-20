//! Dispatcher for `hook <NAME>` including `--git-pre-push` and per-hook management CLI modes.

use clap::Args;
use nhm_hooks::{
    ci_status_check, cloudflare_deploy, cross_project_sync, dispatch_hook, docs_freshness_check,
    secrets_check, test_completion_check, utf8_encoding_check,
};
use nhm_manager::installer::resolve_binary_command_path;
use nhm_manager::registry::storage::get_install_state_dir;
use nhm_protocol::client::{HookInput, HookResultKind, resolve_hook_client_id, write_hook_result};
use std::io::Read;
use std::path::PathBuf;

#[derive(Debug, Args)]
pub struct HookArgs {
    /// Hook internal or friendly name (e.g. Secrets-Check, Ci-Status-Check).
    pub name: String,
    #[arg(long, default_value = "")]
    pub client: String,
    #[arg(long, default_value = "")]
    pub profile: String,
    #[arg(long, default_value = "")]
    pub config_path: String,
    #[arg(long, default_value = "")]
    pub route: String,
    #[arg(long)]
    pub git_pre_push: bool,
    #[arg(long)]
    pub acknowledge: bool,
    #[arg(long)]
    pub review_confirmed: bool,
    #[arg(long)]
    pub wait_for_ci: bool,
    #[arg(long)]
    pub report_external_blocker: bool,
    #[arg(long, default_value = "")]
    pub project_root: String,
    #[arg(long, default_value = "")]
    pub commit: String,
    #[arg(long, default_value = "")]
    pub expected_sha: String,
    #[arg(long, default_value = "")]
    pub impact_fingerprint: String,
    #[arg(long, default_value = "")]
    pub content_fingerprint: String,
    #[arg(long, default_value = "")]
    pub result: String,
    #[arg(long, default_value = "")]
    pub files: String,
    #[arg(long, default_value = "")]
    pub reason: String,
    #[arg(long, default_value = "")]
    pub evidence_path: String,
    #[arg(long, default_value = "")]
    pub classification: String,
    #[arg(long, default_value = "")]
    pub resolve_incident: String,
    #[arg(long, default_value = "")]
    pub recovery_run_id: String,
    #[arg(long, default_value = "")]
    pub audit_evidence: String,
    #[arg(long, default_value = "")]
    pub apply_disposition: String,
    #[arg(long, default_value = "")]
    pub transcript_path: String,
    #[arg(long, default_value = "")]
    pub record_id: String,
    #[arg(long)]
    pub policy_path: Option<PathBuf>,
}

pub fn run_hook_command(args: &HookArgs, tool_root: &std::path::Path) -> i32 {
    let key = args.name.trim().to_ascii_lowercase();

    if args.git_pre_push {
        if let Ok(root) = std::env::current_dir()
            && let Some(dir) = nhm_manager::installer::native_git::native_runtime(&root, &key)
        {
            nhm_hooks::common::bind_runtime(&key, dir, 0);
        }
        return run_git_pre_push(&key);
    }

    if let Some(code) = try_run_special_mode(&key, args, tool_root) {
        return code;
    }

    let mut stdin_raw = String::new();
    let _ = std::io::stdin().read_to_string(&mut stdin_raw);

    let mut input = HookInput::from_json_str(&stdin_raw).unwrap_or_default();
    if !args.profile.trim().is_empty() {
        input.extra.insert(
            "profile".to_owned(),
            serde_json::Value::String(args.profile.clone()),
        );
    }
    if !args.config_path.trim().is_empty() {
        input.extra.insert(
            "config_path".to_owned(),
            serde_json::Value::String(args.config_path.clone()),
        );
    }

    let client = if args.client.trim().is_empty() {
        resolve_hook_client_id(None)
    } else {
        resolve_hook_client_id(Some(&args.client))
    };

    if let Some(client) = client
        && let Some((dir, timeout)) = nhm_manager::installer::runtime::installed_runtime(
            tool_root,
            &args.record_id,
            &key,
            client.as_str(),
        )
    {
        nhm_hooks::common::bind_runtime(&key, dir, timeout);
    }
    let mut boundary_val = input.to_value();
    nhm_protocol::task_identity::register_user_task_boundary(&mut boundary_val);

    let is_custom = key.starts_with(nhm_manager::custom_hooks::PREFIX);
    let output = if matches!(
        key.as_str(),
        "cross-project-.ai-knowledge-sync" | "cross-project-ai-knowledge-sync"
    ) {
        let path =
            (!args.config_path.trim().is_empty()).then(|| std::path::Path::new(&args.config_path));
        Ok(cross_project_sync::execute_binding(
            &input,
            client,
            path,
            &args.profile,
            &args.route,
        ))
    } else if key == "ci-status-check" && !args.record_id.is_empty() {
        let policy = nhm_manager::ci_tools::review::native_policy_path(
            tool_root,
            &args.record_id,
            &args.client,
        )
        .filter(|path| path.is_file());
        Ok(ci_status_check::execute_with_policy(&input, client, policy))
    } else if is_custom {
        nhm_manager::custom_hooks::CustomHook::load(tool_root, &key).and_then(|custom| {
            if custom.uses_git_sync() {
                dispatch_hook("Git-Sync-Check", &input, client)
                    .map(|out| out.with_hook_name(&key))
                    .map_err(|e| e.to_string())
            } else {
                custom.output(tool_root, &input, client)
            }
        })
    } else {
        dispatch_hook(&args.name, &input, client).map_err(|e| e.to_string())
    };
    match output {
        Ok(output) => match write_hook_result(&output, (!is_custom).then_some(&input)) {
            Ok(outcome) => outcome.exit_code,
            Err(e) => {
                eprintln!("Failed writing hook output: {e}");
                1
            }
        },
        Err(err) => {
            eprintln!("{err}");
            1
        }
    }
}

fn run_git_pre_push(key: &str) -> i32 {
    let mut stdin_raw = String::new();
    let _ = std::io::stdin().read_to_string(&mut stdin_raw);
    let ref_lines: Vec<String> = stdin_raw
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect();
    let cwd = std::env::current_dir()
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| ".".to_owned());

    match key {
        "ignore-rules-check" => {
            let input = HookInput {
                hook_event_name: Some("GitPrePush".to_owned()),
                cwd: Some(cwd),
                ..Default::default()
            };
            match dispatch_hook("Ignore-Rules-Check", &input, None) {
                Ok(out) => {
                    if !out.message.trim().is_empty() {
                        eprintln!("{}", out.message);
                    }
                    if out.kind == HookResultKind::Block {
                        1
                    } else {
                        0
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        "secrets-check" => match secrets_check::evaluate_secrets(&cwd, true, &ref_lines) {
            Some((msg, is_blocking, _)) => {
                if !msg.trim().is_empty() {
                    eprintln!("{msg}");
                }
                if is_blocking { 1 } else { 0 }
            }
            None => 0,
        },
        "utf8-encoding-check" => {
            match utf8_encoding_check::evaluate_git_pre_push(&cwd, &ref_lines) {
                Some((msg, code)) => {
                    if !msg.trim().is_empty() {
                        eprintln!("{msg}");
                    }
                    code
                }
                None => 0,
            }
        }
        _ => {
            let _ = resolve_binary_command_path(None);
            eprintln!("Hook '{key}' does not implement --git-pre-push.");
            1
        }
    }
}

fn try_run_special_mode(key: &str, args: &HookArgs, tool_root: &std::path::Path) -> Option<i32> {
    match key {
        "docs-freshness-check" if args.acknowledge => {
            match docs_freshness_check::acknowledge(
                &args.project_root,
                &args.impact_fingerprint,
                &args.result,
                &args.files,
                &args.reason,
            ) {
                Ok(msg) => {
                    println!("{msg}");
                    Some(0)
                }
                Err(e) => {
                    eprintln!("{e}");
                    Some(1)
                }
            }
        }
        "cloudflare-deploy" if args.acknowledge => {
            let client = if args.client.trim().is_empty() {
                "claude"
            } else {
                &args.client
            };
            let code = cloudflare_deploy::acknowledgment::invoke_deployment_acknowledgment(
                &args.project_root,
                client,
                &args.commit,
                std::path::Path::new(&args.evidence_path),
                args.review_confirmed,
            );
            Some(code)
        }
        "cross-project-.ai-knowledge-sync" if args.acknowledge => {
            let cfg_opt =
                (!args.config_path.trim().is_empty()).then(|| PathBuf::from(&args.config_path));
            match cross_project_sync::acknowledge_review(
                &args.project_root,
                &args.profile,
                &args.route,
                cfg_opt.as_deref(),
                &args.content_fingerprint,
            ) {
                Ok(msg) => {
                    if !msg.is_empty() {
                        println!("{msg}");
                    }
                    Some(0)
                }
                Err(e) => {
                    eprintln!("{e}");
                    Some(1)
                }
            }
        }
        "test-completion-check" if !args.resolve_incident.is_empty() => {
            match test_completion_check::resolve_incident_cli(
                &args.resolve_incident,
                &args.recovery_run_id,
                &args.project_root,
                &args.reason,
            ) {
                Ok(()) => Some(0),
                Err(e) => {
                    eprintln!("{e}");
                    Some(1)
                }
            }
        }
        "test-completion-check" if !args.audit_evidence.is_empty() => {
            match test_completion_check::audit_evidence_cli(
                &args.project_root,
                std::path::Path::new(&args.audit_evidence),
            ) {
                Ok(()) => Some(0),
                Err(e) => {
                    eprintln!("{e}");
                    Some(1)
                }
            }
        }
        "test-completion-check" if !args.apply_disposition.is_empty() => {
            match test_completion_check::apply_disposition_cli(
                &args.project_root,
                std::path::Path::new(&args.apply_disposition),
                std::path::Path::new(&args.transcript_path),
                &args.record_id,
            ) {
                Ok(()) => Some(0),
                Err(e) => {
                    eprintln!("{e}");
                    Some(1)
                }
            }
        }
        "ci-status-check" if args.wait_for_ci => {
            let cwd = non_empty_or_cwd(&args.project_root);
            let state_dir = get_install_state_dir(tool_root);
            let policy_path = args
                .policy_path
                .clone()
                .unwrap_or_else(|| PathBuf::from(&cwd).join(".hookmaker-ci-policy.json"));
            match ci_status_check::cli::invoke_ci_wait_command(
                &cwd,
                &args.expected_sha,
                &state_dir,
                &policy_path,
            ) {
                Ok(msg) => {
                    println!("{msg}");
                    Some(0)
                }
                Err((code, msg)) => {
                    eprintln!("{msg}");
                    Some(code)
                }
            }
        }
        "ci-status-check" if args.report_external_blocker => {
            let cwd = non_empty_or_cwd(&args.project_root);
            let state_dir = get_install_state_dir(tool_root);
            let policy_path = args
                .policy_path
                .clone()
                .unwrap_or_else(|| PathBuf::from(&cwd).join(".hookmaker-ci-policy.json"));
            match ci_status_check::cli::report_external_blocker(
                &cwd,
                &args.classification,
                &args.reason,
                &state_dir,
                &policy_path,
            ) {
                Ok(msg) => {
                    println!("{msg}");
                    Some(0)
                }
                Err(e) => {
                    eprintln!("{e}");
                    Some(1)
                }
            }
        }
        _ => None,
    }
}

fn non_empty_or_cwd(raw: &str) -> String {
    if raw.trim().is_empty() {
        std::env::current_dir()
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| ".".to_owned())
    } else {
        raw.to_owned()
    }
}
