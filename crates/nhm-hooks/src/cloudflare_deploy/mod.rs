//! Port of `hooks/Cloudflare-Deploy/Cloudflare-Deploy.ps1`.

pub mod acknowledgment;
pub mod cleanup_evidence;

use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_core::clock::Utc;
use nhm_core::git_meta::get_git_hub_repository;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, client_label};
use serde_json::Value;

use crate::common::{
    GateReceiptGuard, StopTarget, hookmaker_state_dir, read_hook_env_for, silent_output,
    stop_block_output, test_stop_stand_down,
};

use acknowledgment::{
    get_deployment_configuration_path, get_deployment_cooldown_path, test_deployment_acknowledgment,
};
use cleanup_evidence::{
    CLEANUP_RELEASE_READY_CATEGORIES, get_cleanup_evidence_verdict, test_cleanup_installed,
};

pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let receipt = GateReceiptGuard::start(input, "Cloudflare-Deploy");
    let event_name = input
        .hook_event_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("Stop");
    if test_stop_stand_down(input, "Cloudflare-Deploy")
        || !matches!(event_name, "Stop" | "SubagentStop")
        || client.is_none()
    {
        return receipt.finish(silent_output(event_name, client));
    }

    let cwd = input.cwd.as_deref().unwrap_or("").trim();
    if cwd.is_empty() || !Path::new(cwd).is_dir() {
        return receipt.finish(silent_output(event_name, client));
    }
    let Some(wrangler_path) = get_deployment_configuration_path(Path::new(cwd)) else {
        return receipt.finish(silent_output(event_name, client));
    };
    let wrangler_config = wrangler_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("wrangler.toml")
        .to_owned();

    let config = read_hook_env_for("Cloudflare-Deploy");
    let cooldown_minutes: i64 = config
        .get("COOLDOWN_MINUTES")
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|&v| (0..=10080).contains(&v))
        .unwrap_or(30);
    let deploy_command = config
        .get("DEPLOY_COMMAND")
        .map(String::as_str)
        .filter(|s| !s.is_empty())
        .unwrap_or("npx wrangler deploy");

    let session_id = input.session_id.as_deref().unwrap_or("");
    let Some(head_sha) = test_release_ready(cwd, session_id) else {
        return receipt.finish(silent_output(event_name, client));
    };
    let Some(state_dir) = hookmaker_state_dir() else {
        return receipt.finish(silent_output(event_name, client));
    };
    let client_name = client_label(client);
    let Ok(cooldown_path) =
        get_deployment_cooldown_path(cwd, client_name, &head_sha, &wrangler_path, &state_dir)
    else {
        return receipt.finish(silent_output(event_name, client));
    };
    if cooldown_path.is_file()
        && let Ok(raw) = fs::read_to_string(&cooldown_path)
        && let Ok(dt) = Utc::parse_from_rfc3339(raw.trim())
        && (Utc::now() - dt).as_mins() < cooldown_minutes
    {
        return receipt.finish(silent_output(event_name, client));
    }
    if test_deployment_acknowledgment(cwd, client_name, &head_sha, &wrangler_path, &state_dir) {
        return receipt.finish(silent_output(event_name, client));
    }

    let quote = crate::cross_project_sync::route_state::convert_to_sync_command_argument;
    let invoke = if cfg!(windows) { "& " } else { "" };
    let program = quote("Numera Hook Maker");
    let root_arg = quote(cwd);
    let evidence_arg = quote("<reviewed local evidence.json>");
    let reason = [
        format!(
            "CLOUDFLARE DEPLOY CHECK: {wrangler_config}; SHA={head_sha}; clean/synced, exact-SHA CI green, cleanup clean. Config != deploy."
        ),
        "BEFORE deploy: global-project-lifecycle-rules.md + cloudflare/wrangler contracts FULL. Authorized release only: exact SHA/CI, clean secrets/temp, reviewed bindings/migrations. Partial/docs/unknown: NO deploy.".to_owned(),
        "Explicit Wrangler env: review account/name, vars, D1/KV/R2/Queues/DO+migrations, routes/crons; no secret values.".to_owned(),
        format!("Warranted only: {deploy_command}"),
        "Exit0!=live proof; exact-SHA deploy + real health/log/route/binding postchecks or reviewed no-ship. Record env/Worker/SHA/URL, no secrets. Missing=UNVERIFIED; no blind redeploy.".to_owned(),
        format!(
            "Ack without deploy (HOOKS.md): {invoke}{program} hook Cloudflare-Deploy --acknowledge --project-root {root_arg} --client {client_name} --commit {head_sha} --evidence-path {evidence_arg} --review-confirmed."
        ),
    ]
    .join("\n");

    let out = stop_block_output(
        input,
        StopTarget {
            hook_name: "Cloudflare-Deploy",
            event_name,
            finding_fingerprint: "",
            condition: "",
        },
        reason,
        &config,
        client,
    );
    receipt.finish(
        out.with_delivery_fingerprint(head_sha)
            .with_delivery_marker(Some((cooldown_path, Utc::now().to_rfc3339()))),
    )
}

fn test_release_ready(root: &str, session_id: &str) -> Option<String> {
    let inside = git_stdout(root, &["rev-parse", "--is-inside-work-tree"])?;
    if inside.trim() != "true" {
        return None;
    }
    let status = git_stdout(root, &["status", "--porcelain"])?;
    if !status.trim().is_empty() {
        return None;
    }
    let head_sha = git_stdout(root, &["rev-parse", "HEAD"])?.trim().to_owned();
    if head_sha.is_empty() {
        return None;
    }
    let upstream = git_stdout(root, &["rev-parse", "--abbrev-ref", "@{upstream}"])?
        .trim()
        .to_owned();
    if upstream.is_empty() {
        return None;
    }
    let ahead_raw = git_stdout(root, &["rev-list", "--count", &format!("{upstream}..HEAD")])?;
    if ahead_raw.trim().parse::<i64>().ok() != Some(0) {
        return None;
    }
    let wf_dir = Path::new(root).join(".github").join("workflows");
    let uses_ci = wf_dir.is_dir()
        && fs::read_dir(&wf_dir).ok().is_some_and(|rd| {
            rd.filter_map(Result::ok).any(|e| {
                e.path()
                    .extension()
                    .and_then(|s| s.to_str())
                    .is_some_and(|ext| matches!(ext, "yml" | "yaml"))
            })
        });
    if uses_ci {
        let repo = get_git_hub_repository(root)?;
        let out = Command::new("gh")
            .args([
                "run",
                "list",
                "--repo",
                &repo.repository,
                "--commit",
                &head_sha,
                "--json",
                "status,conclusion",
                "--limit",
                "20",
            ])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        let runs: Vec<Value> = serde_json::from_slice(&out.stdout).ok()?;
        if runs.is_empty() {
            return None;
        }
        for run in &runs {
            if run.get("status").and_then(Value::as_str) != Some("completed")
                || run.get("conclusion").and_then(Value::as_str) != Some("success")
            {
                return None;
            }
        }
    }
    if test_cleanup_installed(root) {
        let state_dir = hookmaker_state_dir()?;
        let cat = get_cleanup_evidence_verdict(root, session_id, &state_dir);
        if !CLEANUP_RELEASE_READY_CATEGORIES.contains(&cat.as_str()) {
            return None;
        }
    }
    Some(head_sha)
}

fn git_stdout(root: &str, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    Some(String::from_utf8_lossy(&out.stdout).into_owned())
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/cf_mod.rs"]
mod coverage_cf_mod;
