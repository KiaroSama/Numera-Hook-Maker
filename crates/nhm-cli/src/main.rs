//! Single binary entrypoint for `Numera Hook Maker`.

pub mod branding;
mod hook_cli;
mod verify_binary;

use clap::{Args, Parser, Subcommand};
use hook_cli::{HookArgs, run_hook_command};
use nhm_core::selection::parse_menu_selection;
use nhm_manager::ci_tools::{
    CiEvidenceRequest, CiReviewRequest, CostReportOptions, TrustAction, run_ci_input_evidence,
    run_ci_workload_review, run_cost_report, run_repository_trust, validate_sync_config_file,
};
use nhm_manager::fleet::{FleetSummary, preview_fleet_update, run_fleet_update};
use nhm_manager::guarded_runner::{GuardedRunRequest, run_tests_guarded};
use nhm_manager::installer::bridges::execute_upstream_bridge_event;
use nhm_manager::installer::install::{InstallRequest, install_hook};
use nhm_manager::installer::repair::repair_hook_by_id;
use nhm_manager::path_canonical::trim_trailing_dir_sep;
use nhm_manager::registry::model::InstallRecord;
use nhm_manager::registry::storage::read_install_registry;
use nhm_manager::relocate::{get_relocation_candidates, invoke_project_relocation};
use nhm_manager::results::OverallResult;
use nhm_manager::status::{
    HookStatusScanRequest, RESULT_BEGIN_MARKER, RESULT_END_MARKER, run_hook_status_scan,
};
use nhm_manager::uninstaller::discovered::uninstall_discovered_record;
use nhm_manager::uninstaller::uninstall::{UninstallRequest, uninstall_hook};
use nhm_manager::wizard::{WizardOptions, run_wizard};
use serde_json::json;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Parser)]
#[command(
    name = "Numera Hook Maker",
    version = env!("CARGO_PKG_VERSION"),
    about = "Numera Hook Maker unified hook engine, manager, upstream bridges, and CI tooling"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Debug, Subcommand)]
enum Commands {
    Wizard(WizardArgs),
    Hook(Box<HookArgs>),
    Bridge(BridgeArgs),
    Install(InstallArgs),
    Uninstall(UninstallArgs),
    UninstallDiscovered(UninstallDiscoveredArgs),
    UpdateFleet(UpdateFleetArgs),
    Status(StatusArgs),
    Repair(RepairArgs),
    Relocate(RelocateArgs),
    ValidateConfig(ValidateConfigArgs),
    RepoTrust(RepoTrustArgs),
    ReportCost(ReportCostArgs),
    RunTestsGuarded(RunTestsGuardedArgs),
    CiEvidence(CiEvidenceArgs),
    CiReview(CiReviewArgs),
    VerifyBinary(VerifyBinaryArgs),
}

#[derive(Debug, Args)]
struct WizardArgs {
    #[arg(long)]
    tool_root: Option<PathBuf>,
    #[arg(long)]
    config_path: Option<PathBuf>,
    #[arg(long)]
    no_install: bool,
}

#[derive(Debug, Args)]
struct BridgeArgs {
    /// Target upstream client: antigravity or opencode.
    client: String,
}

#[derive(Debug, Args)]
struct InstallArgs {
    #[arg(long)]
    hook: String,
    #[arg(long, default_value = "project")]
    scope: String,
    #[arg(long, default_value = "")]
    target_project: String,
    #[arg(long = "events", value_delimiter = ',')]
    events: Vec<String>,
    #[arg(long = "clients", value_delimiter = ',')]
    clients: Vec<String>,
    #[arg(long)]
    timeout: Option<u64>,
    #[arg(long, default_value = "")]
    profile: String,
    #[arg(long, default_value = "")]
    config_path: String,
    #[arg(long)]
    result_path: Option<PathBuf>,
    #[arg(long)]
    tool_root: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct UninstallArgs {
    #[arg(long)]
    record_id: String,
    #[arg(long = "clients", value_delimiter = ',')]
    clients: Vec<String>,
    #[arg(long)]
    no_retire_sync_routes: bool,
    #[arg(long)]
    result_path: Option<PathBuf>,
    #[arg(long)]
    tool_root: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct UninstallDiscoveredArgs {
    #[arg(long)]
    record_id: String,
    #[arg(long)]
    tool_root: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct UpdateFleetArgs {
    #[arg(long)]
    tool_root: Option<PathBuf>,
    #[arg(long)]
    config_path: Option<PathBuf>,
    #[arg(long)]
    json: bool,
    /// Apply changes; omit for a read-only preview.
    #[arg(long)]
    apply: bool,
}

#[derive(Debug, Args)]
struct StatusArgs {
    #[arg(long)]
    scan_root: Option<PathBuf>,
    #[arg(long)]
    include_global: bool,
    #[arg(long)]
    tool_root: Option<PathBuf>,
    #[arg(long)]
    result_path: Option<PathBuf>,
    #[arg(long)]
    no_persist: bool,
    #[arg(long, default_value_t = 0)]
    max_depth: usize,
}

#[derive(Debug, Args)]
struct RepairArgs {
    #[arg(long)]
    record_id: String,
    #[arg(long)]
    tool_root: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct RelocateArgs {
    #[arg(long)]
    tool_root: Option<PathBuf>,
    #[arg(long)]
    config_path: Option<PathBuf>,
    #[arg(long, default_value = "")]
    old_root: String,
    #[arg(long, default_value = "")]
    new_root: String,
    #[arg(long, default_value = "")]
    select: String,
    #[arg(long)]
    all: bool,
    #[arg(long)]
    alias_merge: bool,
}

#[derive(Debug, Args)]
struct ValidateConfigArgs {
    #[arg(long)]
    config_path: Option<PathBuf>,
    #[arg(long)]
    tool_root: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct RepoTrustArgs {
    #[arg(long)]
    project_root: String,
    #[arg(long)]
    approve: bool,
    #[arg(long)]
    revoke: bool,
    #[arg(long)]
    status: bool,
    #[arg(long)]
    owner_confirmed: bool,
    #[arg(long)]
    tool_root: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct ReportCostArgs {
    #[arg(long)]
    project_root: Option<PathBuf>,
    #[arg(long)]
    transcript_path: Option<PathBuf>,
    #[arg(long, default_value_t = 3)]
    newest: usize,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct RunTestsGuardedArgs {
    #[arg(long)]
    file_path: String,
    #[arg(long = "arguments", allow_hyphen_values = true)]
    arguments: Vec<String>,
    #[arg(long, default_value = "")]
    arguments_json: String,
    #[arg(long)]
    working_directory: Option<PathBuf>,
    #[arg(long, default_value_t = 120)]
    timeout_seconds: u64,
    #[arg(long)]
    idle_timeout_seconds: Option<u64>,
    /// Optional file whose advancing modification time counts as test progress.
    #[arg(long)]
    progress_file: Option<PathBuf>,
    #[arg(long)]
    heartbeat_seconds: Option<u64>,
    #[arg(long)]
    max_memory_mb: Option<u64>,
    #[arg(long, default_value = "")]
    project_fingerprint: String,
    #[arg(long, default_value = "")]
    run_id: String,
    #[arg(long)]
    result_path: Option<PathBuf>,
    #[arg(long)]
    max_workers: Option<usize>,
    #[arg(long, default_value = "")]
    suite_label: String,
}

#[derive(Debug, Args)]
struct CiEvidenceArgs {
    #[arg(long)]
    project_root: PathBuf,
    #[arg(long)]
    commit: String,
    #[arg(long = "document", required = true)]
    documents: Vec<String>,
    #[arg(long)]
    result_path: PathBuf,
    #[arg(long)]
    log_directory: Option<PathBuf>,
    #[arg(long, default_value_t = 120)]
    timeout_seconds: u64,
    #[arg(long, default_value_t = 200)]
    max_candidates: usize,
    #[arg(long, default_value_t = 8_388_608)]
    max_content_bytes: usize,
    #[arg(long)]
    tool_root: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct CiReviewArgs {
    #[arg(long)]
    record_id: String,
    #[arg(long)]
    client: String,
    #[arg(long)]
    policy_path: PathBuf,
    #[arg(long)]
    repository: String,
    #[arg(long)]
    commit: String,
    #[arg(long)]
    branch: String,
    #[arg(long)]
    expected_policy_hash: String,
    #[arg(long)]
    apply: bool,
    #[arg(long)]
    review_confirmed: bool,
    #[arg(long)]
    tool_root: Option<PathBuf>,
}

#[derive(Debug, Args)]
struct VerifyBinaryArgs {
    #[arg(long)]
    executable: PathBuf,
    #[arg(long)]
    target: String,
    #[arg(long)]
    logo: PathBuf,
}

fn default_tool_root(explicit: Option<&PathBuf>) -> PathBuf {
    if let Some(p) = explicit {
        return p.clone();
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        let bin_parent = if parent
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.eq_ignore_ascii_case("bin"))
        {
            parent.parent().unwrap_or(parent)
        } else {
            parent
        };
        if bin_parent.join("sync-hooks.example.json").is_file()
            || bin_parent.join("crates").is_dir()
            || bin_parent.join("state").is_dir()
        {
            return bin_parent.to_path_buf();
        }
    }
    std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
}

fn install_ctrlc_handler() {
    let _ = ctrlc::set_handler(|| {
        std::process::exit(130);
    });
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let code = match cli.command {
        None => {
            install_ctrlc_handler();
            run_wizard(&WizardOptions::default())
        }
        Some(Commands::Wizard(w)) => {
            install_ctrlc_handler();
            let tr = default_tool_root(w.tool_root.as_ref());
            let cfg = w.config_path.unwrap_or_else(|| tr.join("sync-hooks.json"));
            run_wizard(&WizardOptions {
                tool_root: tr,
                config_path: cfg,
                no_install: w.no_install,
            })
        }
        Some(Commands::Hook(h)) => {
            let tr = default_tool_root(None);
            run_hook_command(&h, &tr)
        }
        Some(Commands::Bridge(b)) => {
            let mut stdin_raw = String::new();
            let _ = std::io::stdin().read_to_string(&mut stdin_raw);
            let out = execute_upstream_bridge_event(&b.client, &stdin_raw);
            println!("{out}");
            0
        }
        Some(Commands::Install(a)) => {
            let tr = default_tool_root(a.tool_root.as_ref());
            let report = install_hook(&InstallRequest {
                tool_root: tr,
                hook_name: a.hook,
                scope: a.scope,
                target_project: a.target_project,
                events: a.events,
                clients: a.clients,
                timeout: a.timeout,
                profile: a.profile,
                config_path: a.config_path,
                result_path: a.result_path,
                batch_backup_stamp: String::new(),
                skip_registry_write: false,
            });
            for m in &report.messages {
                println!("{m}");
            }
            if let Some(ref e) = report.error {
                eprintln!("{e}");
            }
            if matches!(report.overall, OverallResult::Ok | OverallResult::Partial) {
                0
            } else {
                1
            }
        }
        Some(Commands::Uninstall(a)) => {
            let tr = default_tool_root(a.tool_root.as_ref());
            let report = uninstall_hook(&UninstallRequest {
                tool_root: tr,
                record_id: a.record_id,
                clients: a.clients,
                retire_sync_routes: !a.no_retire_sync_routes,
                result_path: a.result_path,
                batch_backup_stamp: String::new(),
                skip_registry_write: false,
            });
            for m in &report.messages {
                println!("{m}");
            }
            if let Some(ref e) = report.error {
                eprintln!("{e}");
            }
            if matches!(report.overall, OverallResult::Ok | OverallResult::Partial) {
                0
            } else {
                1
            }
        }
        Some(Commands::UninstallDiscovered(a)) => {
            let tr = default_tool_root(a.tool_root.as_ref());
            match uninstall_discovered_record(&tr, &a.record_id) {
                Ok(()) => {
                    println!("Removed discovered hook '{}'.", a.record_id);
                    0
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        Some(Commands::UpdateFleet(a)) => {
            let tr = default_tool_root(a.tool_root.as_ref());
            let summary = if a.apply {
                run_fleet_update(&tr, a.config_path.as_deref())
            } else {
                preview_fleet_update(&tr)
            };
            print_fleet_summary(&summary, a.json, a.apply);
            if summary.failed > 0 { 1 } else { 0 }
        }
        Some(Commands::Status(a)) => {
            let tr = default_tool_root(a.tool_root.as_ref());
            let scan_root = a
                .scan_root
                .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
            let has_res = a.result_path.is_some();
            match run_hook_status_scan(&HookStatusScanRequest {
                scan_root,
                include_global: a.include_global,
                tool_root: tr,
                result_path: a.result_path,
                no_persist: a.no_persist,
                max_depth: a.max_depth,
            }) {
                Ok(res) => {
                    if !has_res {
                        println!("{RESULT_BEGIN_MARKER}");
                        println!("{}", res.document);
                        println!("{RESULT_END_MARKER}");
                    }
                    println!("{}", res.summary_line);
                    res.exit_code
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        Some(Commands::Repair(a)) => {
            let tr = default_tool_root(a.tool_root.as_ref());
            match repair_hook_by_id(&tr, &a.record_id) {
                Ok(rep) => {
                    if let Some(ref e) = rep.error {
                        eprintln!("{e}");
                    }
                    if matches!(rep.overall, OverallResult::Ok | OverallResult::Partial) {
                        0
                    } else {
                        1
                    }
                }
                Err(e) => {
                    eprintln!("{e}");
                    1
                }
            }
        }
        Some(Commands::Relocate(a)) => run_relocate_cli(&a),
        Some(Commands::ValidateConfig(a)) => {
            let tr = default_tool_root(a.tool_root.as_ref());
            let cfg = a.config_path.unwrap_or_else(|| tr.join("sync-hooks.json"));
            match validate_sync_config_file(&cfg) {
                Ok(msg) => {
                    println!("{msg}");
                    0
                }
                Err(err) => {
                    eprintln!("{err}");
                    1
                }
            }
        }
        Some(Commands::RepoTrust(a)) => {
            let tr = default_tool_root(a.tool_root.as_ref());
            let chosen = [a.approve, a.revoke, a.status]
                .into_iter()
                .filter(|&b| b)
                .count();
            if chosen != 1 {
                eprintln!("Choose exactly one of --approve, --revoke or --status.");
                3
            } else {
                let action = if a.approve {
                    TrustAction::Approve {
                        owner_confirmed: a.owner_confirmed,
                    }
                } else if a.revoke {
                    TrustAction::Revoke
                } else {
                    TrustAction::Status
                };
                match run_repository_trust(&tr, &a.project_root, action) {
                    Ok(msg) => {
                        println!("{msg}");
                        0
                    }
                    Err((code, msg)) => {
                        eprintln!("{msg}");
                        code
                    }
                }
            }
        }
        Some(Commands::ReportCost(a)) => {
            match run_cost_report(&CostReportOptions {
                project_root: a.project_root,
                transcript_path: a.transcript_path,
                newest: a.newest,
                json: a.json,
            }) {
                Ok((_out, rendered)) => {
                    println!("{rendered}");
                    0
                }
                Err((code, msg)) => {
                    eprintln!("{msg}");
                    code
                }
            }
        }
        Some(Commands::RunTestsGuarded(a)) => {
            let parsed_json = if a.arguments_json.trim().is_empty() {
                Ok(Vec::new())
            } else {
                serde_json::from_str::<Vec<String>>(&a.arguments_json)
            };
            match parsed_json {
                Err(e) => {
                    eprintln!("Invalid --arguments-json array: {e}");
                    1
                }
                Ok(mut arguments) => {
                    arguments.extend(a.arguments);
                    match run_tests_guarded(&GuardedRunRequest {
                        file_path: a.file_path,
                        arguments,
                        working_directory: a.working_directory,
                        timeout_seconds: a.timeout_seconds,
                        idle_timeout_seconds: a.idle_timeout_seconds,
                        progress_file: a.progress_file,
                        heartbeat_seconds: a.heartbeat_seconds,
                        max_memory_mb: a.max_memory_mb,
                        project_fingerprint: a.project_fingerprint,
                        run_id: a.run_id,
                        result_path: a.result_path,
                        max_workers: a.max_workers,
                        suite_label: a.suite_label,
                    }) {
                        Ok(rep) => {
                            if !rep.stdout.is_empty() {
                                print!("{}", rep.stdout);
                            }
                            if !rep.stderr.is_empty() {
                                eprint!("{}", rep.stderr);
                            }
                            rep.exit_code
                        }
                        Err(e) => {
                            eprintln!("{e}");
                            1
                        }
                    }
                }
            }
        }
        Some(Commands::CiEvidence(a)) => {
            let tr = default_tool_root(a.tool_root.as_ref());
            let out = run_ci_input_evidence(&CiEvidenceRequest {
                tool_root: tr,
                project_root: a.project_root,
                commit: a.commit,
                documents: a.documents,
                result_path: a.result_path,
                log_directory: a.log_directory,
                timeout_seconds: a.timeout_seconds,
                max_candidates: a.max_candidates,
                max_content_bytes: a.max_content_bytes,
            });
            if out.exit_code == 1 {
                eprintln!("{}", out.message);
            } else {
                println!("{}", out.message);
            }
            out.exit_code
        }
        Some(Commands::CiReview(a)) => {
            let tr = default_tool_root(a.tool_root.as_ref());
            let out = run_ci_workload_review(&CiReviewRequest {
                tool_root: tr,
                record_id: a.record_id,
                client: a.client,
                policy_path: a.policy_path,
                repository: a.repository,
                commit: a.commit,
                branch: a.branch,
                expected_policy_hash: a.expected_policy_hash,
                apply: a.apply,
                review_confirmed: a.review_confirmed,
            });
            if out.exit_code == 0 {
                println!("{}", out.message);
            } else {
                eprintln!("{}", out.message);
            }
            out.exit_code
        }
        Some(Commands::VerifyBinary(a)) => {
            let png = std::hint::black_box(branding::EMBEDDED_LOGO_PNG);
            let ico = std::hint::black_box(branding::EMBEDDED_LOGO_ICO);
            let _ = (png.len(), ico.len());
            match verify_binary::verify_release_binary(&a.executable, &a.target, &a.logo) {
                Ok(()) => {
                    println!(
                        "Verified '{}' for target '{}' with embedded logo '{}'.",
                        a.executable.display(),
                        a.target,
                        a.logo.display()
                    );
                    0
                }
                Err(err) => {
                    eprintln!("{err}");
                    1
                }
            }
        }
    };
    let clamped = if code == 0 {
        0u8
    } else if (1..=255).contains(&code) {
        code as u8
    } else {
        1u8
    };
    ExitCode::from(clamped)
}

fn print_fleet_summary(s: &FleetSummary, as_json: bool, apply: bool) {
    let mode = if apply { "apply" } else { "preview" };
    if as_json {
        println!(
            "{}",
            json!({
                "mode": mode,
                "totalManaged": s.total_managed,
                "current": s.current,
                "stale": s.stale,
                "pendingMigration": s.pending_migration,
                "unreachable": s.unreachable,
                "skipped": s.skipped,
                "updated": s.updated,
                "failed": s.failed,
                "bridgesSynced": s.bridges_synced,
                "legacyScriptsCleaned": s.legacy_scripts_cleaned,
                "errors": s.errors,
            })
        );
    } else {
        println!(
            "Fleet {mode}: total={} current={} stale={} pendingMigration={} unreachable={} skipped={} updated={} failed={} bridgesSynced={} legacyScriptsCleaned={}",
            s.total_managed,
            s.current,
            s.stale,
            s.pending_migration,
            s.unreachable,
            s.skipped,
            s.updated,
            s.failed,
            s.bridges_synced,
            s.legacy_scripts_cleaned
        );
        if !apply {
            if s.failed == 0 {
                println!("No changes made. Use --apply to update the fleet.");
            } else {
                println!("No changes made. Resolve the reported errors before applying.");
            }
        }
        for err in &s.errors {
            eprintln!("ERROR: {err}");
        }
    }
}

fn run_relocate_cli(a: &RelocateArgs) -> i32 {
    let tr = default_tool_root(a.tool_root.as_ref());
    let cfg = a
        .config_path
        .clone()
        .unwrap_or_else(|| tr.join("sync-hooks.json"));

    if !a.old_root.trim().is_empty() && !a.new_root.trim().is_empty() {
        let candidates = get_relocation_candidates(&tr, &cfg);
        let mut matching_records: Vec<InstallRecord> = candidates
            .into_iter()
            .find(|c| Path::new(&c.old_root) == Path::new(&a.old_root))
            .map(|c| c.records)
            .unwrap_or_default();
        if matching_records.is_empty() {
            let wanted = trim_trailing_dir_sep(a.old_root.trim());
            let reg = read_install_registry(&tr);
            matching_records = reg
                .installs
                .into_iter()
                .filter_map(|rec| rec.into_managed())
                .filter(|rec| {
                    let root = trim_trailing_dir_sep(rec.target_project_root.trim());
                    if cfg!(windows) {
                        root.eq_ignore_ascii_case(&wanted)
                    } else {
                        root == wanted
                    }
                })
                .collect();
        }
        let out = invoke_project_relocation(
            &a.old_root,
            &a.new_root,
            &matching_records,
            &tr,
            &cfg,
            a.alias_merge,
        );
        println!(
            "Relocated {} -> {} (installed={}, failed={}, syncRootsUpdated={})",
            out.old_root, out.new_root, out.installed, out.install_failed, out.config_change.roots
        );
        for err in &out.failures {
            eprintln!("ERROR: {err}");
        }
        return if out.install_failed > 0 { 1 } else { 0 };
    }

    let candidates = get_relocation_candidates(&tr, &cfg);
    if candidates.is_empty() {
        println!("No relocation candidates found.");
        return 0;
    }
    let expr = if a.all || a.select.trim().is_empty() {
        "All"
    } else {
        a.select.trim()
    };
    let sel = match parse_menu_selection(expr, candidates.len()) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("{e}");
            return 1;
        }
    };
    if sel.is_cancel() {
        println!("Relocation canceled.");
        return 0;
    }
    for idx in sel.indices() {
        let c = &candidates[idx - 1];
        println!("[{idx}] {} ({} record(s))", c.old_root, c.records.len());
    }
    0
}
