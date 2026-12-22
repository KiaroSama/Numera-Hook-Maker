//! Local self-hosted runner retirement inventory (`_ciretirement.ps1`)
//! and live idle runner detection (`_runneralive.ps1`) with V106 fixes.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use nhm_core::hash::short_hash;
use nhm_core::manual_workflow::test_manual_self_hosted_repo;
use nhm_core::process_tree::get_process_snapshot;
use nhm_protocol::client::{ClientId, HookInput, HookOutput};
use regex::Regex;
use serde_json::Value;

use crate::common::{StopTarget, stop_block_output};

use super::api::{
    CiRuntimeCtx, dotnet_to_lower_invariant, json_id_or_str, json_str, read_ci_workload_collection,
    run_command_bounded,
};
use super::private_infra::get_ci_remote_tip;

static RE_AGENT_NAME: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^[A-Za-z0-9._-]{1,100}$").ok());
static RE_POS_INT: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^[1-9][0-9]*$").ok());
static RE_DISTRO: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^[A-Za-z0-9_.-]+$").ok());
static RE_RETIRE_BAD_LABEL: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)sengi|circleci|managed|shared|cloud").ok());
static RE_DIGITS: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^\d+$").ok());

#[derive(Debug, Clone)]
pub struct LocalRunnerEntry {
    pub id: String,
    pub name: String,
    pub os: &'static str,
    pub distro: String,
    pub service: String,
    pub path: String,
    pub idle: bool,
    pub owned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveProjectRunner {
    pub checked: bool,
    pub pids: Vec<i64>,
    pub scoped_pids: BTreeMap<String, Vec<i64>>,
    pub stop: String,
}

fn wsl_program() -> String {
    #[cfg(test)]
    if let Ok(p) = std::env::var("NHM_TEST_WSL_BIN")
        && !p.trim().is_empty()
    {
        return p;
    }
    "wsl.exe".to_owned()
}

/// V106 fix (`_ciretirement.ps1:28,42`): normalizes `\` -> `/` on Windows runner
/// executable paths before comparing against service `ImagePath`.
pub fn normalize_windows_runner_path(path: &str) -> String {
    path.trim().trim_matches('"').replace('\\', "/")
}

pub fn test_ci_runner_local_config(config: &Value, repo_slug: &str, service: &str) -> bool {
    let name = json_str(config.get("agentName"));
    let id = json_id_or_str(config.get("agentId"));
    let url = json_str(config.get("gitHubUrl"));
    let work = json_str(config.get("workFolder"));
    let expected_svc = format!("actions.runner.{}.{name}", repo_slug.replace('/', "-"));
    RE_AGENT_NAME.as_ref().is_some_and(|re| re.is_match(&name))
        && RE_POS_INT.as_ref().is_some_and(|re| re.is_match(&id))
        && url.eq_ignore_ascii_case(&format!("https://github.com/{repo_slug}"))
        && work == "_work"
        && service.eq_ignore_ascii_case(&expected_svc)
}

pub fn test_ci_runner_physical_path(path: &Path, is_file: bool) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.is_dir() == is_file {
        return false;
    }
    let mut cur = Some(path);
    while let Some(p) = cur {
        let Ok(m) = fs::symlink_metadata(p) else {
            return false;
        };
        if m.file_type().is_symlink() {
            return false;
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if (m.file_attributes() & 0x400) != 0 {
                return false;
            }
        }
        cur = p.parent().filter(|parent| !parent.as_os_str().is_empty());
    }
    true
}

pub fn get_ci_local_runner_inventory(project_root: &str, repo_slug: &str) -> Vec<LocalRunnerEntry> {
    let mut out = Vec::new();
    let win_root = Path::new(project_root).join(".ci-runner-win");
    let config_path = win_root.join(".runner");
    let svc_path = win_root.join(".service");
    let exe_path = win_root.join("bin").join("RunnerService.exe");
    let work_path = win_root.join("_work");

    if test_ci_runner_physical_path(&config_path, true)
        && test_ci_runner_physical_path(&svc_path, true)
        && test_ci_runner_physical_path(&exe_path, true)
        && test_ci_runner_physical_path(&work_path, false)
    {
        let svc_len = fs::metadata(&svc_path).map(|m| m.len()).unwrap_or(u64::MAX);
        let cfg_len = fs::metadata(&config_path)
            .map(|m| m.len())
            .unwrap_or(u64::MAX);
        if svc_len <= 512
            && cfg_len <= 4096
            && let (Ok(svc_raw), Ok(cfg_raw)) = (
                fs::read_to_string(&svc_path),
                fs::read_to_string(&config_path),
            )
            && let Ok(settings) =
                serde_json::from_str::<Value>(cfg_raw.trim_start_matches('\u{feff}'))
        {
            let service = svc_raw.trim().to_owned();
            if test_ci_runner_local_config(&settings, repo_slug, &service)
                && is_windows_runner_service_stopped_and_clear(&service, &win_root, &exe_path)
            {
                out.push(LocalRunnerEntry {
                    id: json_id_or_str(settings.get("agentId")),
                    name: json_str(settings.get("agentName")),
                    os: "Windows",
                    distro: String::new(),
                    service,
                    path: win_root.to_string_lossy().into_owned(),
                    idle: true,
                    owned: true,
                });
            }
        }
    }

    let Some(repo_name) = repo_slug.split('/').nth(1) else {
        return out;
    };
    let linux_root = format!("/srv/ci/runners/{}", repo_name.to_ascii_lowercase());
    let wsl_bin = wsl_program();
    let (wok, wcode, wlines) = run_command_bounded(
        &wsl_bin,
        &["--list", "--running", "--quiet"],
        None,
        3,
        &[("WSL_UTF8", "1")],
    );
    if !wok || wcode != 0 {
        return out;
    }
    let distros: Vec<String> = wlines
        .into_iter()
        .map(|l| l.replace('\0', "").trim().to_owned())
        .filter(|l| RE_DISTRO.as_ref().is_some_and(|re| re.is_match(l)))
        .collect();
    if distros.len() > 8 {
        return out;
    }
    for distro in distros {
        let p_runner = format!("{linux_root}/.runner");
        let p_svc = format!("{linux_root}/.service");
        let p_run = format!("{linux_root}/runsvc.sh");
        let p_work = format!("{linux_root}/_work");
        let (rok, rcode, rlines) = run_command_bounded(
            &wsl_bin,
            &[
                "-d",
                &distro,
                "-e",
                "realpath",
                "-e",
                "--",
                &linux_root,
                &p_runner,
                &p_svc,
                &p_run,
                &p_work,
            ],
            None,
            3,
            &[("WSL_UTF8", "1")],
        );
        if !rok
            || rcode != 0
            || rlines != vec![linux_root.as_str(), &p_runner, &p_svc, &p_run, &p_work]
        {
            continue;
        }
        let (cok, ccode, clines) = run_command_bounded(
            &wsl_bin,
            &["-d", &distro, "-e", "head", "-c", "4097", "--", &p_runner],
            None,
            3,
            &[("WSL_UTF8", "1")],
        );
        let (sok, scode, slines) = run_command_bounded(
            &wsl_bin,
            &["-d", &distro, "-e", "head", "-c", "513", "--", &p_svc],
            None,
            3,
            &[("WSL_UTF8", "1")],
        );
        let ctext = clines.join("\n");
        let stext = slines.join("\n");
        if !cok || ccode != 0 || !sok || scode != 0 || ctext.len() > 4096 || stext.len() > 512 {
            continue;
        }
        let Ok(settings) = serde_json::from_str::<Value>(&ctext) else {
            continue;
        };
        let service = stext.trim().to_owned();
        let Some(svc_base) = service.strip_suffix(".service") else {
            continue;
        };
        if !test_ci_runner_local_config(&settings, repo_slug, svc_base) {
            continue;
        }
        let (uok, ucode, ulines) = run_command_bounded(
            &wsl_bin,
            &[
                "-d",
                &distro,
                "-e",
                "systemctl",
                "show",
                "--no-pager",
                "--property=LoadState,ActiveState,MainPID,WorkingDirectory,ExecStart",
                "--",
                &service,
            ],
            None,
            3,
            &[("WSL_UTF8", "1")],
        );
        if !uok || ucode != 0 {
            continue;
        }
        let mut props = HashMap::new();
        for l in &ulines {
            if let Some((k, v)) = l.split_once('=') {
                props.insert(k.to_owned(), v.to_owned());
            }
        }
        let expected_exec = format!("{{ path={p_run} ; argv[]={p_run} ;");
        if props.get("LoadState").map(String::as_str) != Some("loaded")
            || props.get("ActiveState").map(String::as_str) != Some("inactive")
            || props.get("MainPID").map(String::as_str) != Some("0")
            || props.get("WorkingDirectory").map(String::as_str) != Some(linux_root.as_str())
            || !props
                .get("ExecStart")
                .is_some_and(|e| e.starts_with(&expected_exec))
        {
            continue;
        }
        let (_, pcode, plines) = run_command_bounded(
            &wsl_bin,
            &[
                "-d",
                &distro,
                "-e",
                "pgrep",
                "-f",
                "Runner[.](Worker|Listener)|[r]unsvc[.]sh",
            ],
            None,
            3,
            &[("WSL_UTF8", "1")],
        );
        if pcode != 1 || !plines.join("").trim().is_empty() {
            continue;
        }
        out.push(LocalRunnerEntry {
            id: json_id_or_str(settings.get("agentId")),
            name: json_str(settings.get("agentName")),
            os: "Linux",
            distro,
            service,
            path: linux_root.clone(),
            idle: true,
            owned: true,
        });
    }
    out
}

pub fn get_ci_runner_retirement_advice(
    ctx: &mut CiRuntimeCtx,
    project_root: &str,
    repo_slug: &str,
    sha: &str,
    branch: &str,
    provenance: Option<&Value>,
    all_success: bool,
) -> String {
    let prov_sha = json_str(provenance.and_then(|p| p.get("sha")));
    let prov_repo = json_str(provenance.and_then(|p| p.get("repository")));
    if !all_success || prov_sha != sha || !prov_repo.eq_ignore_ascii_case(repo_slug) {
        return String::new();
    }
    let ep = format!("repos/{repo_slug}/actions/runners?per_page=100");
    let Some(regs) = read_ci_workload_collection(ctx, &ep, "runners", "id", "") else {
        return String::new();
    };
    let Some(runners) = regs.get("runners").and_then(Value::as_array) else {
        return String::new();
    };
    let inventory = get_ci_local_runner_inventory(project_root, repo_slug);
    let mut candidates = Vec::new();
    for local in &inventory {
        if !local.owned || !local.idle {
            continue;
        }
        if inventory.iter().filter(|x| x.id == local.id).count() != 1 {
            continue;
        }
        let matched: Vec<&Value> = runners
            .iter()
            .filter(|r| {
                json_id_or_str(r.get("id")) == local.id
                    && json_str(r.get("name")) == local.name
                    && json_str(r.get("os")).eq_ignore_ascii_case(local.os)
            })
            .collect();
        if matched.len() != 1 {
            continue;
        }
        let reg = matched[0];
        let Some(busy) = reg.get("busy").and_then(Value::as_bool) else {
            continue;
        };
        if busy || json_str(reg.get("status")) != "offline" {
            continue;
        }
        let labels: Vec<String> = reg
            .get("labels")
            .and_then(Value::as_array)
            .map(|arr| arr.iter().map(|l| json_str(l.get("name"))).collect())
            .unwrap_or_default();
        if !labels.iter().any(|l| l == "self-hosted")
            || labels.iter().any(|l| {
                RE_RETIRE_BAD_LABEL
                    .as_ref()
                    .is_some_and(|re| re.is_match(l))
            })
        {
            continue;
        }
        let platform = if local.distro.is_empty() {
            "Windows".to_owned()
        } else {
            format!("WSL {}", local.distro)
        };
        candidates.push(format!(
            "ID {} {platform}, {}, {}, inactive (offline, no active job)",
            local.id, local.service, local.path
        ));
    }
    if candidates.is_empty() || get_ci_remote_tip(ctx, repo_slug, branch, true) != sha {
        return String::new();
    }
    format!(
        " Retirement candidates: {}. Confirm ownership/scope, drain, deregister, uninstall and verify absence. Leave active, shared, unknown or managed runners alone.",
        candidates.join("; ")
    )
}

pub fn get_runner_repository_slug_for_root(project_root: &str) -> String {
    let trimmed = project_root.trim_end_matches(['\\', '/']);
    let leaf = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    let mut slug = String::with_capacity(leaf.len());
    let mut in_dash = false;
    for ch in leaf.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            slug.push(ch);
            in_dash = false;
        } else if !in_dash {
            slug.push('-');
            in_dash = true;
        }
    }
    slug.trim_matches('-').to_owned()
}

pub fn eval_windows_runner_procs(
    folder: &Path,
    procs: &[(i64, String, String)],
) -> LiveProjectRunner {
    let prefix = format!("{}\\", folder.to_string_lossy().trim_end_matches('\\'));
    let matching: Vec<&(i64, String, String)> = procs
        .iter()
        .filter(|(_, _, exe)| {
            !exe.is_empty()
                && exe
                    .get(..prefix.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(&prefix))
        })
        .collect();
    if matching.iter().any(|(_, name, _)| {
        name.get(.."Runner.Worker".len())
            .is_some_and(|head| head.eq_ignore_ascii_case("Runner.Worker"))
    }) {
        return LiveProjectRunner {
            checked: true,
            pids: Vec::new(),
            scoped_pids: BTreeMap::new(),
            stop: String::new(),
        };
    }
    let mut pids: Vec<i64> = matching.iter().map(|(id, _, _)| *id).collect();
    pids.sort_unstable();
    let mut esc = String::with_capacity(prefix.len() + 8);
    for ch in prefix.chars() {
        if matches!(ch, '*' | '?' | '[' | ']' | '`') {
            esc.push('`');
        }
        if ch == '\'' {
            esc.push_str("''");
        } else {
            esc.push(ch);
        }
    }
    LiveProjectRunner {
        checked: true,
        pids,
        scoped_pids: BTreeMap::new(),
        stop: format!(
            "Get-CimInstance Win32_Process | Where-Object {{ $_.ExecutablePath -like '{esc}*' }} | ForEach-Object {{ Stop-Process -Id $_.ProcessId -Force }}"
        ),
    }
}

pub fn get_live_project_runner(project_root: &str) -> LiveProjectRunner {
    let unverified = LiveProjectRunner {
        checked: false,
        pids: Vec::new(),
        scoped_pids: BTreeMap::new(),
        stop: String::new(),
    };
    let idle_none = LiveProjectRunner {
        checked: true,
        pids: Vec::new(),
        scoped_pids: BTreeMap::new(),
        stop: String::new(),
    };
    let folder = Path::new(project_root).join(".ci-runner-win");
    if folder.is_dir() {
        let Some(snapshot) = get_process_snapshot(5) else {
            return unverified;
        };
        let procs: Vec<(i64, String, String)> = snapshot
            .into_iter()
            .filter_map(|p| {
                let stem = p
                    .name
                    .strip_suffix(".exe")
                    .or_else(|| p.name.strip_suffix(".EXE"))
                    .unwrap_or(&p.name);
                if stem
                    .get(..7)
                    .is_some_and(|head| head.eq_ignore_ascii_case("runner."))
                {
                    Some((i64::from(p.process_id), stem.to_owned(), p.executable_path))
                } else {
                    None
                }
            })
            .collect();
        return eval_windows_runner_procs(&folder, &procs);
    }

    if !test_manual_self_hosted_repo(project_root) {
        return unverified;
    }
    let wsl_bin = wsl_program();
    let (wok, wcode, wlines) = run_command_bounded(
        &wsl_bin,
        &["--list", "--running", "--quiet"],
        None,
        5,
        &[("WSL_UTF8", "1")],
    );
    if !wok && wcode != 0 {
        return unverified;
    }
    let running: Vec<String> = wlines
        .into_iter()
        .map(|l| l.replace('\0', "").trim().to_owned())
        .filter(|l| RE_DISTRO.as_ref().is_some_and(|re| re.is_match(l)))
        .collect();
    if running.is_empty() {
        return idle_none;
    }
    let path = format!(
        "/srv/ci/runners/{}/",
        get_runner_repository_slug_for_root(project_root)
    );
    let busy_pat = format!("{path}.*Runner.Worker");
    let mut found = Vec::new();
    let mut scopes = BTreeMap::new();
    for distro in {
        let mut sorted = running;
        sorted.sort();
        sorted.dedup();
        sorted
    } {
        let (_bok, bcode, blines) = run_command_bounded(
            &wsl_bin,
            &["-d", &distro, "-e", "pgrep", "-f", &busy_pat],
            None,
            5,
            &[("WSL_UTF8", "1")],
        );
        if !(0..=1).contains(&bcode) {
            return unverified;
        }
        if blines
            .iter()
            .any(|l| RE_DIGITS.as_ref().is_some_and(|re| re.is_match(l.trim())))
        {
            return idle_none;
        }
        let (_pok, pcode, plines) = run_command_bounded(
            &wsl_bin,
            &["-d", &distro, "-e", "pgrep", "-f", &path],
            None,
            5,
            &[("WSL_UTF8", "1")],
        );
        if !(0..=1).contains(&pcode) {
            return unverified;
        }
        let mut distro_pids: Vec<i64> = plines
            .iter()
            .filter_map(|l| {
                let t = l.trim();
                if RE_DIGITS.as_ref().is_some_and(|re| re.is_match(t)) {
                    t.parse::<i64>().ok()
                } else {
                    None
                }
            })
            .collect();
        if !distro_pids.is_empty() {
            distro_pids.sort_unstable();
            distro_pids.dedup();
            found.extend(distro_pids.iter().copied());
            scopes.insert(distro, distro_pids);
        }
    }
    if found.is_empty() {
        return idle_none;
    }
    found.sort_unstable();
    let stop = scopes
        .iter()
        .map(|(distro, pids)| {
            let pid_args = pids
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(" ");
            format!("wsl.exe -d {distro} -e kill -- {pid_args}")
        })
        .collect::<Vec<_>>()
        .join("; ");
    LiveProjectRunner {
        checked: true,
        pids: found,
        scoped_pids: scopes,
        stop,
    }
}

pub fn get_runner_left_running_text(project_root: &str) -> String {
    let live = get_live_project_runner(project_root);
    if !live.checked || live.pids.is_empty() {
        return String::new();
    }
    let pid_list = live
        .pids
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    let identities = if live.scoped_pids.is_empty() {
        format!("pid {pid_list}")
    } else {
        live.scoped_pids
            .iter()
            .map(|(distro, pids)| {
                format!(
                    "{distro}: pid {}",
                    pids.iter()
                        .map(ToString::to_string)
                        .collect::<Vec<_>>()
                        .join(", ")
                )
            })
            .collect::<Vec<_>>()
            .join("; ")
    };
    format!(
        "CI done; idle runner still running ({identities}). Stop: {}; verify exit. global-github-automation-rules.md Self-Hosted Runners.",
        live.stop
    )
}

pub fn invoke_runner_left_running_gate(
    input: &HookInput,
    project_root: &str,
    sha: &str,
    state_dir: &Path,
    config: &HashMap<String, String>,
    event_name: &str,
    client: Option<ClientId>,
) -> Option<HookOutput> {
    let text = get_runner_left_running_text(project_root);
    if text.is_empty() {
        return None;
    }
    let fingerprint = short_hash(&format!("{sha}|{text}"));
    let path = state_dir.join(format!(
        "CiStatusCheck-Runner-{}.claims.json",
        short_hash(&dotnet_to_lower_invariant(project_root))
    ));
    let identity = format!(
        "{}|{fingerprint}",
        nhm_protocol::delivery::get_delivery_identity(&input.to_value())
    );
    let _ = fs::create_dir_all(state_dir);
    let mut gate_config = config.clone();
    gate_config.insert("HOOK_ENFORCEMENT".to_owned(), "block".to_owned());
    let output = stop_block_output(
        input,
        StopTarget {
            hook_name: "Ci-Status-Check",
            event_name,
            finding_fingerprint: &fingerprint,
            condition: "live-or-leaked-test-process",
        },
        text,
        &gate_config,
        client,
    );
    if output.kind == nhm_protocol::client::HookResultKind::Silent
        || nhm_protocol::delivery::invoke_delivery_claim(&path, &identity, &fingerprint, -1, false)
            .is_ok_and(|claim| claim.ok && !claim.admitted)
    {
        return None;
    }
    Some(output)
}

fn sc_program() -> String {
    #[cfg(test)]
    if let Ok(p) = std::env::var("NHM_TEST_SC_BIN")
        && !p.trim().is_empty()
    {
        return p;
    }
    "sc.exe".to_owned()
}

fn is_windows_runner_service_stopped_and_clear(
    service: &str,
    win_root: &Path,
    exe_path: &Path,
) -> bool {
    let sc = sc_program();
    let (qok, qcode, qlines) = run_command_bounded(&sc, &["query", service], None, 3, &[]);
    if !qok || qcode != 0 {
        return false;
    }
    let mut name_ok = false;
    let mut stopped_ok = false;
    for line in qlines {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("SERVICE_NAME:")
            && rest.trim() == service
        {
            name_ok = true;
        }
        if let Some(rest) = trimmed.strip_prefix("STATE")
            && rest.contains("STOPPED")
        {
            stopped_ok = true;
        }
    }
    if !name_ok || !stopped_ok {
        return false;
    }

    let (cok, ccode, clines) = run_command_bounded(&sc, &["qc", service], None, 3, &[]);
    if !cok || ccode != 0 {
        return false;
    }
    let Some(image) = clines.iter().find_map(|line| {
        let trimmed = line.trim();
        trimmed
            .strip_prefix("BINARY_PATH_NAME")
            .and_then(|rest| rest.trim_start().strip_prefix(':'))
            .map(str::trim)
    }) else {
        return false;
    };
    let image_norm = normalize_windows_runner_path(image);
    let exe_norm = normalize_windows_runner_path(&exe_path.to_string_lossy());
    if !image_norm.eq_ignore_ascii_case(&exe_norm) {
        return false;
    }

    let Some(snapshot) = get_process_snapshot(3) else {
        return false;
    };
    let win_root_norm =
        normalize_windows_runner_path(&win_root.to_string_lossy()).to_ascii_lowercase();
    !snapshot.iter().any(|p| {
        let stem = p
            .name
            .strip_suffix(".exe")
            .or_else(|| p.name.strip_suffix(".EXE"))
            .unwrap_or(&p.name);
        let is_runner = (stem
            .get(..7)
            .is_some_and(|head| head.eq_ignore_ascii_case("runner.")))
            || stem.eq_ignore_ascii_case("runnerservice");
        if !is_runner {
            return false;
        }
        if p.executable_path.trim().is_empty() {
            return true;
        }
        normalize_windows_runner_path(&p.executable_path)
            .to_ascii_lowercase()
            .starts_with(&win_root_norm)
    })
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/ci_runner_alive.rs"]
mod coverage_ci_runner_alive;
