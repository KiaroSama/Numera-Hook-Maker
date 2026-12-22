//! Bounded process-tree runner using Windows Job Objects / Unix process groups.

#[cfg(windows)]
pub(crate) use super::windows_job::WindowsJobGuard;
use crate::guarded_runner::state::{
    GuardedRunResult, active_marker_path, build_active_marker_payload, default_result_json,
    derive_command_fingerprint, derive_project_key, hookmaker_app_state_dir, remove_active_marker,
    write_guarded_result,
};
use crate::guarded_runner::timing::{TimingSample, add_timing_sample, get_guarded_worker_budget};
use crate::path_canonical::trim_trailing_dir_sep;
use nhm_core::clock::Utc;
use nhm_core::git_meta::get_repository_state_evidence;
use nhm_core::json_io::acquire_file_lock;
#[cfg(unix)]
use nhm_core::process_tree::process_creation_times_match;
use nhm_core::process_tree::{ProcessIdentity, get_process_identity, get_process_snapshot};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
#[cfg(unix)]
use std::process::Child;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime};
use uuid::Uuid;

#[derive(Debug, Clone)]
pub struct GuardedRunRequest {
    pub file_path: String,
    pub arguments: Vec<String>,
    pub working_directory: Option<PathBuf>,
    pub timeout_seconds: u64,
    pub idle_timeout_seconds: Option<u64>,
    pub progress_file: Option<PathBuf>,
    pub heartbeat_seconds: Option<u64>,
    pub max_memory_mb: Option<u64>,
    pub project_fingerprint: String,
    pub run_id: String,
    pub result_path: Option<PathBuf>,
    pub max_workers: Option<usize>,
    pub suite_label: String,
}

#[derive(Debug, Clone)]
pub struct GuardedRunReport {
    pub exit_code: i32,
    pub result: GuardedRunResult,
    pub result_path: PathBuf,
    pub stdout: String,
    pub stderr: String,
}

/// Runs `req.file_path` directly without a shell inside a bounded Job Object (Windows)
/// or process group, enforcing wall-clock timeout and persisting evidence JSON.
pub fn run_tests_guarded(req: &GuardedRunRequest) -> Result<GuardedRunReport, String> {
    if req.file_path.trim().is_empty() {
        return Err("FilePath is required.".to_owned());
    }
    let cwd_buf = req
        .working_directory
        .clone()
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| PathBuf::from("."));
    let cwd_str = trim_trailing_dir_sep(&cwd_buf.to_string_lossy());
    let run_id = if req.run_id.trim().is_empty() {
        Uuid::new_v4().simple().to_string()
    } else {
        req.run_id.trim().to_owned()
    };
    let state_dir = hookmaker_app_state_dir();
    let canonical_result_path = default_result_json(&state_dir, &cwd_str, &run_id);
    let result_path = req
        .result_path
        .clone()
        .unwrap_or_else(|| canonical_result_path.clone());
    let marker_path = active_marker_path(&state_dir, &cwd_str, &run_id);

    let repo_ev = get_repository_state_evidence(&cwd_str);
    let proj_fp = if !req.project_fingerprint.trim().is_empty() {
        req.project_fingerprint.trim().to_owned()
    } else if !repo_ev.repository_state_fingerprint.is_empty() {
        repo_ev.repository_state_fingerprint.clone()
    } else {
        derive_project_key(&cwd_str)
    };
    let cmd_fp = derive_command_fingerprint(&req.file_path, &req.arguments);
    let project_key = derive_project_key(&cwd_str);
    let worker_budget = get_guarded_worker_budget(req.max_workers);
    let timeout_secs = req.timeout_seconds.max(1);
    let started_utc = Utc::now().utc_nanos();

    let mut result = GuardedRunResult {
        schema: 3,
        overall: "unknown".to_owned(),
        file_name: req.file_path.clone(),
        argument_count: req.arguments.len(),
        working_directory: cwd_str.clone(),
        run_id: run_id.clone(),
        project_key: project_key.clone(),
        project_fingerprint: proj_fp,
        repository_state: repo_ev.state.clone(),
        repository_root: repo_ev.repository_root.clone(),
        command_fingerprint: cmd_fp.clone(),
        process_ownership: "unknown".to_owned(),
        exit_code: None,
        terminated: false,
        terminate_reason: String::new(),
        terminate_detail: String::new(),
        elapsed_seconds: 0.0,
        no_progress_seconds: 0.0,
        heartbeats: 0,
        peak_memory_mb: None,
        cpu_seconds: None,
        peak_tree_size: None,
        memory_scope: if cfg!(windows) {
            "job"
        } else {
            "observedProcessGroup"
        }
        .to_owned(),
        leaked_process_ids: Vec::new(),
        leaked_process_identities: Vec::new(),
        leak_check_complete: false,
        stdout_truncated: false,
        stderr_truncated: false,
        last_progress: String::new(),
        stdout_bytes: 0,
        stderr_bytes: 0,
        worker_budget,
        started_utc,
        ended_utc: String::new(),
    };

    let program = super::program::resolve(&req.file_path, &cwd_buf)?;
    let mut cmd = Command::new(program);
    cmd.args(&req.arguments)
        // The child's ceiling must match the budget persisted in its receipt.
        .env("HOOKMAKER_MAX_TEST_WORKERS", worker_budget.to_string())
        .current_dir(&cwd_buf)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        cmd.creation_flags(windows_sys::Win32::System::Threading::CREATE_SUSPENDED);
    }

    let marker_lock = acquire_file_lock(&marker_path, 2000)?;
    if marker_path.exists() || canonical_result_path.exists() || result_path.exists() {
        return Err("Guarded run identity already exists; use a fresh run ID.".to_owned());
    }
    let marker = build_active_marker_payload(&result, std::process::id());
    if marker["ownerProcessStartUtc"].is_null()
        || marker["ownerExecutablePath"]
            .as_str()
            .is_none_or(str::is_empty)
    {
        return Err("Guarded owner process identity is unavailable.".to_owned());
    }
    marker_lock.write_json_atomic(marker.clone())?;

    let progress_file = req
        .progress_file
        .as_ref()
        .and_then(|path| std::path::absolute(path).ok());
    let mut last_file_update = progress_file.as_deref().and_then(progress_file_modified);
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(error) => {
            remove_active_marker(&marker_path);
            return Err(format!("Failed starting '{}': {error}", req.file_path));
        }
    };
    let child_pid = child.id();
    let child_created = get_process_identity(child_pid).and_then(|entry| entry.creation_date);

    #[cfg(windows)]
    let job_guard =
        match WindowsJobGuard::attach_checked(&child, req.max_memory_mb).and_then(|job| {
            job.resume(&child)?;
            Ok(job)
        }) {
            Ok(job) => {
                result.process_ownership = "jobObject".to_owned();
                job
            }
            Err(error) => {
                let _ = child.kill();
                let _ = child.wait();
                remove_active_marker(&marker_path);
                return Err(error);
            }
        };
    #[cfg(not(windows))]
    {
        result.process_ownership = "processGroup".to_owned();
    }
    result.peak_tree_size = Some(1);

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_bytes = Arc::new(AtomicU64::new(0));
    let err_bytes = Arc::new(AtomicU64::new(0));
    let order = Arc::new(AtomicU64::new(0));
    let out_capture = Arc::new(Mutex::new(StreamCapture::default()));
    let err_capture = Arc::new(Mutex::new(StreamCapture::default()));

    let out_counter = Arc::clone(&out_bytes);
    let capture = Arc::clone(&out_capture);
    let sequence = Arc::clone(&order);
    let out_handle = thread::spawn(move || drain_pipe(stdout_pipe, out_counter, capture, sequence));
    let err_counter = Arc::clone(&err_bytes);
    let capture = Arc::clone(&err_capture);
    let err_handle = thread::spawn(move || drain_pipe(stderr_pipe, err_counter, capture, order));

    let start = Instant::now();
    let deadline = Duration::from_secs(timeout_secs);
    let idle_limit = req
        .idle_timeout_seconds
        .filter(|&v| v > 0)
        .map(Duration::from_secs);
    let heartbeat_interval = Duration::from_secs(req.heartbeat_seconds.unwrap_or(10).max(1));
    let max_mem_mb = req.max_memory_mb.filter(|&v| v > 0);
    let mut last_bytes = 0u64;
    let mut last_progress = Instant::now();
    let mut last_heartbeat = Instant::now();
    let mut final_exit = None;
    let mut child_exited = false;
    let mut known_processes = HashMap::new();
    let mut last_inventory = Instant::now() - Duration::from_secs(1);

    loop {
        let cur_bytes = out_bytes.load(Ordering::Relaxed) + err_bytes.load(Ordering::Relaxed);
        if cur_bytes > last_bytes {
            last_bytes = cur_bytes;
            last_progress = Instant::now();
        }
        if let Some(modified) = progress_file.as_deref().and_then(progress_file_modified)
            && last_file_update.is_none_or(|last| modified > last)
        {
            last_file_update = Some(modified);
            last_progress = Instant::now();
        }
        if !child_exited {
            match child.try_wait() {
                Ok(Some(status)) => {
                    final_exit = status.code();
                    child_exited = true;
                }
                Ok(None) => {}
                Err(e) => {
                    result.terminated = true;
                    result.terminate_reason = "waitError".to_owned();
                    result.terminate_detail = e.to_string();
                    final_exit = Some(1);
                    break;
                }
            }
        }
        if start.elapsed() >= deadline {
            result.terminated = true;
            result.terminate_reason = "wallTimeout".to_owned();
            result.terminate_detail = format!("Exceeded {timeout_secs}s wall-clock ceiling.");
            final_exit = Some(124);
            break;
        }
        if child_exited && out_handle.is_finished() && err_handle.is_finished() {
            break;
        }
        if !child_exited
            && let Some(idle_dur) = idle_limit
            && last_progress.elapsed() >= idle_dur
        {
            result.terminated = true;
            result.terminate_reason = "idleTimeout".to_owned();
            result.terminate_detail =
                format!("No guarded-run progress for {}s.", idle_dur.as_secs());
            final_exit = Some(124);
            break;
        }
        // Query the owned job between full process inventories so short overlaps are counted.
        #[cfg(windows)]
        if let Some((_, active)) = job_guard.accounting() {
            result.peak_tree_size = Some(result.peak_tree_size.unwrap_or(0).max(active));
        }
        if last_inventory.elapsed() >= Duration::from_millis(250) {
            last_inventory = Instant::now();
            update_process_evidence(
                &mut result,
                &mut known_processes,
                child_pid,
                child_created,
                #[cfg(windows)]
                &job_guard,
            );
        }
        if last_heartbeat.elapsed() >= heartbeat_interval {
            last_heartbeat = Instant::now();
            result.heartbeats += 1;
            result.no_progress_seconds =
                (last_progress.elapsed().as_secs_f64() * 10.0).round() / 10.0;
            if let Err(error) = marker_lock.write_json_atomic(marker.clone()) {
                result.terminated = true;
                result.terminate_reason = "markerWriteError".to_owned();
                result.terminate_detail = error;
                final_exit = Some(1);
                break;
            }
            if let Some(cap) = max_mem_mb
                && let Some(mem_mb) = result.peak_memory_mb
                && mem_mb > cap as f64
            {
                result.terminated = true;
                result.terminate_reason = "memoryLimit".to_owned();
                result.terminate_detail =
                    format!("Exceeded {cap} MB memory ceiling ({mem_mb:.1} MB).");
                final_exit = Some(124);
                break;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    update_process_evidence(
        &mut result,
        &mut known_processes,
        child_pid,
        child_created,
        #[cfg(windows)]
        &job_guard,
    );
    #[cfg(windows)]
    if !job_guard.terminate() && job_guard.accounting().is_none_or(|(_, active)| active != 0) {
        result.terminated = true;
        result.terminate_reason = "processCleanupError".to_owned();
        result.terminate_detail = "Windows job termination failed.".to_owned();
        final_exit = Some(1);
    }
    #[cfg(unix)]
    terminate_tree(&mut child, child_exited, &known_processes);
    if !child_exited {
        let _ = child.kill();
        let _ = child.wait();
    }
    let drain_deadline = Instant::now() + Duration::from_millis(500);
    while !(out_handle.is_finished() && err_handle.is_finished()) && Instant::now() < drain_deadline
    {
        thread::sleep(Duration::from_millis(10));
    }
    if !out_handle.is_finished() || !err_handle.is_finished() {
        result.terminated = true;
        result.terminate_reason = "outputDrainTimeout".to_owned();
        result.terminate_detail =
            "An inherited stream did not close after owned process cleanup.".to_owned();
        final_exit = Some(124);
    }
    if out_handle.is_finished() {
        let _ = out_handle.join();
    }
    if err_handle.is_finished() {
        let _ = err_handle.join();
    }
    update_process_evidence(
        &mut result,
        &mut known_processes,
        child_pid,
        child_created,
        #[cfg(windows)]
        &job_guard,
    );
    result.no_progress_seconds = (last_progress.elapsed().as_secs_f64() * 10.0).round() / 10.0;

    let out = out_capture
        .lock()
        .map_err(|_| "Output capture failed.".to_owned())?;
    let err = err_capture
        .lock()
        .map_err(|_| "Error capture failed.".to_owned())?;
    let stdout_text = decode_capture(&out.first);
    let stderr_text = decode_capture(&err.first);
    result.stdout_truncated = out_bytes.load(Ordering::Relaxed) > out.first.len() as u64;
    result.stderr_truncated = err_bytes.load(Ordering::Relaxed) > err.first.len() as u64;

    let elapsed = (start.elapsed().as_secs_f64() * 100.0).round() / 100.0;
    result.elapsed_seconds = elapsed;
    result.stdout_bytes = out_bytes.load(Ordering::Relaxed);
    result.stderr_bytes = err_bytes.load(Ordering::Relaxed);
    result.exit_code = final_exit;
    result.ended_utc = Utc::now().utc_nanos();

    let code = final_exit.unwrap_or(1);
    result.overall = if result.terminated {
        "terminated".to_owned()
    } else if code == 0 {
        "ok".to_owned()
    } else {
        "failed".to_owned()
    };

    result.last_progress = [&*out, &*err]
        .into_iter()
        .filter_map(|capture| capture.last_progress())
        .max_by_key(|(order, _)| *order)
        .map(|(_, line)| line)
        .unwrap_or_default();
    drop(out);
    drop(err);
    write_guarded_result(&result, &canonical_result_path)?;
    if result_path != canonical_result_path {
        write_guarded_result(&result, &result_path)?;
    }
    if nhm_core::json_io::read_json_file(marker_path.to_string_lossy().into_owned())? != marker {
        return Err("Active marker changed during terminal publication.".to_owned());
    }
    std::fs::remove_file(&marker_path).map_err(|error| error.to_string())?;
    drop(marker_lock);
    add_timing_sample(
        &state_dir,
        &TimingSample {
            project_key: &project_key,
            command_fp: &cmd_fp,
            run_id: &run_id,
            elapsed_seconds: elapsed,
            outcome: &result.overall,
            worker_ceiling: worker_budget,
            suite_label: &req.suite_label,
        },
    );

    Ok(GuardedRunReport {
        exit_code: code,
        result,
        result_path,
        stdout: stdout_text,
        stderr: stderr_text,
    })
}

fn progress_file_modified(path: &Path) -> Option<SystemTime> {
    let metadata = std::fs::metadata(path).ok()?;
    if metadata.is_file() {
        metadata.modified().ok()
    } else {
        None
    }
}

#[derive(Default)]
struct StreamCapture {
    first: Vec<u8>,
    tail: Vec<u8>,
    order: u64,
    last_line: String,
}

impl StreamCapture {
    fn last_progress(&self) -> Option<(u64, String)> {
        if !self.last_line.is_empty() {
            return Some((self.order, self.last_line.clone()));
        }
        let bytes = self
            .tail
            .iter()
            .position(|byte| byte & 0xc0 != 0x80)
            .map(|start| &self.tail[start..])
            .unwrap_or_default();
        let text = String::from_utf8_lossy(bytes);
        let line = text.lines().rev().find(|line| !line.trim().is_empty())?;
        Some((self.order, line.trim().chars().take(240).collect()))
    }
}

fn decode_capture(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        Err(error) if error.error_len().is_none() => {
            String::from_utf8_lossy(&bytes[..error.valid_up_to()]).into_owned()
        }
        Err(_) => String::from_utf8_lossy(bytes).into_owned(),
    }
}

fn drain_pipe<R: Read>(
    mut reader: Option<R>,
    counter: Arc<AtomicU64>,
    capture: Arc<Mutex<StreamCapture>>,
    order: Arc<AtomicU64>,
) {
    let Some(ref mut r) = reader else {
        return;
    };
    let mut chunk = [0u8; 4096];
    while let Ok(n) = r.read(&mut chunk) {
        if n == 0 {
            break;
        }
        counter.fetch_add(n as u64, Ordering::Relaxed);
        if let Ok(mut stream) = capture.lock() {
            let take = (1024 * 1024 - stream.first.len()).min(n);
            stream.first.extend_from_slice(&chunk[..take]);
            stream.tail.extend_from_slice(&chunk[..n]);
            let excess = stream.tail.len().saturating_sub(8192);
            stream.tail.drain(..excess);
            if chunk[..n].iter().any(|byte| !byte.is_ascii_whitespace()) {
                stream.order = order.fetch_add(1, Ordering::Relaxed) + 1;
                let bytes = stream
                    .tail
                    .iter()
                    .position(|byte| byte & 0xc0 != 0x80)
                    .map(|index| &stream.tail[index..])
                    .unwrap_or_default();
                if let Some(last) = decode_capture(bytes)
                    .lines()
                    .rev()
                    .find(|line| !line.trim().is_empty())
                {
                    stream.last_line = last.trim().chars().take(240).collect();
                }
            }
        }
    }
}

#[cfg(unix)]
fn terminate_tree(child: &mut Child, child_exited: bool, known: &HashMap<u32, ProcessIdentity>) {
    unsafe extern "C" {
        fn kill(pid: i32, sig: i32) -> i32;
    }
    let group = child.id();
    let owned_live = known.values().any(|identity| {
        linux_group(identity.id) == Some(group)
            && get_process_identity(identity.id).is_some_and(|entry| {
                process_creation_times_match(entry.creation_date, Some(identity.created))
            })
    });
    if (!child_exited || owned_live)
        && let Ok(pid) = i32::try_from(group)
    {
        // SAFETY: the nonzero process group was created by this runner and remains owned.
        unsafe {
            kill(-pid, 9);
        }
    }
}

#[cfg(not(windows))]
fn linux_group(pid: u32) -> Option<u32> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    stat.rsplit_once(')')?
        .1
        .split_whitespace()
        .nth(2)?
        .parse()
        .ok()
}

#[cfg(not(windows))]
fn process_memory_mb(pid: u32) -> Option<f64> {
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    let line = status.lines().find(|line| line.starts_with("VmRSS:"))?;
    Some(line.split_whitespace().nth(1)?.parse::<f64>().ok()? / 1024.0)
}

fn update_process_evidence(
    result: &mut GuardedRunResult,
    known: &mut HashMap<u32, ProcessIdentity>,
    _child_pid: u32,
    child_created: Option<nhm_core::clock::Utc>,
    #[cfg(windows)] job_guard: &WindowsJobGuard,
) {
    result.leak_check_complete = false;
    let Some(snapshot) = get_process_snapshot(1) else {
        return;
    };
    let mut live = Vec::new();
    let mut complete = true;
    for process in &snapshot {
        let pid = process.process_id;
        #[cfg(windows)]
        let owned = job_guard.owns(pid);
        #[cfg(not(windows))]
        let owned = linux_group(pid) == Some(_child_pid);
        if !owned {
            continue;
        }
        let Some(created) = process.creation_date else {
            complete = false;
            continue;
        };
        if child_created.is_some_and(|root| created < root) {
            complete = false;
            continue;
        }
        let identity = ProcessIdentity { id: pid, created };
        known.insert(pid, identity.clone());
        live.push(identity);
    }
    #[cfg(not(windows))]
    if child_created.is_none() && live.is_empty() && known.is_empty() {
        complete = false;
    }
    result.peak_tree_size = Some(result.peak_tree_size.unwrap_or(0).max(live.len()));
    #[cfg(windows)]
    let memory = job_guard.peak_memory_mb();
    #[cfg(not(windows))]
    let memory = live
        .iter()
        .map(|identity| process_memory_mb(identity.id))
        .sum::<Option<f64>>()
        .filter(|_| !live.is_empty());
    if let Some(memory) = memory {
        result.peak_memory_mb = Some(result.peak_memory_mb.unwrap_or(0.0).max(memory));
    }
    #[cfg(windows)]
    {
        match job_guard.accounting() {
            Some((cpu, active)) => {
                result.cpu_seconds = Some(cpu);
                result.peak_tree_size = Some(result.peak_tree_size.unwrap_or(0).max(active));
                complete &= live.len() == active;
            }
            None => complete = false,
        }
    }
    result.leak_check_complete = complete;
    result.leaked_process_ids = live.iter().map(|identity| identity.id).collect();
    result.leaked_process_identities = live;
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn capture_retains_a_tail_beyond_the_output_limit() {
        let mut bytes = vec![b'x'; 1024 * 1024 + 8];
        bytes.extend_from_slice("\nآخرین خط".as_bytes());
        let counter = Arc::new(AtomicU64::new(0));
        let capture = Arc::new(Mutex::new(StreamCapture::default()));
        drain_pipe(
            Some(std::io::Cursor::new(&bytes)),
            Arc::clone(&counter),
            Arc::clone(&capture),
            Arc::new(AtomicU64::new(0)),
        );
        let state = capture.lock().unwrap();
        assert_eq!(counter.load(Ordering::Relaxed), bytes.len() as u64);
        assert_eq!(state.first.len(), 1024 * 1024);
        assert_eq!(state.last_progress().unwrap().1, "آخرین خط");
    }

    #[test]
    fn guarded_runner_executes_short_command_and_writes_result() {
        let tmp = TempDir::new().expect("temp dir");
        let res_path = tmp.path().join("result.json");
        let (exe, args) = if cfg!(windows) {
            (
                "cmd.exe",
                vec!["/C".to_owned(), "echo".to_owned(), "guarded-ok".to_owned()],
            )
        } else {
            ("sh", vec!["-c".to_owned(), "echo guarded-ok".to_owned()])
        };
        let report = run_tests_guarded(&GuardedRunRequest {
            file_path: exe.to_owned(),
            arguments: args,
            working_directory: Some(tmp.path().to_path_buf()),
            timeout_seconds: 15,
            idle_timeout_seconds: None,
            progress_file: None,
            heartbeat_seconds: None,
            max_memory_mb: None,
            project_fingerprint: "proj-fp".to_owned(),
            run_id: "run-1".to_owned(),
            result_path: Some(res_path.clone()),
            max_workers: Some(2),
            suite_label: "unit".to_owned(),
        })
        .expect("guarded run succeeds");

        assert_eq!(report.exit_code, 0);
        assert_eq!(report.result.overall, "ok");
        assert!(!report.result.terminated);
        assert!(report.stdout.contains("guarded-ok"));
        assert!(res_path.is_file());
    }

    #[test]
    fn guarded_runner_enforces_wall_timeout() {
        let tmp = TempDir::new().expect("temp dir");
        let res_path = tmp.path().join("timeout.json");
        let (exe, args) = if cfg!(windows) {
            (
                "cmd.exe",
                vec!["/C".to_owned(), "ping -n 10 127.0.0.1 >NUL".to_owned()],
            )
        } else {
            ("sh", vec!["-c".to_owned(), "sleep 10".to_owned()])
        };
        let report = run_tests_guarded(&GuardedRunRequest {
            file_path: exe.to_owned(),
            arguments: args,
            working_directory: Some(tmp.path().to_path_buf()),
            timeout_seconds: 1,
            idle_timeout_seconds: None,
            progress_file: None,
            heartbeat_seconds: None,
            max_memory_mb: None,
            project_fingerprint: String::new(),
            run_id: "timeout-run".to_owned(),
            result_path: Some(res_path.clone()),
            max_workers: None,
            suite_label: "timeout".to_owned(),
        })
        .expect("timeout run returns report");

        assert_eq!(report.exit_code, 124);
        assert!(report.result.terminated);
        assert_eq!(report.result.terminate_reason, "wallTimeout");
        assert_eq!(report.result.overall, "terminated");
        assert!(res_path.is_file());
    }

    #[test]
    fn guarded_runner_enforces_idle_timeout() {
        let tmp = TempDir::new().expect("temp dir");
        let res_path = tmp.path().join("idle.json");
        let (exe, args) = if cfg!(windows) {
            (
                "cmd.exe",
                vec!["/C".to_owned(), "ping -n 10 127.0.0.1 >NUL".to_owned()],
            )
        } else {
            ("sh", vec!["-c".to_owned(), "sleep 10".to_owned()])
        };
        let report = run_tests_guarded(&GuardedRunRequest {
            file_path: exe.to_owned(),
            arguments: args,
            working_directory: Some(tmp.path().to_path_buf()),
            timeout_seconds: 15,
            idle_timeout_seconds: Some(1),
            progress_file: None,
            heartbeat_seconds: Some(1),
            max_memory_mb: Some(2048),
            project_fingerprint: String::new(),
            run_id: "idle-run".to_owned(),
            result_path: Some(res_path.clone()),
            max_workers: None,
            suite_label: "idle".to_owned(),
        })
        .expect("idle run returns report");

        assert_eq!(report.exit_code, 124);
        assert!(report.result.terminated);
        assert_eq!(report.result.terminate_reason, "idleTimeout");
        assert_eq!(report.result.overall, "terminated");
        assert!(res_path.is_file());
    }
}
