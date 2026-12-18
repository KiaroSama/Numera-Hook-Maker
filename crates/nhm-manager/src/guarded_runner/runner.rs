//! Bounded process-tree runner using Windows Job Objects / Unix process groups.

use crate::guarded_runner::state::{
    GuardedRunResult, active_marker_path, build_active_marker_payload, default_result_json,
    derive_command_fingerprint, derive_project_key, hookmaker_app_state_dir, remove_active_marker,
    write_active_marker, write_guarded_result,
};
use crate::guarded_runner::timing::{TimingSample, add_timing_sample, get_guarded_worker_budget};
use crate::path_canonical::trim_trailing_dir_sep;
use chrono::{SecondsFormat, Utc};
use nhm_core::git_meta::get_repository_state_evidence;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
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
    let result_path = req
        .result_path
        .clone()
        .unwrap_or_else(|| default_result_json(&state_dir, &cwd_str, &run_id));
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
    let started_utc = Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true);

    let mut result = GuardedRunResult {
        schema: 2,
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
        process_ownership: if cfg!(windows) {
            "jobObject".to_owned()
        } else {
            "processGroup".to_owned()
        },
        exit_code: None,
        terminated: false,
        terminate_reason: String::new(),
        terminate_detail: String::new(),
        elapsed_seconds: 0.0,
        no_progress_seconds: 0.0,
        heartbeats: 0,
        peak_memory_mb: 0.0,
        cpu_seconds: 0.0,
        peak_tree_size: 1,
        leaked_process_ids: Vec::new(),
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

    let progress_file = req
        .progress_file
        .as_ref()
        .and_then(|path| std::path::absolute(path).ok());
    let mut last_file_update = progress_file.as_deref().and_then(progress_file_modified);
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed starting '{}': {e}", req.file_path))?;
    let child_pid = child.id();

    #[cfg(windows)]
    let job_guard = WindowsJobGuard::attach(&child, req.max_memory_mb);

    write_active_marker(
        &marker_path,
        &build_active_marker_payload(&result, child_pid),
    );

    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();
    let out_bytes = Arc::new(AtomicU64::new(0));
    let err_bytes = Arc::new(AtomicU64::new(0));

    let out_counter = Arc::clone(&out_bytes);
    let out_handle = thread::spawn(move || drain_pipe(stdout_pipe, out_counter));
    let err_counter = Arc::clone(&err_bytes);
    let err_handle = thread::spawn(move || drain_pipe(stderr_pipe, err_counter));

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
    let final_exit: Option<i32>;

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
        match child.try_wait() {
            Ok(Some(status)) => {
                final_exit = status.code();
                break;
            }
            Ok(None) => {
                if start.elapsed() >= deadline {
                    result.terminated = true;
                    result.terminate_reason = "wallTimeout".to_owned();
                    result.terminate_detail =
                        format!("Exceeded {timeout_secs}s wall-clock ceiling.");
                    terminate_tree(&mut child);
                    #[cfg(windows)]
                    if let Some(ref jg) = job_guard {
                        jg.terminate();
                    }
                    let _ = child.wait();
                    final_exit = Some(124);
                    break;
                }
                if let Some(idle_dur) = idle_limit
                    && last_progress.elapsed() >= idle_dur
                {
                    result.terminated = true;
                    result.terminate_reason = "idleTimeout".to_owned();
                    result.terminate_detail =
                        format!("No guarded-run progress for {}s.", idle_dur.as_secs());
                    terminate_tree(&mut child);
                    #[cfg(windows)]
                    if let Some(ref jg) = job_guard {
                        jg.terminate();
                    }
                    let _ = child.wait();
                    final_exit = Some(124);
                    break;
                }
                if last_heartbeat.elapsed() >= heartbeat_interval {
                    last_heartbeat = Instant::now();
                    result.heartbeats += 1;
                    result.no_progress_seconds =
                        (last_progress.elapsed().as_secs_f64() * 10.0).round() / 10.0;
                    let mem_mb = sample_process_memory_mb(
                        child_pid,
                        #[cfg(windows)]
                        job_guard.as_ref(),
                    );
                    result.peak_memory_mb =
                        result.peak_memory_mb.max((mem_mb * 100.0).round() / 100.0);
                    write_active_marker(
                        &marker_path,
                        &build_active_marker_payload(&result, child_pid),
                    );
                    if let Some(cap) = max_mem_mb
                        && mem_mb > cap as f64
                    {
                        result.terminated = true;
                        result.terminate_reason = "memoryLimit".to_owned();
                        result.terminate_detail =
                            format!("Exceeded {cap} MB memory ceiling ({mem_mb:.1} MB).");
                        terminate_tree(&mut child);
                        #[cfg(windows)]
                        if let Some(ref jg) = job_guard {
                            jg.terminate();
                        }
                        let _ = child.wait();
                        final_exit = Some(124);
                        break;
                    }
                }
                thread::sleep(Duration::from_millis(50));
            }
            Err(e) => {
                result.terminated = true;
                result.terminate_reason = "waitError".to_owned();
                result.terminate_detail = e.to_string();
                terminate_tree(&mut child);
                final_exit = Some(1);
                break;
            }
        }
    }

    let final_mem_mb = sample_process_memory_mb(
        child_pid,
        #[cfg(windows)]
        job_guard.as_ref(),
    );
    result.peak_memory_mb = result
        .peak_memory_mb
        .max((final_mem_mb * 100.0).round() / 100.0);
    result.no_progress_seconds = (last_progress.elapsed().as_secs_f64() * 10.0).round() / 10.0;

    let stdout_text = out_handle.join().unwrap_or_default();
    let stderr_text = err_handle.join().unwrap_or_default();
    remove_active_marker(&marker_path);

    let elapsed = (start.elapsed().as_secs_f64() * 100.0).round() / 100.0;
    result.elapsed_seconds = elapsed;
    result.stdout_bytes = out_bytes.load(Ordering::Relaxed);
    result.stderr_bytes = err_bytes.load(Ordering::Relaxed);
    result.exit_code = final_exit;
    result.ended_utc = Utc::now().to_rfc3339_opts(SecondsFormat::Nanos, true);

    let code = final_exit.unwrap_or(1);
    result.overall = if result.terminated {
        "terminated".to_owned()
    } else if code == 0 {
        "ok".to_owned()
    } else {
        "failed".to_owned()
    };

    if let Some(last) = stdout_text
        .lines()
        .chain(stderr_text.lines())
        .rev()
        .find(|l| !l.trim().is_empty())
    {
        result.last_progress = last.trim().chars().take(240).collect();
    }

    write_guarded_result(&result, &result_path)?;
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

fn drain_pipe<R: Read>(mut reader: Option<R>, counter: Arc<AtomicU64>) -> String {
    let Some(ref mut r) = reader else {
        return String::new();
    };
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    while let Ok(n) = r.read(&mut chunk) {
        if n == 0 {
            break;
        }
        counter.fetch_add(n as u64, Ordering::Relaxed);
        if buf.len() < 1024 * 1024 {
            let take = (1024 * 1024 - buf.len()).min(n);
            buf.extend_from_slice(&chunk[..take]);
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

fn terminate_tree(child: &mut Child) {
    #[cfg(unix)]
    {
        let pid = child.id().to_string();
        let _ = Command::new("kill")
            .args(["-TERM", &format!("-{pid}")])
            .status();
    }
    let _ = child.kill();
}

#[cfg(windows)]
fn sample_process_memory_mb(_pid: u32, job_guard: Option<&WindowsJobGuard>) -> f64 {
    job_guard.map_or(0.0, WindowsJobGuard::peak_memory_mb)
}

#[cfg(not(windows))]
fn sample_process_memory_mb(pid: u32) -> f64 {
    let Ok(status) = std::fs::read_to_string(format!("/proc/{pid}/status")) else {
        return 0.0;
    };
    for key in ["VmHWM:", "VmRSS:"] {
        if let Some(line) = status.lines().find(|l| l.starts_with(key)) {
            let kb = line
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<f64>().ok())
                .unwrap_or(0.0);
            if kb > 0.0 {
                return kb / 1024.0;
            }
        }
    }
    0.0
}

#[cfg(windows)]
struct WindowsJobGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl WindowsJobGuard {
    fn attach(child: &Child, max_memory_mb: Option<u64>) -> Option<Self> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_JOB_MEMORY,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectExtendedLimitInformation, SetInformationJobObject,
        };

        // SAFETY: Win32 CreateJobObjectW creates a valid anonymous job handle when ptr is null.
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            return None;
        }
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if let Some(mb) = max_memory_mb.filter(|&v| v > 0) {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            info.JobMemoryLimit = (mb as usize).saturating_mul(1024 * 1024);
        }
        let info_size = std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32;

        // SAFETY: `info` is properly initialized and sized for JobObjectExtendedLimitInformation.
        unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                info_size,
            );
            AssignProcessToJobObject(job, child.as_raw_handle());
        }
        Some(Self { handle: job })
    }

    fn peak_memory_mb(&self) -> f64 {
        use windows_sys::Win32::System::JobObjects::{
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            QueryInformationJobObject,
        };

        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        let info_size = std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32;
        // SAFETY: `self.handle` is an open Job handle and `info` has exact byte size `info_size`.
        let ok = unsafe {
            QueryInformationJobObject(
                self.handle,
                JobObjectExtendedLimitInformation,
                (&raw mut info).cast(),
                info_size,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            return 0.0;
        }
        (info.PeakJobMemoryUsed as f64) / (1024.0 * 1024.0)
    }

    fn terminate(&self) {
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;
        // SAFETY: `self.handle` is an open Job handle owned by `self`.
        unsafe {
            TerminateJobObject(self.handle, 124);
        }
    }
}

#[cfg(windows)]
impl Drop for WindowsJobGuard {
    fn drop(&mut self) {
        use windows_sys::Win32::Foundation::CloseHandle;
        // SAFETY: `self.handle` is an owned Win32 HANDLE closed exactly once on Drop.
        unsafe {
            CloseHandle(self.handle);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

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
