//! Bounded command capture with owned-child containment.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Drains both pipes before the child can fill either, and never accepts incomplete output.
pub(crate) fn capture_command(
    cmd: &mut Command,
    timeout_secs: u64,
    limit: usize,
) -> (bool, i32, String) {
    if timeout_secs == 0 {
        return (false, 124, String::new());
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GH_PROMPT_DISABLED", "1")
        .env("PIP_NO_INPUT", "1");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_SUSPENDED: u32 = 0x00000004;
        cmd.creation_flags(CREATE_SUSPENDED);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    let Ok(mut child) = cmd.spawn() else {
        return (false, 127, String::new());
    };
    #[cfg(windows)]
    let job =
        match nhm_core::windows_job::WindowsJobGuard::attach_checked(&child, None).and_then(|job| {
            job.resume(&child)?;
            Ok(job)
        }) {
            Ok(job) => job,
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return (false, 1, String::new());
            }
        };
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        let _ = child.kill();
        let _ = child.wait();
        return (false, 1, String::new());
    };
    let deadline = Instant::now() + Duration::from_secs(timeout_secs);
    let (send, recv) = std::sync::mpsc::channel();
    let out_send = send.clone();
    let read = move |stream: &mut dyn Read| {
        let mut bytes = Vec::new();
        match stream
            .take(limit.saturating_add(1) as u64)
            .read_to_end(&mut bytes)
        {
            Ok(_) if bytes.len() <= limit => Ok(bytes),
            _ => Err(()),
        }
    };
    let out_thread = std::thread::spawn(move || {
        let _ = out_send.send((true, read(&mut { stdout })));
    });
    let err_thread = std::thread::spawn(move || {
        let _ = send.send((false, read(&mut { stderr })));
    });
    let mut out = None;
    let mut err_done = false;
    let mut status = None;
    let failure = 'capture: loop {
        while let Ok((stdout, data)) = recv.try_recv() {
            match data {
                Ok(bytes) if stdout => out = Some(bytes),
                Ok(_) => err_done = true,
                Err(()) => break 'capture Err(125),
            }
        }
        if out.is_some()
            && err_done
            && let Some(status) = status
        {
            break Ok(status);
        }
        if Instant::now() >= deadline {
            break Err(124);
        }
        if status.is_none() {
            match child.try_wait() {
                Ok(value) => status = value,
                Err(_) => break Err(1),
            }
        }
        std::thread::sleep(Duration::from_millis(5));
    };
    if failure.is_err() {
        #[cfg(windows)]
        let _ = job.terminate();
        #[cfg(unix)]
        {
            unsafe extern "C" {
                fn kill(pid: i32, signal: i32) -> i32;
            }
            if let Ok(pid) = i32::try_from(child.id()) {
                // SAFETY: child started in a new process group; only our own group is signalled.
                unsafe {
                    kill(-pid, 9);
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
    }
    #[cfg(windows)]
    drop(job);
    // On failure a detached descendant can still hold an inherited pipe.
    // Wait for readers only after both streams reported EOF.
    let status = match failure {
        Ok(status) => status,
        Err(code) => return (false, code, String::new()),
    };
    if out_thread.join().is_err() || err_thread.join().is_err() {
        return (false, 1, String::new());
    }
    let Ok(text) = String::from_utf8(out.unwrap_or_default()) else {
        return (false, 1, String::new());
    };
    (status.success(), status.code().unwrap_or(1), text)
}
