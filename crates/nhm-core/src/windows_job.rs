//! Native Windows process containment for owned commands.

use std::process::Child;

#[cfg(windows)]
pub struct WindowsJobGuard {
    handle: windows_sys::Win32::Foundation::HANDLE,
}

#[cfg(windows)]
impl WindowsJobGuard {
    pub fn attach(child: &Child, max_memory_mb: Option<u64>) -> Option<Self> {
        Self::attach_checked(child, max_memory_mb).ok()
    }

    pub fn attach_checked(child: &Child, max_memory_mb: Option<u64>) -> Result<Self, String> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_JOB_MEMORY,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JobObjectExtendedLimitInformation, SetInformationJobObject,
        };

        // SAFETY: Win32 CreateJobObjectW creates a valid anonymous job handle when ptr is null.
        let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
        if job.is_null() {
            return Err(format!(
                "Cannot create guarded job: {}",
                std::io::Error::last_os_error()
            ));
        }
        let guard = Self { handle: job };
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { std::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if let Some(mb) = max_memory_mb.filter(|&v| v > 0) {
            info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
            info.JobMemoryLimit = usize::try_from(mb)
                .ok()
                .and_then(|mb| mb.checked_mul(1024 * 1024))
                .ok_or_else(|| "Guarded job memory cap is out of range.".to_owned())?;
        }
        let info_size = std::mem::size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32;

        // SAFETY: `info` is properly initialized and sized for JobObjectExtendedLimitInformation.
        let configured = unsafe {
            SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                (&raw const info).cast(),
                info_size,
            )
        };
        if configured == 0 {
            return Err(format!(
                "Cannot configure guarded job: {}",
                std::io::Error::last_os_error()
            ));
        }
        // SAFETY: both the process handle and configured job are valid.
        if unsafe { AssignProcessToJobObject(job, child.as_raw_handle()) } == 0 {
            return Err(format!(
                "Cannot attach guarded job: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(guard)
    }

    pub fn resume(&self, child: &Child) -> Result<(), String> {
        use std::os::windows::io::AsRawHandle;
        #[link(name = "ntdll")]
        unsafe extern "system" {
            fn NtResumeProcess(process_handle: windows_sys::Win32::Foundation::HANDLE) -> i32;
        }
        // SAFETY: this suspended process belongs to the configured job before its first instruction.
        if unsafe { NtResumeProcess(child.as_raw_handle()) } < 0 {
            return Err("Cannot resume the guarded child.".to_owned());
        }
        Ok(())
    }

    pub fn owns(&self, pid: u32) -> bool {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::JobObjects::IsProcessInJob;
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        // SAFETY: query-only process access, with a checked owned handle and stack output BOOL.
        unsafe {
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if process.is_null() {
                return false;
            }
            let mut owned = 0;
            let ok = IsProcessInJob(process, self.handle, &mut owned);
            CloseHandle(process);
            ok != 0 && owned != 0
        }
    }

    pub fn accounting(&self) -> Option<(f64, usize)> {
        use windows_sys::Win32::System::JobObjects::{
            JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JobObjectBasicAccountingInformation,
            QueryInformationJobObject,
        };
        let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: open job handle and exact-sized writable accounting structure.
        let ok = unsafe {
            QueryInformationJobObject(
                self.handle,
                JobObjectBasicAccountingInformation,
                (&raw mut info).cast(),
                std::mem::size_of_val(&info) as u32,
                std::ptr::null_mut(),
            )
        };
        (ok != 0).then(|| {
            (
                (info.TotalUserTime as f64 + info.TotalKernelTime as f64) / 10_000_000.0,
                info.ActiveProcesses as usize,
            )
        })
    }

    pub fn peak_memory_mb(&self) -> Option<f64> {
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
            return None;
        }
        Some((info.PeakJobMemoryUsed as f64) / (1024.0 * 1024.0))
    }

    pub fn terminate(&self) -> bool {
        use windows_sys::Win32::System::JobObjects::TerminateJobObject;
        // SAFETY: `self.handle` is an open Job handle owned by `self`.
        unsafe { TerminateJobObject(self.handle, 124) != 0 }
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
