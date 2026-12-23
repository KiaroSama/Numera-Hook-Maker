//! Bounded OS process-tree inspection and creation-time identity matching (`hooks/_processtree.ps1`).
//!
//! A PID is not an identity: creation timestamps are retained through enumeration and verification
//! without spawning subprocesses.

use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};

use crate::clock::Utc;
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const PROCESS_TREE_MAX_DEPTH: usize = 8;
pub const PROCESS_TREE_MAX_NODES: usize = 512;
pub const PROCESS_TREE_DEFAULT_CLEANUP_MS: u64 = 5000;

#[cfg(windows)]
const FILETIME_UNIX_EPOCH_TICKS: u64 = 116_444_736_000_000_000;

/// Snapshot entry representing a live process PID, parent PID, UTC creation time, and image/command metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ProcessSnapshotEntry {
    pub process_id: u32,
    pub parent_process_id: u32,
    pub creation_date: Option<Utc>,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub executable_path: String,
    #[serde(default)]
    pub command_line: String,
}

/// Verified `(Id, Created)` process identity pair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct ProcessIdentity {
    pub id: u32,
    pub created: Utc,
}

/// Bounded BFS result of owned descendants rooted at a verified process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct OwnedDescendantsResult {
    pub ids: Vec<u32>,
    pub identities: Vec<ProcessIdentity>,
    pub truncated: bool,
}

/// Captures a live OS process snapshot with parent PIDs and creation times.
pub fn get_process_snapshot(timeout_seconds: i64) -> Option<Vec<ProcessSnapshotEntry>> {
    if timeout_seconds <= 0 {
        return None;
    }
    let deadline = Instant::now().checked_add(Duration::from_secs(timeout_seconds as u64))?;
    #[cfg(windows)]
    {
        windows_process_snapshot(deadline)
    }
    #[cfg(not(windows))]
    {
        unix_process_snapshot(deadline)
    }
}

/// Queries just one process, without an unrelated system-wide inventory.
pub fn get_process_identity(pid: u32) -> Option<ProcessSnapshotEntry> {
    if pid == 0 {
        return None;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        // SAFETY: query-only access is requested for the supplied PID.
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if handle.is_null() {
            return None;
        }
        let _guard = HandleGuard(handle);
        let (creation_date, executable_path, command_line) = query_windows_process_details(handle);
        let parent_process_id = query_windows_parent_pid(handle);
        Some(ProcessSnapshotEntry {
            process_id: pid,
            parent_process_id,
            creation_date,
            name: String::new(),
            executable_path,
            command_line,
        })
    }
    #[cfg(not(windows))]
    {
        let (parent_process_id, state, creation_date) =
            parse_proc_stat(pid, read_linux_boot_time_secs())?;
        if matches!(state, 'Z' | 'X') {
            return None;
        }
        Some(ProcessSnapshotEntry {
            process_id: pid,
            parent_process_id,
            creation_date,
            executable_path: std::fs::read_link(format!("/proc/{pid}/exe"))
                .ok()
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default(),
            name: String::new(),
            command_line: String::new(),
        })
    }
}

#[cfg(windows)]
struct HandleGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` is an owned Win32 handle obtained from ToolHelp32 or `OpenProcess`.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
fn filetime_to_utc(ft: &windows_sys::Win32::Foundation::FILETIME) -> Option<Utc> {
    let raw = ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64);
    if raw < FILETIME_UNIX_EPOCH_TICKS {
        return None;
    }
    let ticks = raw - FILETIME_UNIX_EPOCH_TICKS;
    let secs = i64::try_from(ticks / 10_000_000).ok()?;
    let nanos = ((ticks % 10_000_000) * 100) as u32;
    let dt = Utc::from_timestamp(secs, nanos)?;
    validate_process_utc(dt)
}

#[cfg(windows)]
#[repr(C)]
struct UnicodeString {
    length: u16,
    maximum_length: u16,
    buffer: *const u16,
}

#[cfg(windows)]
#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtQueryInformationProcess(
        process_handle: windows_sys::Win32::Foundation::HANDLE,
        process_information_class: u32,
        process_information: *mut std::ffi::c_void,
        process_information_length: u32,
        return_length: *mut u32,
    ) -> i32;
}

#[cfg(windows)]
#[repr(C)]
#[derive(Default)]
struct ProcessBasicInfo {
    exit_status: i32,
    peb_base_address: usize,
    affinity_mask: usize,
    base_priority: i32,
    unique_process_id: usize,
    inherited_from_unique_process_id: usize,
}

#[cfg(windows)]
fn query_windows_parent_pid(proc_handle: windows_sys::Win32::Foundation::HANDLE) -> u32 {
    let mut info = ProcessBasicInfo::default();
    let mut ret_len: u32 = 0;
    // SAFETY: ProcessBasicInformation = 0; `info` is sized for the struct and valid for writes.
    let status = unsafe {
        NtQueryInformationProcess(
            proc_handle,
            0,
            (&mut info as *mut ProcessBasicInfo).cast(),
            std::mem::size_of::<ProcessBasicInfo>() as u32,
            &mut ret_len,
        )
    };
    if status >= 0 {
        u32::try_from(info.inherited_from_unique_process_id).unwrap_or(0)
    } else {
        0
    }
}

#[cfg(windows)]
fn query_windows_process_details(
    proc_handle: windows_sys::Win32::Foundation::HANDLE,
) -> (Option<Utc>, String, String) {
    use windows_sys::Win32::Foundation::FILETIME;
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, PROCESS_NAME_WIN32, QueryFullProcessImageNameW,
    };

    let mut creation = FILETIME::default();
    let mut exit = FILETIME::default();
    let mut kernel = FILETIME::default();
    let mut user = FILETIME::default();
    // SAFETY: `proc_handle` is valid and all four `FILETIME` out-pointers are stack locals.
    let ok = unsafe {
        GetProcessTimes(
            proc_handle,
            &mut creation,
            &mut exit,
            &mut kernel,
            &mut user,
        )
    };
    let created = if ok != 0 {
        filetime_to_utc(&creation)
    } else {
        None
    };

    let mut exe_buf = vec![0u16; 1024];
    let mut exe_len = exe_buf.len() as u32;
    // SAFETY: `proc_handle` is valid and `exe_buf` has capacity `exe_len` UTF-16 code units.
    let exe = if unsafe {
        QueryFullProcessImageNameW(
            proc_handle,
            PROCESS_NAME_WIN32,
            exe_buf.as_mut_ptr(),
            &mut exe_len,
        )
    } != 0
    {
        String::from_utf16_lossy(&exe_buf[..(exe_len as usize).min(exe_buf.len())])
    } else {
        String::new()
    };

    // ProcessCommandLineInformation = 60.
    const STATUS_INFO_LENGTH_MISMATCH: i32 = 0xC000_0004_u32 as i32;
    const MAX_CMD_BYTES: usize = 256 * 1024;
    let mut ret_len: u32 = 0;
    let mut cmd_buf = vec![0u8; 8192];
    // SAFETY: Passing a heap-owned buffer and valid `ret_len` pointer for ProcessCommandLineInformation.
    let mut status = unsafe {
        NtQueryInformationProcess(
            proc_handle,
            60,
            cmd_buf.as_mut_ptr().cast(),
            cmd_buf.len() as u32,
            &mut ret_len,
        )
    };
    if status == STATUS_INFO_LENGTH_MISMATCH && ret_len > cmd_buf.len() as u32 {
        let needed = (ret_len as usize).min(MAX_CMD_BYTES);
        cmd_buf.resize(needed, 0);
        // SAFETY: Resized `cmd_buf` is valid for writes up to `needed` bytes.
        status = unsafe {
            NtQueryInformationProcess(
                proc_handle,
                60,
                cmd_buf.as_mut_ptr().cast(),
                cmd_buf.len() as u32,
                &mut ret_len,
            )
        };
    }
    let cmd = if status >= 0 && cmd_buf.len() >= std::mem::size_of::<UnicodeString>() {
        // SAFETY: `cmd_buf` begins with a populated `UNICODE_STRING` whose `buffer` points inside `cmd_buf`.
        let us = unsafe { std::ptr::read_unaligned(cmd_buf.as_ptr().cast::<UnicodeString>()) };
        let base_addr = cmd_buf.as_ptr() as usize;
        let buf_end = base_addr + cmd_buf.len();
        let ptr_addr = us.buffer as usize;
        let byte_len = us.length as usize;
        if !us.buffer.is_null()
            && ptr_addr >= base_addr
            && ptr_addr.saturating_add(byte_len) <= buf_end
            && byte_len >= 2
        {
            // SAFETY: Validated that `[ptr_addr, ptr_addr + byte_len)` lies strictly within `cmd_buf`.
            let slice = unsafe { std::slice::from_raw_parts(us.buffer, byte_len / 2) };
            String::from_utf16_lossy(slice)
        } else {
            String::new()
        }
    } else {
        String::new()
    };

    (created, exe, cmd)
}

#[cfg(windows)]
fn windows_process_snapshot(deadline: Instant) -> Option<Vec<ProcessSnapshotEntry>> {
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_FILES, GetLastError, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION};

    // SAFETY: `CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)` takes no pointers and returns
    // `INVALID_HANDLE_VALUE` on failure or a snapshot handle owned by this process.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot.is_null() || snapshot == INVALID_HANDLE_VALUE {
        return None;
    }
    let _snap_guard = HandleGuard(snapshot);

    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };

    // SAFETY: `snapshot` is a valid ToolHelp process snapshot and `entry.dwSize` is initialized.
    if unsafe { Process32FirstW(snapshot, &mut entry) } == 0 {
        return (unsafe { GetLastError() } == ERROR_NO_MORE_FILES).then(Vec::new);
    }

    let mut rows = Vec::new();
    loop {
        if Instant::now() >= deadline {
            return None;
        }
        let pid = entry.th32ProcessID;
        let ppid = entry.th32ParentProcessID;
        let exe_end = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..exe_end]);
        let (creation_date, executable_path, command_line) = if pid > 0 {
            // SAFETY: Requesting query-only access for `pid` to read creation time and image/command metadata.
            let proc_handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if proc_handle.is_null() {
                (None, String::new(), String::new())
            } else {
                let _proc_guard = HandleGuard(proc_handle);
                query_windows_process_details(proc_handle)
            }
        } else {
            (None, String::new(), String::new())
        };

        rows.push(ProcessSnapshotEntry {
            process_id: pid,
            parent_process_id: ppid,
            creation_date,
            name,
            executable_path,
            command_line,
        });

        // SAFETY: `snapshot` remains valid and `entry.dwSize` stays set for `Process32NextW`.
        if unsafe { Process32NextW(snapshot, &mut entry) } == 0 {
            if unsafe { GetLastError() } != ERROR_NO_MORE_FILES {
                return None;
            }
            break;
        }
    }
    (Instant::now() < deadline).then_some(rows)
}

#[cfg(not(windows))]
fn read_linux_boot_time_secs() -> Option<i64> {
    let stat = std::fs::read_to_string("/proc/stat").ok()?;
    for line in stat.lines() {
        if let Some(rest) = line.strip_prefix("btime ") {
            return rest.trim().parse::<i64>().ok();
        }
    }
    None
}

#[cfg(not(windows))]
fn parse_proc_stat(pid: u32, btime_secs: Option<i64>) -> Option<(u32, char, Option<Utc>)> {
    let content = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = content.rfind(')')?;
    let after = content.get((rparen + 1)..)?;
    let fields: Vec<&str> = after.split_whitespace().collect();
    if fields.len() <= 19 {
        return None;
    }
    let state = fields[0].chars().next().unwrap_or('?');
    let ppid = fields[1].parse::<u32>().ok()?;
    let start_ticks = fields[19].parse::<u64>().ok();
    let created = match (btime_secs, start_ticks) {
        (Some(btime), Some(ticks)) => {
            #[cfg(target_os = "linux")]
            let clk_tck = {
                static CLK: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
                *CLK.get_or_init(|| {
                    unsafe extern "C" {
                        fn sysconf(name: std::ffi::c_int) -> std::ffi::c_long;
                    }
                    // _SC_CLK_TCK = 2 on Linux.
                    // SAFETY: `sysconf(2)` takes no pointers and queries the kernel clock tick rate.
                    let val = unsafe { sysconf(2) };
                    if val > 0 { val as u64 } else { 100 }
                })
            };
            #[cfg(not(target_os = "linux"))]
            let clk_tck: u64 = 100;
            let secs = btime.saturating_add((ticks / clk_tck) as i64);
            let nanos = ((ticks % clk_tck).saturating_mul(1_000_000_000) / clk_tck) as u32;
            Utc::from_timestamp(secs, nanos).and_then(validate_process_utc)
        }
        _ => None,
    };
    Some((ppid, state, created))
}

#[cfg(not(windows))]
fn unix_process_snapshot(deadline: Instant) -> Option<Vec<ProcessSnapshotEntry>> {
    let btime = read_linux_boot_time_secs();
    let entries = std::fs::read_dir("/proc").ok()?;
    let mut rows = Vec::new();
    for entry in entries {
        if Instant::now() >= deadline {
            return None;
        }
        let Ok(entry) = entry else {
            continue;
        };
        let name = entry.file_name();
        let Some(pid) = name.to_str().and_then(|s| s.parse::<u32>().ok()) else {
            continue;
        };
        if let Some((ppid, state, created)) = parse_proc_stat(pid, btime) {
            if matches!(state, 'Z' | 'X') {
                continue;
            }
            let name = std::fs::read_to_string(format!("/proc/{pid}/comm"))
                .map(|s| s.trim().to_owned())
                .unwrap_or_default();
            let executable_path = std::fs::read_link(format!("/proc/{pid}/exe"))
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_default();
            let command_line = std::fs::read(format!("/proc/{pid}/cmdline"))
                .map(|bytes| {
                    bytes
                        .split(|&b| b == 0)
                        .filter(|part| !part.is_empty())
                        .map(|part| String::from_utf8_lossy(part).into_owned())
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            rows.push(ProcessSnapshotEntry {
                process_id: pid,
                parent_process_id: ppid,
                creation_date: created,
                name,
                executable_path,
                command_line,
            });
        } else if !matches!(std::fs::symlink_metadata(format!("/proc/{pid}/stat")), Err(ref e) if e.kind() == std::io::ErrorKind::NotFound)
        {
            rows.push(ProcessSnapshotEntry {
                process_id: pid,
                parent_process_id: 0,
                creation_date: None,
                name: String::new(),
                executable_path: String::new(),
                command_line: String::new(),
            });
        }
    }
    (Instant::now() < deadline).then_some(rows)
}

fn validate_process_utc(dt: Utc) -> Option<Utc> {
    if dt == Utc::MIN || dt == Utc::MAX {
        return None;
    }
    let year = dt.year();
    if year <= 1 || year >= 9999 {
        return None;
    }
    Some(dt)
}

/// Parses a JSON timestamp value into UTC `Utc`, returning `None` on invalid inputs.
pub fn convert_to_process_created_utc(value: Option<&Value>) -> Option<Utc> {
    let Value::String(raw) = value? else {
        return None;
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(dt) = Utc::parse_from_rfc3339(trimmed) {
        return validate_process_utc(dt);
    }
    for fmt in [
        "%Y-%m-%d %H:%M:%S%.f",
        "%Y-%m-%dT%H:%M:%S%.f",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%dT%H:%M:%S",
    ] {
        if let Ok(naive) = Utc::parse_legacy(trimmed, fmt) {
            return validate_process_utc(naive);
        }
    }
    if let Some(naive) = Utc::midnight(trimmed) {
        return validate_process_utc(naive);
    }
    None
}

/// Compares two optional `Utc` process creation times within 1 microsecond (`< 10` .NET ticks).
pub fn process_creation_times_match(actual: Option<Utc>, expected: Option<Utc>) -> bool {
    let (Some(a), Some(b)) = (actual, expected) else {
        return false;
    };
    (a - b).as_nanos().abs() < 1000
}

/// JSON-value adapter matching `hooks/_processtree.ps1` `Test-ProcessCreationMatch`.
pub fn test_process_creation_match(actual: Option<&Value>, expected: Option<&Value>) -> bool {
    let a = convert_to_process_created_utc(actual);
    let b = convert_to_process_created_utc(expected);
    process_creation_times_match(a, b)
}

/// Walks up to `PROCESS_TREE_MAX_DEPTH` levels and `PROCESS_TREE_MAX_NODES` descendants owned by `root_id`.
pub fn get_owned_descendant_id(
    root_id: u32,
    root_created: Option<Utc>,
    snapshot: &[ProcessSnapshotEntry],
) -> OwnedDescendantsResult {
    let Some(root_time) = root_created.and_then(validate_process_utc) else {
        return OwnedDescendantsResult {
            ids: Vec::new(),
            identities: Vec::new(),
            truncated: true,
        };
    };

    let mut by_parent: HashMap<u32, Vec<u32>> = HashMap::new();
    let mut created: HashMap<u32, Option<Utc>> = HashMap::new();
    let mut truncated = false;

    for proc_entry in snapshot {
        let id = proc_entry.process_id;
        if created.contains_key(&id) {
            truncated = true;
            continue;
        }
        created.insert(id, proc_entry.creation_date.and_then(validate_process_utc));
        by_parent
            .entry(proc_entry.parent_process_id)
            .or_default()
            .push(id);
    }

    // A retained caller handle can identify an exited root no longer in the snapshot.
    // A DIFFERENT live root under that id cannot authorize its descendants.
    if let Some(&existing_root_time) = created.get(&root_id)
        && !process_creation_times_match(existing_root_time, Some(root_time))
    {
        return OwnedDescendantsResult {
            ids: Vec::new(),
            identities: Vec::new(),
            truncated: true,
        };
    }

    created.insert(root_id, Some(root_time));
    let mut found: Vec<u32> = Vec::new();
    let mut identities: Vec<ProcessIdentity> = Vec::new();
    let mut seen: HashSet<u32> = HashSet::new();
    seen.insert(root_id);
    let mut frontier: Vec<u32> = vec![root_id];

    for depth in 0..PROCESS_TREE_MAX_DEPTH {
        let mut next: Vec<u32> = Vec::new();
        for parent in &frontier {
            let Some(children) = by_parent.get(parent) else {
                continue;
            };
            let parent_time = created.get(parent).copied().flatten();
            for &child_id in children {
                if !seen.insert(child_id) {
                    continue;
                }
                let child_time = created.get(&child_id).copied().flatten();
                let (Some(p_time), Some(c_time)) = (parent_time, child_time) else {
                    truncated = true;
                    continue;
                };
                // Compare every edge with its DIRECT parent, not the root.
                if c_time < p_time {
                    continue;
                }
                if found.len() >= PROCESS_TREE_MAX_NODES {
                    truncated = true;
                    break;
                }
                found.push(child_id);
                identities.push(ProcessIdentity {
                    id: child_id,
                    created: c_time,
                });
                next.push(child_id);
            }
            if truncated && found.len() >= PROCESS_TREE_MAX_NODES {
                break;
            }
        }
        if next.is_empty() {
            break;
        }
        if depth == PROCESS_TREE_MAX_DEPTH - 1 {
            for id in &next {
                if let Some(children) = by_parent.get(id)
                    && children.iter().any(|c| !seen.contains(c))
                {
                    truncated = true;
                }
            }
        }
        frontier = next;
    }

    OwnedDescendantsResult {
        ids: found,
        identities,
        truncated,
    }
}

/// Checks whether `process_id` is definitively gone (or replaced by a process with a different start time).
///
/// Access denied or unreadable creation identity returns `false` (unknown, never evidence of absence).
pub fn test_process_gone(process_id: i64, expected_created: Option<Utc>) -> bool {
    if process_id < 0 {
        return true;
    }
    let Ok(pid) = u32::try_from(process_id) else {
        return true;
    };
    if pid == 0 {
        return false;
    }

    #[cfg(windows)]
    {
        windows_test_process_gone(pid, expected_created)
    }
    #[cfg(not(windows))]
    {
        unix_test_process_gone(pid, expected_created)
    }
}

/// JSON-value adapter matching `hooks/_processtree.ps1` `Test-ProcessGone`.
pub fn test_process_gone_json(process_id: i64, expected_created: Option<&Value>) -> bool {
    let expected_present = expected_created.is_some_and(|v| !v.is_null());
    let expected = convert_to_process_created_utc(expected_created);
    if process_id == 0 {
        // PID 0 is System Idle Process: StartTime is unreadable, so any non-null expectation mismatches -> true.
        return expected_present;
    }
    if expected_present && expected.is_none() && !test_process_gone(process_id, None) {
        return true;
    }
    test_process_gone(process_id, expected)
}

#[cfg(windows)]
fn windows_test_process_gone(pid: u32, expected_created: Option<Utc>) -> bool {
    use windows_sys::Win32::Foundation::{
        ERROR_INVALID_PARAMETER, FILETIME, GetLastError, STILL_ACTIVE, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Threading::{
        GetExitCodeProcess, GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        PROCESS_SYNCHRONIZE, WaitForSingleObject,
    };

    // SAFETY: Opening process by PID with query/synchronize rights only; handle is checked and guarded.
    let handle = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if handle.is_null() {
        // SAFETY: Reading thread-local last error immediately after failed `OpenProcess`.
        let err = unsafe { GetLastError() };
        if err == ERROR_INVALID_PARAMETER {
            return true;
        }
        // NT CidTable masks bottom 2 bits of PID (e.g., PID 7 aliases PID 4 System -> ACCESS_DENIED).
        // Fall back to exact PID matching via ToolHelp32 before treating failure as access-denied unknown.
        if let Some(snapshot) = get_process_snapshot(5) {
            return !snapshot.iter().any(|entry| entry.process_id == pid);
        }
        return false;
    }
    let _guard = HandleGuard(handle);

    // SAFETY: `handle` is valid with `PROCESS_SYNCHRONIZE`; timeout 0 is non-blocking.
    if unsafe { WaitForSingleObject(handle, 0) } == WAIT_OBJECT_0 {
        return true;
    }

    let mut exit_code: u32 = 0;
    // SAFETY: `handle` is valid and `exit_code` is a valid stack pointer.
    if unsafe { GetExitCodeProcess(handle, &mut exit_code) } != 0
        && exit_code != STILL_ACTIVE as u32
    {
        return true;
    }

    if let Some(expected) = expected_created {
        let mut creation = FILETIME::default();
        let mut exit = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        // SAFETY: `handle` is valid and all four `FILETIME` structs are initialized stack locals.
        let ok =
            unsafe { GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) };
        if ok == 0 {
            return false;
        }
        let actual = filetime_to_utc(&creation);
        if actual.is_some() && !process_creation_times_match(actual, Some(expected)) {
            return true;
        }
    }

    false
}

#[cfg(not(windows))]
fn unix_test_process_gone(pid: u32, expected_created: Option<Utc>) -> bool {
    let stat_path = format!("/proc/{pid}/stat");
    match std::fs::symlink_metadata(&stat_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return true,
        Err(_) => return false,
        Ok(_) => {}
    }
    let btime = read_linux_boot_time_secs();
    let Some((_, state, actual_created)) = parse_proc_stat(pid, btime) else {
        return matches!(
            std::fs::symlink_metadata(&stat_path),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound
        );
    };
    if state == 'Z' || state == 'X' {
        return true;
    }
    if let Some(expected) = expected_created {
        if actual_created.is_none() {
            return false;
        }
        if !process_creation_times_match(actual_created, Some(expected)) {
            return true;
        }
    }
    false
}

#[cfg(test)]
#[path = "../tests/coverage_cases/process_tree.rs"]
mod coverage_process_tree;
