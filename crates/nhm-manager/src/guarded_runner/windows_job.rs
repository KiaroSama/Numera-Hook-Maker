//! Windows process containment shared with hook command capture.

#[cfg(windows)]
pub(crate) use nhm_core::windows_job::WindowsJobGuard;
