//! Bounded guarded test runner (`Run-Tests-Guarded` pure-Rust implementation).

mod program;
pub mod runner;
pub mod state;
pub mod timing;
#[cfg(windows)]
mod windows_job;

pub use runner::{GuardedRunReport, GuardedRunRequest, run_tests_guarded};
pub use state::{
    derive_command_fingerprint, derive_project_key, derive_safe_run_id, derive_state_key,
};
pub use timing::{TimingSample, add_timing_sample, get_guarded_worker_budget};
