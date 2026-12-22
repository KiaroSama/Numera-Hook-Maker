//! Core pure-Rust primitives for Numera Hook Maker.
//!
//! Zero process spawning (`std::process::Command` is intentionally absent here so
//! `rust-anything` parity gates run cleanly against pure filesystem/OS logic).

pub mod budget;
pub mod cbm_transcript;
pub mod clock;
pub mod git_meta;
pub mod guarded_identity;
pub mod hash;
pub mod json_io;
pub mod manual_workflow;
pub mod mcp_disable;
pub mod paths;
pub mod process_tree;
pub mod repo_trust;
pub mod selection;
pub mod tokens;
pub mod verified_file;
pub mod win32_args;

#[cfg(windows)]
pub mod windows_job;
