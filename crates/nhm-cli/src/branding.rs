//! Embedded visual branding assets (`Logo.png` / `logo.ico`) carried inside the binary.

pub const EMBEDDED_LOGO_PNG: &[u8] = include_bytes!("../../../assets/logo.png");
pub const EMBEDDED_LOGO_ICO: &[u8] = include_bytes!("../../../assets/logo.ico");
