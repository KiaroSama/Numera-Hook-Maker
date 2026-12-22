//! Distinguishes action release tags from immutable SHA and branch refs.

use regex::Regex;

pub(super) static ACTION_USES: std::sync::LazyLock<Option<Regex>> = std::sync::LazyLock::new(
    || {
        Regex::new(r#"(?im)^[ \t]*-?[ \t]*uses[ \t]*:[ \t]*["']?([^\s"'#@]+)@([^\s"'#]+)["']?[ \t]*(?:#[^\r\n]*)?$"#).ok()
    },
);

pub(super) fn action_release_major(reference: &str) -> Option<u32> {
    if reference.len() == 40 && reference.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let digits = reference
        .strip_prefix('v')
        .or_else(|| reference.strip_prefix('V'))
        .unwrap_or(reference);
    let parts: Vec<_> = digits.split('.').collect();
    if parts.is_empty()
        || parts.len() > 3
        || parts
            .iter()
            .any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    parts[0].parse().ok()
}
