use crate::client::ClientId;
use nhm_core::tokens::{program_name, tokenize_command};
use regex::Regex;

// Match the single-binary command emitted by the installer, not an arbitrary
// command that happens to mention a managed hook name in its arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NativeHookCommand {
    pub hook: String,
    pub client: ClientId,
    pub profile: Option<String>,
    pub config_path: Option<String>,
    pub route: Option<String>,
    pub record_id: Option<String>,
}

/// Parses the single-binary installer registration. Ambiguous managed commands
/// are errors, and unrelated commands return Ok(None).
pub fn parse_native_hook_command(command: &str) -> Result<Option<NativeHookCommand>, &'static str> {
    let tokens = tokenize_command(command);
    let Some(binary) = tokens.first() else {
        return Ok(None);
    };
    if !matches!(
        program_name(binary).as_str(),
        "numera hook maker" | "numera-hook-maker"
    ) {
        return Ok(None);
    }
    static GRAMMAR: std::sync::LazyLock<Result<Regex, regex::Error>> = std::sync::LazyLock::new(
        || {
            Regex::new(
                r#"^[ \t]*(?:"[^"\r\n]+"|'[^'\r\n]+'|[^\s"';&|<>]+)(?:[ \t]+(?:"[^"\r\n]+"|'[^'\r\n]+'|[^\s"';&|<>]+))*[ \t]*$"#,
            )
        },
    );
    let valid = GRAMMAR.as_ref().map_err(|_| "invalid grammar")?;
    if !valid.is_match(command) {
        return Err("managed command has ambiguous tokens");
    }
    let [_, subcommand, hook, rest @ ..] = tokens.as_slice() else {
        return Err("missing managed arguments");
    };
    if subcommand != "hook"
        || hook.is_empty()
        || !hook
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
        || rest.len() % 2 != 0
    {
        return Err("invalid managed hook command");
    }
    let mut client = None;
    let mut profile = None;
    let mut config_path = None;
    let mut route = None;
    let mut record_id = None;
    for pair in rest.as_chunks::<2>().0 {
        let value = &pair[1];
        if value.trim().is_empty() || value.starts_with("--") {
            return Err("invalid managed flag value");
        }
        let slot = match pair[0].as_str() {
            "--client" => &mut client,
            "--profile" => &mut profile,
            "--config-path" => &mut config_path,
            "--route" => &mut route,
            "--record-id" => &mut record_id,
            _ => return Err("unknown managed flag"),
        };
        if slot.replace(value.clone()).is_some() {
            return Err("duplicate managed flag");
        }
    }
    if record_id
        .as_ref()
        .is_some_and(|id| id.len() != 10 || !id.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("invalid managed record id");
    }
    let client = client
        .ok_or("missing client")?
        .parse()
        .map_err(|_| "invalid client")?;
    Ok(Some(NativeHookCommand {
        hook: hook.clone(),
        client,
        profile,
        config_path,
        route,
        record_id,
    }))
}

#[cfg(test)]
pub(super) fn native_receipt_hook(command: &str) -> Option<String> {
    parse_native_hook_command(command)
        .ok()
        .flatten()
        .map(|parsed| parsed.hook)
}
