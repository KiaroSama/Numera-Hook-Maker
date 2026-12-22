//! Discover the required managed Stop gates from registration documents.

use super::*;
use crate::client::ClientId;

fn get_stop_registration_files(hook_input: &Value) -> Vec<PathBuf> {
    let Some(client) = get_hook_client_id() else {
        return Vec::new();
    };
    let env_root = std::env::var("CLAUDE_PROJECT_DIR").unwrap_or_default();
    let root = if client == ClientId::Claude && !env_root.trim().is_empty() {
        env_root
    } else {
        ps_field_str(Some(hook_input), "cwd")
    };
    if root.trim().is_empty() {
        return Vec::new();
    }
    let root_path = PathBuf::from(root);
    let home = dirs::home_dir();
    let mut candidates = match client {
        ClientId::Claude | ClientId::Antigravity | ClientId::OpenCode => {
            let mut list = vec![
                root_path.join(".claude").join("settings.local.json"),
                root_path.join(".claude").join("settings.json"),
            ];
            if let Some(h) = home {
                list.push(h.join(".claude").join("settings.json"));
            }
            list
        }
        ClientId::Codex => {
            let mut list = vec![root_path.join(".codex").join("hooks.json")];
            if let Some(h) = home {
                list.push(h.join(".codex").join("hooks.json"));
            }
            list
        }
    };
    candidates.retain(|p| p.exists());
    let mut unique = BTreeMap::new();
    for p in candidates {
        unique.insert(p.to_string_lossy().into_owned(), p);
    }
    unique.into_values().collect()
}

/// Evaluates whether a hook group's matcher applies to the event (`Test-StopReceiptMatcher`).
pub fn test_stop_receipt_matcher(
    group: Option<&Value>,
    hook_input: Option<&Value>,
) -> Result<bool, String> {
    if ps_field_str(hook_input, "hook_event_name") != "SubagentStop" {
        return Ok(true);
    }
    let Some(matcher_val) = field(group, "matcher") else {
        return Ok(true);
    };
    let Some(matcher) = matcher_val.as_str() else {
        return Err("matcher type".to_owned());
    };
    if matcher.is_empty() || matcher == "*" {
        return Ok(true);
    }
    let agent_type = ps_field_str(hook_input, "agent_type");
    if agent_type.trim().is_empty() {
        return Err("agent type unavailable".to_owned());
    }
    if get_hook_client_id() == Some(ClientId::Codex) {
        let re = Regex::new(r"^[A-Za-z0-9_|\-]+$").map_err(|e| e.to_string())?;
        if !re.is_match(matcher) {
            return Err("matcher needs client resolution".to_owned());
        }
        return Ok(matcher.split('|').any(|part| agent_type.contains(part)));
    }
    let re = Regex::new(r"^[A-Za-z0-9_ ,|]+$").map_err(|e| e.to_string())?;
    if !re.is_match(matcher) {
        return Err("matcher needs client version/resolution".to_owned());
    }
    Ok(matcher
        .split([',', '|'])
        .any(|part| part.trim() == agent_type))
}

/// Discovers required Stop/SubagentStop gates from active client registration files.
pub fn get_required_stop_gates(hook_input: &Value) -> RequiredStopGates {
    let unknown = RequiredStopGates {
        known: false,
        gates: Vec::new(),
        observer: false,
        fingerprint: String::new(),
        coverage: "discovered-managed".to_owned(),
    };
    collect_required_stop_gates(hook_input).unwrap_or(unknown)
}

fn collect_required_stop_gates(hook_input: &Value) -> Option<RequiredStopGates> {
    let client = get_hook_client_id()?;
    if matches!(client, ClientId::Antigravity | ClientId::OpenCode) {
        return collect_bridge_stop_gates(hook_input, client);
    }
    let files = get_stop_registration_files(hook_input);
    let event_name = ps_field_str(Some(hook_input), "hook_event_name");
    if files.is_empty() || !matches!(event_name.as_str(), "Stop" | "SubagentStop") {
        return None;
    }
    let script_re = Regex::new(
        r"[\\/](?:Numera[- ]Hook[- ]Maker|Hook-Maker)[\\/]([A-Za-z0-9.-]{1,64})[\\/]([A-Za-z0-9.-]{1,64})\.ps1",
    ).ok()?;

    let mut names = BTreeSet::new();
    let mut commands = BTreeMap::new();
    let mut observer = false;
    let mut hashes = Vec::new();
    let is_codex = get_hook_client_id() == Some(ClientId::Codex);

    for file in files {
        let meta = fs::metadata(&file).ok()?;
        if !meta.is_file() || meta.len() > RECEIPT_CONFIG_MAX_BYTES {
            return None;
        }
        let raw = fs::read_to_string(&file).ok()?;
        let raw_clean = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw);
        hashes.push(file.to_string_lossy().into_owned());
        hashes.push(get_stop_receipt_digest(raw_clean));

        let doc: Value = serde_json::from_str(raw_clean).ok()?;
        let Some(hooks_val) = doc.as_object()?.get("hooks") else {
            continue;
        };
        let Some(groups_val) = hooks_val.as_object()?.get(&event_name) else {
            continue;
        };
        for group in groups_val.as_array()? {
            let handlers = group.as_object()?.get("hooks")?.as_array()?;
            if !test_stop_receipt_matcher(Some(group), Some(hook_input)).ok()? {
                continue;
            }
            for handler in handlers {
                if !collect_handler_gate(
                    handler,
                    is_codex,
                    &script_re,
                    &mut observer,
                    &mut commands,
                    &mut names,
                ) {
                    return None;
                }
            }
        }
    }

    let hashes_json = serde_json::to_string(&hashes).ok()?;
    Some(RequiredStopGates {
        known: true,
        gates: names.into_iter().collect(),
        observer,
        fingerprint: get_stop_receipt_digest(&hashes_json),
        coverage: "discovered-managed".to_owned(),
    })
}

fn collect_bridge_stop_gates(hook_input: &Value, client: ClientId) -> Option<RequiredStopGates> {
    let root = ps_field_str(Some(hook_input), "cwd");
    let event = ps_field_str(Some(hook_input), "hook_event_name");
    if root.trim().is_empty() || !matches!(event.as_str(), "Stop" | "SubagentStop") {
        return None;
    }
    let match_target = if event == "SubagentStop" {
        ps_field_str(Some(hook_input), "agent_type")
    } else {
        String::new()
    };
    let mut hashes = Vec::new();
    let mut configs = Vec::new();
    for file in crate::bridge::bridge_registration_paths(Path::new(&root), client.as_str()) {
        hashes.push(file.to_string_lossy().into_owned());
        if !file.exists() {
            hashes.push("absent".to_owned());
            configs.push(None);
            continue;
        }
        let meta = fs::metadata(&file).ok()?;
        if !meta.is_file() || meta.len() > RECEIPT_CONFIG_MAX_BYTES {
            return None;
        }
        let raw = fs::read_to_string(&file).ok()?;
        let doc = serde_json::from_str(raw.trim_start_matches('\u{FEFF}')).ok()?;
        hashes.push(get_stop_receipt_digest(&raw));
        configs.push(Some(doc));
    }
    let handlers =
        crate::bridge::collect_bridge_handlers_from_configs(&configs, &event, &match_target);
    let script_re = Regex::new(r"[\\/](?:Numera[- ]Hook[- ]Maker|Hook-Maker)[\\/]([A-Za-z0-9.-]{1,64})[\\/]([A-Za-z0-9.-]{1,64})\.ps1").ok()?;
    let mut names = BTreeSet::new();
    let mut commands = BTreeMap::new();
    let mut observer = false;
    for handler in handlers {
        // Reuse the exact selected handler so args, async and conditions survive discovery.
        if !collect_handler_gate(
            handler,
            false,
            &script_re,
            &mut observer,
            &mut commands,
            &mut names,
        ) {
            return None;
        }
    }
    Some(RequiredStopGates {
        known: true,
        gates: names.into_iter().collect(),
        observer,
        fingerprint: get_stop_receipt_digest(&serde_json::to_string(&hashes).ok()?),
        coverage: "discovered-managed".to_owned(),
    })
}

fn collect_handler_gate(
    handler: &Value,
    is_codex: bool,
    script_re: &Regex,
    observer: &mut bool,
    commands: &mut BTreeMap<String, String>,
    names: &mut BTreeSet<String>,
) -> bool {
    if !handler.is_object() {
        return false;
    }
    if ps_field_str(Some(handler), "type") != "command" {
        return true;
    }
    let command_val = if cfg!(windows) && is_codex && handler.get("commandWindows").is_some() {
        handler.get("commandWindows")
    } else {
        field(Some(handler), "command")
    };
    let Some(command) = command_val.and_then(Value::as_str) else {
        return false;
    };
    let mut parts = vec![command.to_owned()];
    if let Some(args_val) = handler.get("args") {
        let Some(args_arr) = args_val.as_array() else {
            return false;
        };
        for arg in args_arr {
            let Some(arg_str) = arg.as_str() else {
                return false;
            };
            parts.push(
                if arg_str.contains([' ', '\t']) && !arg_str.starts_with('"') {
                    format!("\"{}\"", arg_str.replace('"', "\\\""))
                } else {
                    arg_str.to_owned()
                },
            );
        }
    }
    let combined = parts.join(" ");
    let hits: Vec<_> = script_re.captures_iter(&combined).collect();
    let native = if hits.is_empty() {
        match parse_native_hook_command(&combined) {
            Ok(result) => result,
            Err(_) => return false,
        }
    } else {
        None
    };
    let native_name = match native.as_ref() {
        Some(registration)
            if Some(registration.client) != get_hook_client_id()
                && !(registration.client == ClientId::Claude
                    && matches!(
                        get_hook_client_id(),
                        Some(ClientId::Antigravity | ClientId::OpenCode)
                    )) =>
        {
            return false;
        }
        Some(registration) => Some(registration.hook.as_str()),
        None => None,
    };
    let name = match (hits.as_slice(), native_name) {
        ([], Some(name)) => name,
        ([], None) => return true,
        ([hit], _) if hit[1] == hit[2] => &hit[1],
        _ => return false,
    };
    if name == "Session-Summary-Check" {
        *observer = true;
        return true;
    }
    if !RECEIPT_GATE_NAMES.contains(&name) {
        return true;
    }
    if field(Some(handler), "if").is_some()
        || field(Some(handler), "async") == Some(&Value::Bool(true))
    {
        return false;
    }
    let Ok(signature) = serde_json::to_string(&parts) else {
        return false;
    };
    if commands
        .get(name)
        .is_some_and(|existing| existing != &signature)
    {
        return false;
    }
    commands.insert(name.to_owned(), signature);
    names.insert(name.to_owned());
    true
}

/// Checks whether the Stop observer (`Session-Summary-Check`) is registered (`Test-StopObserverRegistered`).
pub fn test_stop_observer_registered(hook_input: &Value) -> bool {
    let cfg = get_required_stop_gates(hook_input);
    cfg.known && cfg.observer
}
