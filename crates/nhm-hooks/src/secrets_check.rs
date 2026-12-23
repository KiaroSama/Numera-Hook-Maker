//! Port of `hooks/Secrets-Check/` (`Secrets-Check.ps1` + `_classify.ps1` + `_patternfile.ps1`).

pub mod classify;
pub mod git_scan;

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use nhm_core::clock::Utc;
use nhm_core::hash::short_hash;
use nhm_core::paths::find_git_project_root;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use nhm_protocol::receipts::{complete_stop_gate_receipt, start_stop_gate_receipt};
use nhm_protocol::reply_lang::get_reply_language_line;
use nhm_protocol::scope::{get_hook_excluded_dirs, get_project_env_files};
use nhm_protocol::stop_ledger::{
    invoke_stop_admission, register_stop_block_ledger, test_stop_stand_down_ledger,
};
use nhm_protocol::stop_ledger_closing::get_stop_finalization_clause;
use regex::{Regex, RegexBuilder};

use classify::{
    BUILTIN_PUBLIC_CONFIG_KEYS, Classification, DiscoveredEntry, get_key_override_list,
    get_key_value_classification, remove_stale_public_config_entries_map,
};
use git_scan::{GitScanContext, run_git, scan_git_repository, scan_unused_secrets};

use crate::common::hookmaker_state_dir;
const HOOK_NAME: &str = "Secrets-Check";

// Project .env names are user data. Keep their original spelling.
fn read_env_map(path: &Path) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Ok(raw) = fs::read_to_string(path) else {
        return map;
    };
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some((k, v)) = trimmed.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                map.insert(key.to_owned(), v.trim().to_owned());
            }
        }
    }
    map
}

fn parse_bounded_i64(
    config: &BTreeMap<String, String>,
    key: &str,
    default: i64,
    min: i64,
    max: i64,
) -> i64 {
    config
        .get(key)
        .and_then(|raw| raw.trim().parse::<i64>().ok())
        .filter(|&v| (min..=max).contains(&v))
        .unwrap_or(default)
}

fn write_secrets_atomic(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    {
        use std::io::Write;
        tmp.write_all(bytes)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = tmp
                .as_file()
                .set_permissions(fs::Permissions::from_mode(0o600));
        }
        tmp.as_file().sync_all()?;
    }
    tmp.persist(path).map(|_| ()).map_err(|e| e.error)
}

static RE_PLACEHOLDER: LazyLock<Option<Regex>> = LazyLock::new(|| {
    RegexBuilder::new(
        r"^(todo|changeme|change_me|change-me|your[-_].*|x{3,}|<.*>|\.\.\.|test|example|placeholder|fixme|redacted|n/a|none|null)$",
    )
    .case_insensitive(true)
    .build()
    .ok()
});

fn test_placeholder_value(value: &str) -> bool {
    if value.trim().is_empty() {
        return true;
    }
    RE_PLACEHOLDER.as_ref().is_some_and(|re| re.is_match(value))
}

fn test_key_documented(key: &str, content: &str) -> bool {
    if content.is_empty() || key.is_empty() {
        return false;
    }
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let bytes = content.as_bytes();
    let kbytes = key.as_bytes();
    let kstart_word = is_word(kbytes[0]);
    let kend_word = is_word(kbytes[kbytes.len() - 1]);
    let mut from = 0usize;
    while let Some(rel) = content[from..].find(key) {
        let start = from + rel;
        let end = start + key.len();
        let left_ok = !kstart_word || start == 0 || !is_word(bytes[start - 1]);
        let right_ok = !kend_word || end == bytes.len() || !is_word(bytes[end]);
        if left_ok && right_ok {
            return true;
        }
        from = start + 1;
    }
    false
}

fn dotnet_to_lower_invariant(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\u{0130}' | '\u{017F}' => out.push(ch),
            _ => out.extend(ch.to_lowercase()),
        }
    }
    out
}

/// Core Secrets-Check evaluation shared between hook events and `-GitPrePush`.
pub fn evaluate_secrets(
    raw_cwd: &str,
    git_pre_push: bool,
    ref_update_lines: &[String],
) -> Option<(String, bool, String)> {
    if raw_cwd.trim().is_empty() || !Path::new(raw_cwd).is_dir() {
        return None;
    }
    let cwd = find_git_project_root(raw_cwd);
    let cwd_path = Path::new(&cwd);

    let config_path = crate::common::resolve_hook_env_path(HOOK_NAME);
    let config: BTreeMap<_, _> = crate::common::read_hook_env_for(HOOK_NAME)
        .into_iter()
        .collect();

    let cooldown_minutes = parse_bounded_i64(&config, "COOLDOWN_MINUTES", 60, 0, 10080);
    let unused_cooldown_minutes =
        parse_bounded_i64(&config, "UNUSED_SCAN_COOLDOWN_MINUTES", 10080, 0, 100000);
    let auto_append = !config.get("AUTO_APPEND").is_some_and(|v| {
        RegexBuilder::new(r"^(false|0|no)$")
            .case_insensitive(true)
            .build()
            .is_ok_and(|re| re.is_match(v))
    });
    let min_secret_length = parse_bounded_i64(&config, "MIN_SECRET_LENGTH", 8, 4, 4096) as usize;

    let secret_overrides =
        get_key_override_list(config.get("SECRET_KEYS").map(String::as_str).unwrap_or(""));
    let mut public_overrides = get_key_override_list(
        config
            .get("PUBLIC_CONFIG_KEYS")
            .map(String::as_str)
            .unwrap_or(""),
    );
    public_overrides.extend(BUILTIN_PUBLIC_CONFIG_KEYS.iter().map(|s| (*s).to_owned()));

    let excluded =
        get_hook_excluded_dirs(&["vendors", "coverage", ".cache", "cache", "env", ".agents"]);
    let excluded_refs: Vec<&str> = excluded.iter().map(String::as_str).collect();
    let env_files = get_project_env_files(cwd_path, &excluded_refs);

    let secrets_path = cwd_path.join("secrets.md");
    let mut secrets_exists = secrets_path.is_file();

    if env_files.is_empty() && !secrets_exists && !(git_pre_push && !ref_update_lines.is_empty()) {
        return None;
    }

    let mut discovered: BTreeMap<String, DiscoveredEntry> = BTreeMap::new();
    let mut duplicate_entries: BTreeMap<String, DiscoveredEntry> = BTreeMap::new();
    for file in &env_files {
        let values = read_env_map(&file.full_name);
        let source_path = file.full_name.to_string_lossy().into_owned();
        for (key, value) in values {
            let classification =
                get_key_value_classification(&key, &value, &secret_overrides, &public_overrides);
            let entry = DiscoveredEntry {
                value,
                source: file.name.clone(),
                source_path: source_path.clone(),
                classification,
            };
            if let Some(prev) = discovered.insert(key.clone(), entry.clone())
                && prev.value != entry.value
                && prev.classification == Classification::Secret
            {
                duplicate_entries.insert(format!("{key} ({})", prev.source), prev);
            }
        }
    }

    let mut secrets_content = if secrets_exists {
        fs::read_to_string(&secrets_path).unwrap_or_default()
    } else {
        String::new()
    };

    let mut removed_public_keys = Vec::new();
    if secrets_exists {
        let (cleaned, removed) = remove_stale_public_config_entries_map(
            &secrets_content,
            &discovered,
            &secret_overrides,
            &public_overrides,
        );
        if !removed.is_empty() && write_secrets_atomic(&secrets_path, cleaned.as_bytes()).is_ok() {
            secrets_content = cleaned;
            removed_public_keys = removed;
        }
    }

    let mut added = Vec::new();
    let mut missing_undocumented = Vec::new();
    let mut needs_classification = Vec::new();
    for (key, entry) in &discovered {
        match entry.classification {
            Classification::PublicConfig => continue,
            Classification::Unknown => {
                if !test_key_documented(key, &secrets_content) {
                    needs_classification.push(key.clone());
                }
            }
            Classification::Secret => {
                if test_key_documented(key, &secrets_content) {
                    continue;
                }
                if auto_append {
                    added.push(key.clone());
                } else {
                    missing_undocumented.push(key.clone());
                }
            }
        }
    }

    let mut critical = Vec::new();
    let in_git_repo = run_git(cwd_path, &["rev-parse", "--is-inside-work-tree"])
        .is_some_and(|(c, out)| c == 0 && String::from_utf8_lossy(&out).trim() == "true");

    if !added.is_empty() && in_git_repo {
        let ignored = run_git(cwd_path, &["check-ignore", "-q", "--", "secrets.md"])
            .is_some_and(|(c, _)| c == 0);
        if !ignored {
            critical.push(format!(
                "Registry unignored; no write of {} values; ignore registry/retry.",
                added.len()
            ));
            missing_undocumented.append(&mut added);
        }
    }

    if !added.is_empty() {
        if !secrets_exists {
            secrets_content =
                "# Secrets\n\nLocal-only secret registry; keep git-ignored, never commit/share.\n"
                    .to_owned();
        }
        let today = Utc::now().format("%Y-%m-%d").to_string();
        let mut entry_lines = Vec::new();
        for key in &added {
            if let Some(entry) = discovered.get(key) {
                entry_lines.push(String::new());
                entry_lines.push(format!("## {key}"));
                entry_lines.push("- Purpose: TODO".to_owned());
                entry_lines.push(format!(
                    "- Used by: (from {}; review other consumers)",
                    entry.source
                ));
                entry_lines.push(format!("- Source: {}", entry.source_path));
                entry_lines.push(format!("- Created: {today} (Secrets-Check)"));
                entry_lines.push(format!("- Value: {}", entry.value));
            }
        }
        let new_content = format!(
            "{}\n{}\n",
            secrets_content.trim_end(),
            entry_lines.join("\n")
        );
        if write_secrets_atomic(&secrets_path, new_content.as_bytes()).is_ok() {
            secrets_exists = true;
            secrets_content = new_content;
        } else {
            missing_undocumented.append(&mut added);
        }
    }

    let placeholders: Vec<String> = discovered
        .iter()
        .filter(|(_, e)| {
            e.classification == Classification::Secret && test_placeholder_value(&e.value)
        })
        .map(|(k, _)| k.clone())
        .collect();

    let state_dir = hookmaker_state_dir();
    let cwd_hash = short_hash(&dotnet_to_lower_invariant(&cwd));

    if in_git_repo {
        let scan_discovered;
        let discovered_ref = if duplicate_entries.is_empty() {
            &discovered
        } else {
            let mut merged = discovered.clone();
            merged.extend(duplicate_entries);
            scan_discovered = merged;
            &scan_discovered
        };
        scan_git_repository(
            &GitScanContext {
                cwd_path,
                state_dir: state_dir.as_deref(),
                secrets_exists,
                env_files: &env_files,
                discovered: discovered_ref,
                min_secret_length,
                git_pre_push,
                ref_update_lines,
            },
            &mut critical,
        );
    }

    let unused = if !git_pre_push && in_git_repo && secrets_exists {
        scan_unused_secrets(
            cwd_path,
            &cwd_hash,
            state_dir.as_deref(),
            &secrets_content,
            &env_files,
            unused_cooldown_minutes,
        )
    } else {
        Vec::new()
    };

    if critical.is_empty()
        && added.is_empty()
        && missing_undocumented.is_empty()
        && placeholders.is_empty()
        && unused.is_empty()
        && needs_classification.is_empty()
        && removed_public_keys.is_empty()
    {
        return None;
    }
    if git_pre_push && critical.is_empty() {
        return None;
    }

    let fp_source = format!(
        "{}|{}|{}|{}|{}|{}",
        added.join(","),
        missing_undocumented.join(","),
        placeholders.join(","),
        unused.join(","),
        needs_classification.join(","),
        removed_public_keys.join(",")
    );
    let fingerprint = short_hash(&fp_source);
    if critical.is_empty()
        && !git_pre_push
        && let Some(ref dir) = state_dir
    {
        let state_path = dir.join(format!("Secrets-Check-{cwd_hash}.txt"));
        if let Ok(raw) = fs::read_to_string(&state_path) {
            let mut lines = raw.lines();
            if let (Some(fp_line), Some(ts_line)) = (lines.next(), lines.next())
                && fp_line.trim() == fingerprint
                && let Ok(last) = Utc::parse_from_rfc3339(ts_line.trim())
                && (Utc::now() - last).as_mins() < cooldown_minutes
            {
                return None;
            }
        }
    }
    if !git_pre_push && let Some(ref dir) = state_dir {
        let _ = fs::create_dir_all(dir);
        let _ = fs::write(
            dir.join(format!("Secrets-Check-{cwd_hash}.txt")),
            format!("{fingerprint}\n{}\n", Utc::now().to_rfc3339()).as_bytes(),
        );
    }

    let mut lines = vec![format!("SECRETS CHECK ({cwd}):")];
    if !critical.is_empty() {
        lines.push("CRITICAL:".to_owned());
        for item in &critical {
            lines.push(format!("- {item}"));
        }
    }
    if !added.is_empty() {
        lines.push(format!(
            "Added {} registry keys (fill Purpose/Used by): {}",
            added.len(),
            added.join(", ")
        ));
    }
    if !missing_undocumented.is_empty() {
        lines.push(format!(
            ".env missing registry (AUTO_APPEND off): {}",
            missing_undocumented.join(", ")
        ));
    }
    if !placeholders.is_empty() {
        lines.push(format!("Placeholder: {}", placeholders.join(", ")));
    }
    if !unused.is_empty() {
        lines.push(format!(
            "Registry-only, user decision: {}",
            unused.join(", ")
        ));
    }
    if !needs_classification.is_empty() {
        let cfg_disp = config_path
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|| format!("hooks/{HOOK_NAME}/.env"));
        lines.push(format!(
            "UNKNOWN: {}. Set SECRET_KEYS/PUBLIC_CONFIG_KEYS in hook .env: {}, not project .env.",
            needs_classification.join(", "),
            cfg_disp
        ));
    }
    if !removed_public_keys.is_empty() {
        lines.push(format!(
            "Removed {} public registry entry/ies: {}.",
            removed_public_keys.len(),
            removed_public_keys.join(", ")
        ));
    }
    lines.push("No value output/Git; rotate leaks.".to_owned());

    let mut id_parts: Vec<String> = critical.clone();
    id_parts.sort();
    for (k, e) in &discovered {
        id_parts.push(format!("{k}|{}", short_hash(&e.value)));
    }
    let safety_fp = short_hash(&id_parts.join("|"));
    Some((lines.join("\n"), !critical.is_empty(), safety_fp))
}

fn silent_out(event_name: &str, client: Option<ClientId>) -> HookOutput {
    let mut out = HookOutput::new(event_name, HookResultKind::Silent);
    if let Some(c) = client {
        out = out.with_client(c);
    }
    out
}

/// Executes `Secrets-Check` for the given `HookInput`.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let event_raw = input.event_name_str();
    let event_name = if event_raw.trim().is_empty() {
        "SessionStart"
    } else {
        event_raw
    };
    let val = input.to_value();
    let receipt = start_stop_gate_receipt(&val, HOOK_NAME);
    let is_stop = matches!(event_name, "Stop" | "SubagentStop");
    let finish = |out: HookOutput| -> HookOutput {
        complete_stop_gate_receipt(receipt.as_ref(), out.kind == HookResultKind::Block);
        out
    };

    if is_stop
        && test_stop_stand_down_ledger(&val, HOOK_NAME, input.stop_hook_active.unwrap_or(false))
    {
        return finish(silent_out(event_name, client));
    }
    let Some((message, is_blocking, safety_fp)) = evaluate_secrets(input.cwd_str(), false, &[])
    else {
        return finish(silent_out(event_name, client));
    };

    if is_stop && is_blocking {
        let is_cont = input.stop_hook_active.unwrap_or(false);
        let admit = if is_cont {
            invoke_stop_admission(&val, HOOK_NAME, true, &safety_fp)
        } else {
            register_stop_block_ledger(&val, HOOK_NAME, false, &safety_fp)
        };
        if !admit.admitted {
            return finish(silent_out(event_name, client));
        }
        let mut text = message;
        let clause = get_stop_finalization_clause(&val);
        if !clause.trim().is_empty() {
            text.push('\n');
            text.push_str(&clause);
        }
        text.push_str(&get_reply_language_line(Some(&val), "\n"));
        let mut out = HookOutput::new(event_name, HookResultKind::Block)
            .with_hook_name(HOOK_NAME)
            .with_condition("secret-exposure")
            .with_reason(text.clone())
            .with_message(text);
        if let Some(c) = client {
            out = out.with_client(c);
        }
        return finish(out);
    }

    let kind = if is_stop {
        HookResultKind::Advisory
    } else {
        HookResultKind::Context
    };
    let mut out = HookOutput::new(event_name, kind)
        .with_hook_name(HOOK_NAME)
        .with_message(message);
    if let Some(c) = client {
        out = out.with_client(c);
    }
    finish(out)
}
