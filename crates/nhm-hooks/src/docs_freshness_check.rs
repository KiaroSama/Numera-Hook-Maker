//! Port of `hooks/Docs-Freshness-Check/` (`Docs-Freshness-Check.ps1` + `_skillmanifests.ps1`).
//!
//! Pure-Rust task-delta doc-freshness review gate, PreToolUse `git push` /
//! skill-manifest parity gate, and `-Acknowledge` validator.

mod analysis;
pub mod git_ro;
pub mod manifests;
mod pack_inflate;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use nhm_core::clock::Utc;
use nhm_core::git_meta::get_repo_state_fingerprint;
use nhm_core::hash::short_hash;
use nhm_core::paths::{find_git_project_root, is_path_inside, normalize_path};
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use regex::Regex;
use serde_json::{Value, json};
use uuid::Uuid;

fn stream_hash_file(path: &Path, max_bytes: u64) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let meta = fs::symlink_metadata(path).ok()?;
    if nhm_protocol::scope::is_reparse_or_symlink(path) || !meta.is_file() || meta.len() > max_bytes
    {
        return None;
    }
    let mut file = fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0u8; 8192];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if total > max_bytes {
                    return None;
                }
                hasher.update(&buf[..n]);
            }
            Err(_) => return None,
        }
    }
    Some(hex::encode_upper(hasher.finalize()))
}

use crate::common::{
    GateReceiptGuard, StopTarget, hookmaker_state_dir, message_output, read_hook_env_for,
    silent_output, stop_block_output, test_stop_stand_down,
};
use analysis::{
    HookSettings, file_extension_lower, get_ci_green_head, get_git_publish_commands,
    get_impact_fingerprint, get_real_impact_files, get_review_request_lines, list_tracked_files,
};
use git_ro::{
    diff_commit_vs_worktree, diff_merge_base_to_head, list_index_entries, resolve_git_dirs,
    rev_parse_head, rev_parse_upstream,
};
pub use manifests::{
    get_bool_config, get_int_config, get_skill_manifest_details, test_git_tag_creation,
};

static RE_DRIVE_PREFIX: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"^[A-Za-z]:").ok());

/// Port of `-Acknowledge` CLI flow (`hooks/Docs-Freshness-Check/Docs-Freshness-Check.ps1:107`).
pub fn acknowledge(
    project_root: &str,
    impact_fingerprint: &str,
    result: &str,
    files_csv: &str,
    reason: &str,
) -> Result<String, String> {
    if project_root.trim().is_empty() || !Path::new(project_root).is_dir() {
        return Err("-ProjectRoot existing directory required.".to_owned());
    }
    let root_full = normalize_path(project_root);
    if impact_fingerprint.trim().is_empty() {
        return Err("-ImpactFingerprint required.".to_owned());
    }
    if result != "Updated" && result != "NoUpdate" {
        return Err("-Result Updated|NoUpdate required.".to_owned());
    }
    let reason_trim = reason.trim();
    let generic = [
        "none",
        "not needed",
        "n/a",
        "na",
        "done",
        "ok",
        "fine",
        "nothing",
        "no reason",
        "update",
        "updated",
        "no update",
        "skip",
        "skipped",
    ];
    if reason_trim.is_empty() || generic.contains(&reason_trim.to_ascii_lowercase().as_str()) {
        return Err("Concrete -Reason required.".to_owned());
    }
    let config = read_hook_env_for("Docs-Freshness-Check");
    let settings = HookSettings::from_env(&config);

    let file_list: Vec<String> = files_csv
        .split(',')
        .map(|s| s.trim().replace('\\', "/"))
        .filter(|s| !s.is_empty())
        .collect();
    if result == "Updated" && file_list.is_empty() {
        return Err("Updated requires -Files.".to_owned());
    }

    let dirs = resolve_git_dirs(Path::new(&root_full));
    let tracked_set: HashSet<String> = dirs
        .as_ref()
        .map(|d| list_index_entries(d).into_iter().map(|e| e.path).collect())
        .unwrap_or_default();

    let mut invalid = Vec::new();
    for f in &file_list {
        if Path::new(f).is_absolute()
            || f.contains("..")
            || f.starts_with("//")
            || RE_DRIVE_PREFIX.as_ref().is_some_and(|re| re.is_match(f))
        {
            invalid.push(f.clone());
            continue;
        }
        let ext = file_extension_lower(f);
        if !settings.doc_extensions.contains(&ext) || settings.is_hard_excluded(f) {
            invalid.push(f.clone());
            continue;
        }
        let full = normalize_path(&Path::new(&root_full).join(f).to_string_lossy());
        if !is_path_inside(&full, &root_full)
            || !Path::new(&full).is_file()
            || !tracked_set.contains(f)
        {
            invalid.push(f.clone());
        }
    }
    if !invalid.is_empty() {
        return Err(format!(
            "Rejected noncanonical/untracked/outside doc: {}",
            invalid.join(", ")
        ));
    }

    let sdir = hookmaker_state_dir().ok_or_else(|| "state directory unavailable".to_owned())?;
    let ack_path = sdir.join(format!(
        "DocsFreshnessCheck-ack-{}.json",
        short_hash(&root_full.to_lowercase())
    ));
    let record = json!({
        "impactFingerprint": impact_fingerprint,
        "result": result,
        "files": file_list,
        "reason": reason_trim,
        "timestampUtc": Utc::now().utc_nanos(),
    });
    write_json_atomic(&ack_path, &record)?;
    Ok("Docs review acknowledged.".to_owned())
}

/// Evaluates `Docs-Freshness-Check` for the supplied hook payload.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let cwd = input.cwd_str();
    let event_raw = input.event_name_str().trim();
    let event_name = if event_raw.is_empty() {
        "SessionStart"
    } else {
        event_raw
    };
    if cwd.trim().is_empty() || !Path::new(cwd).is_dir() {
        return silent_output(event_name, client);
    }
    if !matches!(event_name, "SessionStart" | "Stop" | "PreToolUse") {
        return silent_output(event_name, client);
    }
    let receipt = GateReceiptGuard::start(input, "Docs-Freshness-Check");
    let out = execute_inner(input, event_name, cwd, client);
    receipt.finish(out)
}

fn execute_inner(
    input: &HookInput,
    event_name: &str,
    cwd: &str,
    client: Option<ClientId>,
) -> HookOutput {
    let config = read_hook_env_for("Docs-Freshness-Check");
    let settings = HookSettings::from_env(&config);
    let mut root_full = normalize_path(cwd);
    let session_id = input.session_id_str();

    let mut repo_root_for_manifest = String::new();
    if event_name == "PreToolUse" {
        let mut push_dir = String::new();
        let mut checked_roots = HashSet::new();
        for publish in get_git_publish_commands(input, &root_full) {
            if !Path::new(&publish.directory).is_dir() {
                continue;
            }
            let repo = normalize_path(&find_git_project_root(&publish.directory));
            if resolve_git_dirs(Path::new(&repo)).is_none() {
                continue;
            }
            if checked_roots.insert(repo.clone())
                && let Some(details) = get_skill_manifest_details(Path::new(&repo))
                && !details.is_empty()
            {
                let reason = format!(
                    "Skill manifests: {}. Run claude plugin validate . Revayat-Comic-Skill failed to install because .claude-plugin/marketplace.json was missing.",
                    details.join("; ")
                );
                return deny_or_downgrade(
                    event_name,
                    reason,
                    "skill-manifest-parity",
                    &config,
                    client,
                );
            }
            if push_dir.is_empty() && publish.kind == "push" {
                push_dir = normalize_path(&publish.directory);
            }
        }
        if push_dir.is_empty() {
            return silent_output(event_name, client);
        }
        root_full = push_dir;
    } else {
        repo_root_for_manifest = normalize_path(&find_git_project_root(&root_full));
        if resolve_git_dirs(Path::new(&repo_root_for_manifest)).is_none() {
            return silent_output(event_name, client);
        }
    }

    let git_root_path = PathBuf::from(find_git_project_root(&root_full));
    let Some(dirs) = resolve_git_dirs(&git_root_path) else {
        return silent_output(event_name, client);
    };
    let Some(sdir) = hookmaker_state_dir() else {
        return silent_output(event_name, client);
    };
    let project_key = short_hash(&root_full.to_lowercase());
    let baseline_path = sdir.join(format!("DocsFreshnessCheck-baseline-{project_key}.json"));
    let ack_path = sdir.join(format!("DocsFreshnessCheck-ack-{project_key}.json"));

    if event_name == "SessionStart" {
        let head_sha = rev_parse_head(&dirs).unwrap_or_default();
        let mut doc_hashes = serde_json::Map::new();
        for rel in list_tracked_files(&dirs)
            .into_iter()
            .filter(|r| {
                settings.doc_extensions.contains(&file_extension_lower(r))
                    && !settings.is_hard_excluded(r)
            })
            .take(settings.max_doc_files)
        {
            let full = dirs
                .repo_root
                .join(rel.replace('/', std::path::MAIN_SEPARATOR_STR));
            if let Some(hash) = stream_hash_file(&full, 16 * 1024 * 1024) {
                doc_hashes.insert(rel, Value::String(hash));
            }
        }
        let baseline = json!({
            "sessionId": session_id,
            "startingHeadSha": head_sha,
            "repoFingerprint": get_repo_state_fingerprint(&root_full),
            "docHashes": doc_hashes,
            "timestampUtc": Utc::now().utc_nanos(),
        });
        let _ = write_json_atomic(&baseline_path, &baseline);
        return silent_output(event_name, client);
    }

    let mut manifest_reminder = String::new();
    if event_name == "Stop" {
        if test_stop_stand_down(input, "Docs-Freshness-Check") {
            return silent_output(event_name, client);
        }
        if let Some(details) = get_skill_manifest_details(Path::new(&repo_root_for_manifest))
            && !details.is_empty()
        {
            manifest_reminder = format!(
                "Skill manifests: {}. Run claude plugin validate .",
                details.join("; ")
            );
        }
    }

    let baseline = read_json_file(&baseline_path);
    let baseline_avail = baseline.as_ref().is_some_and(|b| {
        !session_id.is_empty() && b.get("sessionId").and_then(Value::as_str) == Some(session_id)
    });
    let starting_head = if baseline_avail {
        baseline
            .as_ref()
            .and_then(|b| b.get("startingHeadSha").and_then(Value::as_str))
            .unwrap_or("")
            .to_owned()
    } else {
        String::new()
    };

    let head_oid = rev_parse_head(&dirs).unwrap_or_default();
    let diff_base = if baseline_avail && !starting_head.is_empty() {
        starting_head.clone()
    } else {
        head_oid.clone()
    };
    let changed = diff_commit_vs_worktree(&dirs, &diff_base, true).unwrap_or_default();
    let mut real_impact = get_real_impact_files(&dirs, &changed, &diff_base, None, &settings);

    if event_name == "PreToolUse"
        && let Some(upstream) = rev_parse_upstream(&dirs)
        && !head_oid.is_empty()
        && let Some((base, out_changed)) = diff_merge_base_to_head(&dirs, &upstream, &head_oid)
    {
        let outgoing =
            get_real_impact_files(&dirs, &out_changed, &base, Some(&head_oid), &settings);
        if outgoing.is_empty() {
            return silent_output(event_name, client);
        }
        let merged: BTreeSet<String> = real_impact.into_iter().chain(outgoing).collect();
        real_impact = merged.into_iter().collect();
    }

    if real_impact.is_empty() {
        return finish_with_manifest(event_name, manifest_reminder, client);
    }

    let impact_fp = get_impact_fingerprint(&dirs, &starting_head, &real_impact);
    if settings.require_ack
        && let Some(ack) = read_json_file(&ack_path)
        && ack.get("impactFingerprint").and_then(Value::as_str) == Some(impact_fp.as_str())
    {
        return finish_with_manifest(event_name, manifest_reminder, client);
    }

    let mut lines =
        get_review_request_lines(&dirs, &root_full, &real_impact, &impact_fp, &settings);
    if event_name == "PreToolUse" {
        let push_deny_path = sdir.join(format!("DocsFreshnessCheck-pushdeny-{project_key}.txt"));
        if fs::read_to_string(&push_deny_path)
            .ok()
            .as_deref()
            .map(str::trim)
            == Some(impact_fp.as_str())
        {
            return silent_output(event_name, client);
        }
        let _ = fs::create_dir_all(&sdir);
        let _ = fs::write(&push_deny_path, &impact_fp);
        lines.insert(
            1,
            "Push held once: review/update/commit docs before the single push/CI; acknowledge, retry push."
                .to_owned(),
        );
        return deny_or_downgrade(event_name, lines.join("\n"), "advisory", &config, client);
    }

    let green_head = get_ci_green_head(&dirs, &root_full, &[cwd, &root_full], &real_impact, &sdir);
    if !green_head.is_empty() {
        let sha7: String = green_head.chars().take(7).collect();
        lines.push(format!(
            "Tested parent SHA {sha7}; commit/push reviewed docs. New SHA UNTESTED: ONE manual final batch or exact blocker; no ancestor green."
        ));
    }
    if !manifest_reminder.is_empty() {
        lines.push(manifest_reminder);
    }
    stop_block_output(
        input,
        StopTarget {
            hook_name: "Docs-Freshness-Check",
            event_name,
            finding_fingerprint: &impact_fp,
            condition: "advisory",
        },
        lines.join("\n"),
        &config,
        client,
    )
}

fn finish_with_manifest(
    event_name: &str,
    manifest_reminder: String,
    client: Option<ClientId>,
) -> HookOutput {
    if !manifest_reminder.is_empty() && event_name == "Stop" {
        return message_output(
            "Stop",
            HookResultKind::Advisory,
            "Docs-Freshness-Check",
            manifest_reminder,
            client,
        );
    }
    silent_output(event_name, client)
}

fn deny_or_downgrade(
    event_name: &str,
    reason: String,
    condition: &str,
    config: &HashMap<String, String>,
    client: Option<ClientId>,
) -> HookOutput {
    if let Some(choice) = config.get("HOOK_ENFORCEMENT") {
        match choice.trim().to_ascii_lowercase().as_str() {
            "off" => return silent_output(event_name, client),
            "advisory" => {
                return message_output(
                    event_name,
                    HookResultKind::Advisory,
                    "Docs-Freshness-Check",
                    reason,
                    client,
                );
            }
            _ => {}
        }
    }
    let mut out = HookOutput::new(event_name, HookResultKind::Deny)
        .with_hook_name("Docs-Freshness-Check")
        .with_condition(condition)
        .with_reason(reason);
    if let Some(c) = client {
        out = out.with_client(c);
    }
    out
}

fn read_json_file(path: &Path) -> Option<Value> {
    let raw = fs::read_to_string(path).ok()?;
    let trimmed = raw.strip_prefix('\u{FEFF}').unwrap_or(&raw).trim();
    if trimmed.is_empty() {
        None
    } else {
        serde_json::from_str(trimmed).ok()
    }
}

fn write_json_atomic(path: &Path, val: &Value) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "invalid target path".to_owned())?;
    fs::create_dir_all(parent).map_err(|e| format!("mkdir failed: {e}"))?;
    let body = serde_json::to_string_pretty(val).map_err(|e| format!("json failed: {e}"))?;
    let mut tmp_os = path.as_os_str().to_os_string();
    tmp_os.push(format!(".{}.tmp", Uuid::new_v4().simple()));
    let tmp = PathBuf::from(tmp_os);
    fs::write(&tmp, body.as_bytes()).map_err(|e| format!("write failed: {e}"))?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("rename failed: {e}"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tag_creation_and_hard_exclusions() {
        assert!(test_git_tag_creation(&["v1.0.0".to_owned()]));
        assert!(!test_git_tag_creation(&[
            "-l".to_owned(),
            "v1.*".to_owned()
        ]));
        assert!(!test_git_tag_creation(&[]));
        let s = HookSettings::from_env(&HashMap::new());
        assert!(s.is_hard_excluded(".ai/memory.md"));
        assert!(s.is_hard_excluded("LICENSE.txt"));
        assert!(s.is_hard_excluded("tests/fixtures/out.md"));
        assert!(!s.is_hard_excluded("docs/guide.md"));
    }
}
