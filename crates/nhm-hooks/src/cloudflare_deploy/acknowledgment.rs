//! Port of `hooks/Cloudflare-Deploy/_acknowledgment.ps1`.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::Command;

use chrono::{DateTime, Duration, Utc};
use nhm_core::hash::sha256_hex;
use nhm_core::paths::normalize_path;
use nhm_core::repo_trust::{
    get_repository_approval_identity, get_repository_identity_hash, get_repository_physical_root,
};
use nhm_protocol::scope::is_reparse_or_symlink;
use serde_json::{Value, json};

const ALLOWED_DOC_KEYS: &[&str] = &[
    "schema",
    "projectRoot",
    "client",
    "commit",
    "result",
    "reason",
    "environment",
    "service",
    "version",
    "postcheck",
    "verifiedUtc",
];

const ACK_FIELDS: &[&str] = &[
    "schema",
    "projectRoot",
    "client",
    "commit",
    "configHash",
    "result",
    "evidencePath",
    "evidenceHash",
];

pub struct EvidenceFile {
    pub document: Value,
    pub hash: String,
    pub path: String,
}

pub fn get_deployment_configuration_path(root: &Path) -> Option<PathBuf> {
    for name in ["wrangler.toml", "wrangler.jsonc", "wrangler.json"] {
        let candidate = root.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

pub fn read_deployment_evidence(path: &Path) -> Result<EvidenceFile, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if meta.is_dir() || meta.len() > 65_536 {
        return Err("Evidence must be a regular file <=64 KiB.".to_owned());
    }
    let abs = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if abs.ancestors().any(is_reparse_or_symlink) {
        return Err("Evidence path contains a link.".to_owned());
    }
    let mut file = File::open(&abs).map_err(|e| e.to_string())?;
    let mut bytes = Vec::with_capacity(65_536.min(meta.len() as usize));
    (&mut file)
        .take(65_537)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 65_536 {
        return Err("Evidence exceeds 64 KiB.".to_owned());
    }
    let raw_text = std::str::from_utf8(&bytes).map_err(|e| e.to_string())?;
    let trimmed = raw_text.strip_prefix('\u{feff}').unwrap_or(raw_text);
    let doc: Value = serde_json::from_str(trimmed).map_err(|e| e.to_string())?;
    Ok(EvidenceFile {
        document: doc,
        hash: sha256_hex(&bytes),
        path: normalize_path(&abs.to_string_lossy()),
    })
}

pub fn read_deployment_evidence_config(path: &Path) -> Result<String, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    if meta.is_dir() || meta.len() > 1_048_576 {
        return Err("Deployment configuration unavailable or oversized.".to_owned());
    }
    let abs = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if abs.ancestors().any(is_reparse_or_symlink) {
        return Err("Deployment configuration path contains a link.".to_owned());
    }
    let mut file = File::open(&abs).map_err(|e| e.to_string())?;
    let mut bytes = Vec::with_capacity(1_048_576.min(meta.len() as usize));
    (&mut file)
        .take(1_048_577)
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    if bytes.len() > 1_048_576 {
        return Err("Deployment configuration exceeds 1 MiB.".to_owned());
    }
    Ok(sha256_hex(&bytes))
}

pub fn is_full_commit_sha(commit: &str) -> bool {
    matches!(commit.len(), 40 | 64)
        && commit
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn get_deployment_ack_path(
    root: &str,
    client: &str,
    commit: &str,
    state_dir: &Path,
) -> Result<PathBuf, String> {
    if !matches!(client, "claude" | "codex") || !is_full_commit_sha(commit) {
        return Err("Exact client and full commit SHA required.".to_owned());
    }
    let norm = normalize_path(root).to_lowercase();
    let key = get_repository_identity_hash(&norm);
    Ok(state_dir.join(format!("CloudflareDeploy-ack-{key}-{client}-{commit}.json")))
}

pub fn get_deployment_cooldown_path(
    root: &str,
    client: &str,
    commit: &str,
    config_path: &Path,
    state_dir: &Path,
) -> Result<PathBuf, String> {
    let ack_path = get_deployment_ack_path(root, client, commit, state_dir)?;
    let stem = ack_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or_default()
        .replace("CloudflareDeploy-ack-", "CloudflareDeploy-cooldown-");
    let config_hash = read_deployment_evidence_config(config_path)?;
    Ok(state_dir.join(format!("{stem}-{config_hash}.txt")))
}

pub fn test_deployment_evidence_document(
    document: &Value,
    root: &str,
    client: &str,
    commit: &str,
) -> bool {
    let Some(doc) = document.as_object() else {
        return false;
    };
    if doc.get("schema").and_then(Value::as_i64) != Some(1) {
        return false;
    }
    if doc.get("client").and_then(Value::as_str) != Some(client) {
        return false;
    }
    if doc.get("commit").and_then(Value::as_str) != Some(commit) {
        return false;
    }
    let Some(doc_root) = doc.get("projectRoot").and_then(Value::as_str) else {
        return false;
    };
    if !normalize_path(doc_root).eq_ignore_ascii_case(&normalize_path(root)) {
        return false;
    }
    let Some(result_str) = doc.get("result").and_then(Value::as_str) else {
        return false;
    };
    if !matches!(result_str, "deployed" | "no-ship") {
        return false;
    }
    if doc
        .get("reason")
        .and_then(Value::as_str)
        .is_none_or(|s| s.trim().is_empty())
    {
        return false;
    }
    for (k, v) in doc {
        if !ALLOWED_DOC_KEYS.contains(&k.as_str()) {
            return false;
        }
        if k == "schema" {
            continue;
        }
        let Some(s) = v.as_str() else {
            return false;
        };
        if s.len() > 2048 {
            return false;
        }
    }
    if result_str == "deployed" {
        for field in ["environment", "service", "version", "postcheck"] {
            if doc
                .get(field)
                .and_then(Value::as_str)
                .is_none_or(|s| s.trim().is_empty())
            {
                return false;
            }
        }
        let Some(raw_time) = doc.get("verifiedUtc").and_then(Value::as_str) else {
            return false;
        };
        if !has_tz_suffix(raw_time) {
            return false;
        }
        let Ok(parsed) = DateTime::parse_from_rfc3339(raw_time)
            .or_else(|_| DateTime::parse_from_str(raw_time, "%Y-%m-%dT%H:%M:%S%.f%z"))
            .or_else(|_| DateTime::parse_from_str(raw_time, "%Y-%m-%d %H:%M:%S%z"))
        else {
            return false;
        };
        if parsed.with_timezone(&Utc) > Utc::now() + Duration::seconds(2) {
            return false;
        }
    }
    true
}

fn has_tz_suffix(s: &str) -> bool {
    if s.ends_with('Z') || s.ends_with('z') {
        return true;
    }
    let bytes = s.as_bytes();
    if bytes.len() >= 6
        && matches!(bytes[bytes.len() - 6], b'+' | b'-')
        && bytes[bytes.len() - 3] == b':'
    {
        return bytes[bytes.len() - 5..bytes.len() - 3]
            .iter()
            .all(u8::is_ascii_digit)
            && bytes[bytes.len() - 2..].iter().all(u8::is_ascii_digit);
    }
    bytes.len() >= 5
        && matches!(bytes[bytes.len() - 5], b'+' | b'-')
        && bytes[bytes.len() - 4..].iter().all(u8::is_ascii_digit)
}

pub fn test_deployment_acknowledgment(
    root: &str,
    client: &str,
    commit: &str,
    config_path: &Path,
    state_dir: &Path,
) -> bool {
    let Ok(ack_path) = get_deployment_ack_path(root, client, commit, state_dir) else {
        return false;
    };
    let Ok(ack_read) = read_deployment_evidence(&ack_path) else {
        return false;
    };
    let Some(record) = ack_read.document.as_object() else {
        return false;
    };
    if record.len() != ACK_FIELDS.len() || !ACK_FIELDS.iter().all(|k| record.contains_key(*k)) {
        return false;
    }
    if record.get("schema").and_then(Value::as_i64) != Some(1)
        || record.get("client").and_then(Value::as_str) != Some(client)
        || record.get("commit").and_then(Value::as_str) != Some(commit)
    {
        return false;
    }
    let Some(rec_root) = record.get("projectRoot").and_then(Value::as_str) else {
        return false;
    };
    if !normalize_path(rec_root).eq_ignore_ascii_case(&normalize_path(root)) {
        return false;
    }
    let Ok(cfg_hash) = read_deployment_evidence_config(config_path) else {
        return false;
    };
    if record.get("configHash").and_then(Value::as_str) != Some(cfg_hash.as_str()) {
        return false;
    }
    let Some(ev_path) = record.get("evidencePath").and_then(Value::as_str) else {
        return false;
    };
    let Ok(ev_read) = read_deployment_evidence(Path::new(ev_path)) else {
        return false;
    };
    record.get("evidenceHash").and_then(Value::as_str) == Some(ev_read.hash.as_str())
        && record.get("result").and_then(Value::as_str)
            == ev_read.document.get("result").and_then(Value::as_str)
        && test_deployment_evidence_document(&ev_read.document, root, client, commit)
}

/// CLI entrypoint for `-Acknowledge` mode (`CloudflareDeploymentAck`).
pub fn invoke_deployment_acknowledgment(
    root: &str,
    client: &str,
    commit: &str,
    evidence_path: &Path,
    review_confirmed: bool,
) -> i32 {
    let mut log_file = open_ack_log();
    if let Some(ref mut f) = log_file {
        let _ = writeln!(
            f,
            "[{} UTC] [INFO] [ACK] Review requested; no provider action.",
            Utc::now().format("%Y-%m-%d %H:%M:%S")
        );
    }
    let result = (|| -> Result<(), String> {
        if !review_confirmed {
            return Err("Independent evidence review required.".to_owned());
        }
        let phys_root = get_repository_physical_root(root)?;
        let identity = get_repository_approval_identity(&phys_root)?;
        let expected_fp = get_repository_identity_hash(&format!("{commit}|"))[..10].to_owned();
        let revalidate = || -> Result<(), String> {
            let fresh_id = get_repository_approval_identity(&phys_root)?;
            if !fresh_id.root.eq_ignore_ascii_case(&phys_root) || fresh_id.owner != identity.owner {
                return Err("Exact clean current repository/SHA required.".to_owned());
            }
            let head_out = Command::new("git")
                .args(["-C", &phys_root, "rev-parse", "HEAD"])
                .output()
                .map_err(|e| e.to_string())?;
            if !head_out.status.success()
                || String::from_utf8_lossy(&head_out.stdout).trim() != commit
            {
                return Err("Exact current SHA required.".to_owned());
            }
            let status_out = Command::new("git")
                .args(["-C", &phys_root, "status", "--porcelain"])
                .output()
                .map_err(|e| e.to_string())?;
            if !status_out.status.success()
                || !String::from_utf8_lossy(&status_out.stdout)
                    .trim()
                    .is_empty()
            {
                let _ = &expected_fp;
                return Err("Exact clean current repository/SHA required.".to_owned());
            }
            Ok(())
        };
        revalidate()?;
        let config_path = get_deployment_configuration_path(Path::new(&phys_root))
            .ok_or_else(|| "Deployment configuration missing.".to_owned())?;
        let state_dir = crate::common::hookmaker_state_dir()
            .ok_or_else(|| "State directory unavailable.".to_owned())?;
        fs::create_dir_all(&state_dir).map_err(|e| e.to_string())?;
        let evidence = read_deployment_evidence(evidence_path)?;
        if !test_deployment_evidence_document(&evidence.document, &phys_root, client, commit) {
            return Err("Evidence: project/client/SHA/postcheck mismatch.".to_owned());
        }
        let cfg_hash = read_deployment_evidence_config(&config_path)?;
        let destination = get_deployment_ack_path(&phys_root, client, commit, &state_dir)?;
        let record = json!({
            "schema": 1,
            "projectRoot": normalize_path(&phys_root),
            "client": client,
            "commit": commit,
            "configHash": cfg_hash,
            "result": evidence.document.get("result").and_then(Value::as_str).unwrap_or(""),
            "evidencePath": evidence.path,
            "evidenceHash": evidence.hash,
        });
        let compact = serde_json::to_string(&record).map_err(|e| e.to_string())?;
        revalidate()?;
        if read_deployment_evidence(evidence_path)?.hash != evidence.hash
            || read_deployment_evidence_config(&config_path)? != cfg_hash
        {
            return Err("Evidence changed; nothing recorded.".to_owned());
        }
        if destination.exists() {
            let prior = read_deployment_evidence(&destination)?;
            let prior_compact =
                serde_json::to_string(&prior.document).map_err(|e| e.to_string())?;
            if prior_compact != compact {
                return Err("Different acknowledgment exists; original retained.".to_owned());
            }
            return Ok(());
        }
        let tmp = state_dir.join(format!(
            "{}.{}.tmp",
            destination
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("ack"),
            Utc::now().timestamp_nanos_opt().unwrap_or(0)
        ));
        {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
                .map_err(|e| e.to_string())?;
            file.write_all(compact.as_bytes())
                .map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?;
        }
        revalidate()?;
        if read_deployment_evidence(evidence_path)?.hash != evidence.hash
            || read_deployment_evidence_config(&config_path)? != cfg_hash
        {
            let _ = fs::remove_file(&tmp);
            return Err("Evidence changed before publication.".to_owned());
        }
        fs::rename(&tmp, &destination).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            e.to_string()
        })?;
        Ok(())
    })();

    match result {
        Ok(()) => {
            if let Some(ref mut f) = log_file {
                let _ = writeln!(
                    f,
                    "[{} UTC] [INFO] [ACK] Reviewed decision recorded; exit=0; no provider or CI verification.",
                    Utc::now().format("%Y-%m-%d %H:%M:%S")
                );
            }
            println!(
                "Deployment decision acknowledged; no deploy, provider check or CI performed."
            );
            0
        }
        Err(_) => {
            if let Some(ref mut f) = log_file {
                let _ = writeln!(
                    f,
                    "[{} UTC] [ERROR] [ACK] Validation/publication refused; originals retained; exit=1.",
                    Utc::now().format("%Y-%m-%d %H:%M:%S")
                );
            }
            eprintln!(
                "Acknowledgment refused: verify clean SHA/client, reviewed evidence. Originals kept."
            );
            1
        }
    }
}

fn open_ack_log() -> Option<File> {
    let state = crate::common::hookmaker_state_dir()?;
    let log_dir = state.join("logs");
    fs::create_dir_all(&log_dir).ok()?;
    let stamp = Utc::now().format("%Y-%m-%d_%H-%M-%S");
    let nanos = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let path = log_dir.join(format!("CloudflareDeploymentAck_{stamp}_UTC_{nanos}.log"));
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .ok()
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/cf_acknowledgment.rs"]
mod coverage_cf_acknowledgment;
