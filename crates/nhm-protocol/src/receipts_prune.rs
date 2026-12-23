//! Hourly stale Stop-gate receipt pruning.

use super::{
    RECEIPT_LOCK_TIMEOUT_MS, RECEIPT_PRUNE_LIMIT, RECEIPT_STALE_DAYS, read_stop_gate_receipt,
};
use crate::delivery::write_utf8_no_bom;
use nhm_core::clock::Utc;
use nhm_core::json_io::acquire_file_lock;
use regex::Regex;
use std::fs;
use std::path::Path;

/// Deletes stale terminal receipts older than 3 days; stable lock files remain (`Remove-StaleStopGateReceipts`).
pub fn remove_stale_stop_gate_receipts(path: &Path) {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return;
    };
    let Ok(prefix_re) = Regex::new(r"^(GateReceipt-v2-(?:v2-)?[a-f0-9]+)-") else {
        return;
    };
    let Some(caps) = prefix_re.captures(file_name) else {
        return;
    };
    let prefix = format!("{}-", &caps[1]);
    let Some(parent) = path.parent() else {
        return;
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return;
    };

    let cutoff = Utc::now() - nhm_core::clock::Duration::from_hours(24 * RECEIPT_STALE_DAYS);
    let mut old_json = Vec::new();

    for entry in entries.flatten() {
        let entry_path = entry.path();
        let Some(name) = entry_path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with(&prefix) {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&entry_path) else {
            continue;
        };
        if crate::scope::is_reparse_metadata(&meta) {
            continue;
        }
        let Ok(modified) = meta.modified() else {
            continue;
        };
        if !meta.is_file() || Utc::from(modified) >= cutoff {
            continue;
        }
        if name.ends_with(".json") && old_json.len() < RECEIPT_PRUNE_LIMIT {
            old_json.push(entry_path);
        }
    }

    for old in old_json {
        let Ok(_lock) = acquire_file_lock(&old, RECEIPT_LOCK_TIMEOUT_MS) else {
            continue;
        };
        if fs::symlink_metadata(&old)
            .ok()
            .filter(|m| !crate::scope::is_reparse_metadata(m) && m.is_file())
            .and_then(|meta| meta.modified().ok())
            .is_some_and(|modified| Utc::from(modified) < cutoff)
            && read_stop_gate_receipt(&old, None)
                .is_some_and(|s| s.running_count == 0 && s.at < cutoff)
        {
            let _ = fs::remove_file(&old);
        }
    }
}

/// Checks and stamps whether hourly receipt pruning is due for this project (`Test-ReceiptPruneDue`).
pub fn test_receipt_prune_due(path: &Path) -> bool {
    let Some(file_name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let Ok(re) = Regex::new(r"^GateReceipt-v2-((?:v2-)?[a-f0-9]+)-") else {
        return false;
    };
    let Some(caps) = re.captures(file_name) else {
        return false;
    };
    let Some(parent) = path.parent() else {
        return false;
    };
    let stamp = parent.join(format!("GateReceiptPrune-{}.stamp", &caps[1]));
    if let Ok(meta) = fs::metadata(&stamp)
        && meta.is_file()
        && let Ok(modified) = meta.modified()
        && Utc::from(modified) > Utc::now() - nhm_core::clock::Duration::from_hours(1)
    {
        return false;
    }
    write_utf8_no_bom(&stamp, "").is_ok()
}
