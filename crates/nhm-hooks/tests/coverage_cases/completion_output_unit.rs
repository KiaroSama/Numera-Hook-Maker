use std::collections::HashMap;
use std::fs;
use std::time::{Duration as StdDuration, SystemTime};

use nhm_core::clock::{Duration, Utc};
use nhm_core::git_meta::RepositoryStateEvidence;
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use serde_json::json;
use tempfile::tempdir;

use super::super::evidence::{RunEntry, StateEntry};
use super::super::ledger::CompletionLedger;
use super::{
    FindingMeta, OutputEnv, RunClass, check_duplicate_bin_binaries, classify_run, prune_in_memory,
    read_cfg_int, select_rep, silent_tail, test_run_negative_accounted, test_workflow_verdict_line,
    write_finding,
};

fn repo(root: &str, state: &str, fp: &str) -> RepositoryStateEvidence {
    RepositoryStateEvidence {
        binding_fingerprint: fp.into(),
        project_key: "proj".into(),
        repository_state_fingerprint: fp.into(),
        state: state.into(),
        diagnosis: String::new(),
        repository_root: root.into(),
        git_environment: Default::default(),
    }
}

#[test]
fn verdict_line_and_cfg_int_validation() {
    assert!(test_workflow_verdict_line("# **DEEP DEBUG: COMPLETE**"));
    assert!(test_workflow_verdict_line("## FINAL CLOSURE: BLOCKED"));
    assert!(!test_workflow_verdict_line("DEEP DEBUG: COMPLETE\u{200f}"));
    assert!(!test_workflow_verdict_line("Not a verdict"));

    let mut cfg = HashMap::new();
    let mut warnings = Vec::new();
    assert_eq!(
        read_cfg_int(&cfg, "K", 10, 1, 100, "1..100", &mut warnings),
        10
    );
    cfg.insert("K".into(), "42".into());
    assert_eq!(
        read_cfg_int(&cfg, "K", 10, 1, 100, "1..100", &mut warnings),
        42
    );
    cfg.insert("K".into(), "999".into());
    assert_eq!(
        read_cfg_int(&cfg, "K", 10, 1, 100, "1..100", &mut warnings),
        10
    );
    assert_eq!(warnings.len(), 1);
    cfg.insert("K".into(), "  ".into());
    assert_eq!(
        read_cfg_int(&cfg, "K", 10, 1, 100, "1..100", &mut warnings),
        10
    );
    assert_eq!(warnings.len(), 1);
}

#[test]
fn duplicate_bin_check_reports_once_and_ignores_missing_bin() {
    let dir = tempdir().unwrap();
    let state = tempdir().unwrap();
    assert!(check_duplicate_bin_binaries(state.path(), dir.path().to_str().unwrap()).is_none());

    let bin = dir.path().join("bin");
    let dist = dir.path().join("dist");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&dist).unwrap();
    let exe_name = if cfg!(windows) { "demo.exe" } else { "demo" };
    fs::write(bin.join(exe_name), b"one").unwrap();
    fs::write(dist.join(exe_name), b"two").unwrap();
    fs::write(dir.path().join(exe_name), b"three").unwrap();

    let first = check_duplicate_bin_binaries(state.path(), dir.path().to_str().unwrap()).unwrap();
    assert!(first[0].contains(&format!("dist/{exe_name}")));
    assert!(first[0].contains(exe_name));
    assert!(check_duplicate_bin_binaries(state.path(), dir.path().to_str().unwrap()).is_none());
}

#[test]
fn silent_tail_emits_timing_unknown_note_duplicate_bin_and_silent() {
    let dir = tempdir().unwrap();
    let state = tempdir().unwrap();
    let root = dir.path().to_str().unwrap();
    let mut ledger = CompletionLedger::load(state.path(), root, "proj", 12);
    let input = HookInput::from_value(json!({"session_id":"s1"})).unwrap();
    let cfg = HashMap::new();
    let env = OutputEnv {
        input: &input,
        event_name: "Stop",
        client: Some(ClientId::Claude),
        deep_debug_active: false,
        advisory_only: true,
        expired_now: &[],
        config: &cfg,
    };
    let mut warnings = Vec::new();

    let timing = silent_tail(
        &env,
        &mut ledger,
        &mut warnings,
        &["timing regression".into()],
        root,
        "s1",
        "proj",
    );
    assert_eq!(timing.kind, HookResultKind::Advisory);
    assert!(timing.message.contains("timing regression"));

    ledger
        .pending_notes
        .insert("k1".into(), json!({"reason":"legacy","baseline":0}));
    let unk = silent_tail(&env, &mut ledger, &mut warnings, &[], root, "s1", "proj");
    assert_eq!(unk.kind, HookResultKind::Advisory);
    assert!(unk.message.contains("legacy note"));

    let clean = silent_tail(&env, &mut ledger, &mut warnings, &[], root, "s1", "proj");
    assert_eq!(clean.kind, HookResultKind::Silent);

    let bin = dir.path().join("bin");
    let build = dir.path().join("build");
    fs::create_dir_all(&bin).unwrap();
    fs::create_dir_all(&build).unwrap();
    let name = if cfg!(windows) { "app.exe" } else { "app" };
    fs::write(bin.join(name), b"1").unwrap();
    fs::write(build.join(name), b"2").unwrap();
    let dup = silent_tail(&env, &mut ledger, &mut warnings, &[], root, "s1", "proj");
    assert_eq!(dup.kind, HookResultKind::Advisory);
    assert!(dup.message.contains("duplicate compiled binary"));
}

#[test]
fn write_finding_masks_completed_failure_and_blocks_only_with_live_safety_signal() {
    let dir = tempdir().unwrap();
    let input = HookInput::from_value(json!({
        "session_id":"s1",
        "cwd": dir.path().to_string_lossy()
    }))
    .unwrap();
    let cfg = HashMap::new();
    let env = OutputEnv {
        input: &input,
        event_name: "Stop",
        client: Some(ClientId::Claude),
        deep_debug_active: true,
        advisory_only: false,
        expired_now: &[],
        config: &cfg,
    };
    let long_line = format!("TEST COMPLETION CHECK: {}. trailing", "x".repeat(220));
    let failed = write_finding(
        &env,
        FindingMeta {
            blocking: true,
            completed_failure: true,
            active_pid: 0,
            config_warnings: &[],
            ledger_write_failed: "",
        },
        &[],
        &[long_line],
    );
    assert_eq!(failed.kind, HookResultKind::Advisory);
    assert!(failed.message.contains("DEEP DEBUG: BLOCKED"));

    let blocked = write_finding(
        &env,
        FindingMeta {
            blocking: true,
            completed_failure: false,
            active_pid: 4242,
            config_warnings: &[],
            ledger_write_failed: "",
        },
        &[],
        &["live owner".into()],
    );
    assert_eq!(blocked.kind, HookResultKind::Block);
}

#[test]
fn classify_historical_success_accounted_observations_and_pruning() {
    let dir = tempdir().unwrap();
    let root = dir.path().to_str().unwrap();
    let mut ledger = CompletionLedger::load(dir.path(), root, "proj", 12);
    let old = (Utc::now() - Duration::from_hours(240)).to_rfc3339();
    let old_start = (Utc::now() - Duration::from_hours(240) - Duration::from_secs(10)).to_rfc3339();
    let obs_old = (Utc::now() - Duration::from_hours(240) - Duration::from_secs(15)).to_rfc3339();
    let obs_new = (Utc::now() - Duration::from_hours(1)).to_rfc3339();
    let new_start = (Utc::now() - Duration::from_mins(55)).to_rfc3339();
    let new_end = (Utc::now() - Duration::from_mins(50)).to_rfc3339();

    let hist_entry = RunEntry {
        observed: Some(json!({
            "observedUtc": obs_old, "commandFingerprint":"c1",
            "projectFingerprint":"exact", "runId":"r-old"
        })),
        result_entry: Some(StateEntry {
            doc: json!({
                "overall":"ok", "exitCode":0, "terminated":false, "startedUtc": old_start, "endedUtc": old,
                "recordedUtc": old, "commandFingerprint":"c1", "projectFingerprint":"exact",
                "runId":"r-old", "leakedProcessIds":[]
            }),
            path: dir.path().join("r-old.json").to_string_lossy().into_owned(),
            mtime_utc: Some(Utc::now() - Duration::from_hours(240)),
        }),
        same_cmd_entry: None,
        has_observed: true,
        matches: true,
    };
    assert!(classify_run(&hist_entry, "clean", "proj", "exact", 30) == RunClass::HistoricalSuccess);

    let unknown_neg = RunEntry {
        observed: None,
        result_entry: Some(StateEntry {
            doc: json!({"overall":"weird","projectFingerprint":"proj"}),
            path: "".into(),
            mtime_utc: None,
        }),
        same_cmd_entry: None,
        has_observed: false,
        matches: false,
    };
    assert!(classify_run(&unknown_neg, "clean", "proj", "exact", 30) == RunClass::UnknownNegative);

    let unpaired = RunEntry {
        observed: Some(json!({
            "observedUtc": obs_old, "commandFingerprint":"c1",
            "projectFingerprint":"exact", "runId":"r-unp"
        })),
        result_entry: None,
        same_cmd_entry: None,
        has_observed: true,
        matches: false,
    };
    let clean_pair = RunEntry {
        observed: Some(json!({
            "observedUtc": obs_new, "commandFingerprint":"c1",
            "projectFingerprint":"exact", "runId":"r-new"
        })),
        result_entry: Some(StateEntry {
            doc: json!({
                "overall":"ok", "exitCode":0, "terminated":false, "startedUtc": new_start, "endedUtc": new_end,
                "recordedUtc": new_end, "commandFingerprint":"c1", "projectFingerprint":"exact",
                "runId":"r-new", "leakedProcessIds":[]
            }),
            path: dir.path().join("r-new.json").to_string_lossy().into_owned(),
            mtime_utc: Some(Utc::now()),
        }),
        same_cmd_entry: None,
        has_observed: true,
        matches: true,
    };
    let r = repo(root, "available", "exact");
    assert!(test_run_negative_accounted(
        &unpaired,
        &[
            RunEntry {
                observed: unpaired.observed.clone(),
                result_entry: None,
                same_cmd_entry: None,
                has_observed: true,
                matches: false,
            },
            clean_pair,
        ],
        &[],
        &ledger,
        &r
    ));

    let no_obs_run = RunEntry {
        observed: None,
        result_entry: None,
        same_cmd_entry: None,
        has_observed: false,
        matches: false,
    };
    assert!(!test_run_negative_accounted(
        &no_obs_run,
        &[],
        &[],
        &ledger,
        &r
    ));

    let clean_only = [(RunClass::Clean, &hist_entry)];
    assert!(select_rep(&clean_only, &[], &[], &ledger, &r).is_some());

    // prune_in_memory removes old clean/different-fp records and registers pending notes for superseded incidents.
    let old_mtime = SystemTime::now()
        .checked_sub(StdDuration::from_secs(60 * 60 * 24 * 10))
        .map(nhm_core::clock::Utc::from);
    let old_res_path = dir.path().join("TestRunGuard-result-proj-oldfail.json");
    let old_clean_path = dir.path().join("TestRunGuard-result-proj-oldok.json");
    let new_clean_path = dir.path().join("TestRunGuard-result-proj-newok.json");
    let old_fail_doc = json!({
        "runId":"oldfail","overall":"terminated","terminateReason":"timeout",
        "commandFingerprint":"c1","projectFingerprint":"exact",
        "recordedUtc": old, "endedUtc": old, "workingDirectory": root
    });
    fs::write(&old_res_path, old_fail_doc.to_string()).unwrap();
    fs::write(&old_clean_path, "{}").unwrap();
    fs::write(&new_clean_path, "{}").unwrap();

    let mut result_entries = vec![
        StateEntry {
            doc: old_fail_doc,
            path: old_res_path.to_string_lossy().into_owned(),
            mtime_utc: old_mtime,
        },
        StateEntry {
            doc: json!({"runId":"oldok","overall":"ok","exitCode":0,"terminated":false,"leakedProcessIds":[],"startedUtc":old_start,"endedUtc":old,"projectFingerprint":"other-fp","commandFingerprint":"c2","recordedUtc":old}),
            path: old_clean_path.to_string_lossy().into_owned(),
            mtime_utc: old_mtime,
        },
        StateEntry {
            doc: json!({"runId":"newok","overall":"ok","exitCode":0,"terminated":false,"leakedProcessIds":[],"startedUtc":new_start,"endedUtc":new_end,"projectFingerprint":"exact","commandFingerprint":"c1","recordedUtc":new_end}),
            path: new_clean_path.to_string_lossy().into_owned(),
            mtime_utc: Some(Utc::now()),
        },
    ];
    let mut observed_entries = vec![StateEntry {
        doc: json!({"runId":"oldok","projectFingerprint":"other-fp","commandFingerprint":"c2","observedUtc":obs_old}),
        path: "obs-other.json".into(),
        mtime_utc: old_mtime,
    }];
    prune_in_memory(
        &mut result_entries,
        &mut observed_entries,
        "exact",
        "proj",
        &mut ledger,
    );
    assert!(ledger.pending_notes.len() == 1);
    assert!(observed_entries.is_empty());
    assert!(
        result_entries
            .iter()
            .any(|e| e.path.ends_with("newok.json"))
    );
    assert!(
        !result_entries
            .iter()
            .any(|e| e.path.ends_with("oldok.json"))
    );
}

#[test]
fn controlled_negative_observation_requires_matching_pin_and_prune_keeps_originals() {
    use super::super::evidence::get_result_incident_key;
    use nhm_core::hash::sha256_hex;
    let dir = tempdir().unwrap();
    let root = dir.path().to_str().unwrap();
    let mut ledger = CompletionLedger::load(dir.path(), root, "proj", 12);
    let fingerprint = "current-tree";
    let now = Utc::now();
    let old = now - Duration::from_hours(72);
    let observed_at = (old - Duration::from_secs(1)).to_rfc3339();
    let result_start = old.to_rfc3339();
    let result_end = (old + Duration::from_secs(10)).to_rfc3339();
    let negative = json!({
        "runId":"negative","overall":"failed","exitCode":1,"terminated":false,
        "workingDirectory":root,"commandFingerprint":"cmd","projectFingerprint":fingerprint,
        "startedUtc":result_start,"endedUtc":result_end,"leakedProcessIds":[]
    });
    let neg_path = dir.path().join("TestRunGuard-result-proj-negative.json");
    fs::write(&neg_path, negative.to_string()).unwrap();
    let negative_entry = StateEntry {
        doc: negative.clone(),
        path: neg_path.to_string_lossy().into_owned(),
        mtime_utc: Some(old),
    };
    let obs = json!({"runId":"negative","runIdControlled":true,"commandFingerprint":"cmd","projectFingerprint":fingerprint,"observedUtc":observed_at});
    let unpaired = RunEntry {
        observed: Some(obs.clone()),
        result_entry: None,
        same_cmd_entry: Some(negative_entry.clone()),
        has_observed: true,
        matches: false,
    };
    let access = repo(root, "available", fingerprint);
    assert!(!test_run_negative_accounted(
        &unpaired,
        &[],
        &[],
        &ledger,
        &access
    ));
    let key = get_result_incident_key(&negative, &negative_entry.path);
    ledger.add_resolved_incident(&key);
    ledger.recovery_associations.insert(key, json!({"negativeReceipts":[{"runId":"negative","receiptSha256":sha256_hex(negative.to_string().as_bytes())}]}));
    assert!(test_run_negative_accounted(
        &unpaired,
        &[],
        &[],
        &ledger,
        &access
    ));
    let mut wrong = unpaired;
    wrong.observed.as_mut().unwrap()["runId"] = json!("other");
    assert!(!test_run_negative_accounted(
        &wrong,
        &[],
        &[],
        &ledger,
        &access
    ));

    let clean = json!({
        "runId":"clean","overall":"ok","exitCode":0,"terminated":false,
        "workingDirectory":root,"commandFingerprint":"other-cmd","projectFingerprint":fingerprint,
        "startedUtc":result_start,"endedUtc":result_end,"leakedProcessIds":[]
    });
    let clean_path = dir.path().join("TestRunGuard-result-proj-clean.json");
    fs::write(&clean_path, clean.to_string()).unwrap();
    let mut entries = vec![
        negative_entry,
        StateEntry {
            doc: clean,
            path: clean_path.to_string_lossy().into_owned(),
            mtime_utc: Some(old),
        },
    ];
    let mut observations = vec![
        StateEntry {
            doc: obs,
            path: "negative-obs.json".into(),
            mtime_utc: Some(old),
        },
        StateEntry {
            doc: json!({"runId":"clean","runIdControlled":true,"commandFingerprint":"other-cmd","projectFingerprint":fingerprint,"observedUtc":observed_at}),
            path: "clean-obs.json".into(),
            mtime_utc: Some(old),
        },
    ];
    prune_in_memory(
        &mut entries,
        &mut observations,
        fingerprint,
        "proj",
        &mut ledger,
    );
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].doc["runId"], "negative");
    assert_eq!(observations.len(), 1);
    assert_eq!(observations[0].doc["runId"], "negative");
    assert!(clean_path.is_file() && neg_path.is_file());
}
