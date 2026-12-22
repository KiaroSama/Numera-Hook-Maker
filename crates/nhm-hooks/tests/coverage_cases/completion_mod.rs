use std::collections::HashMap;
use std::fs;
use std::process::Command;

use nhm_core::clock::{Duration, Utc};
use nhm_core::git_meta::RepositoryStateEvidence;
use nhm_core::paths::normalize_path;
use nhm_core::process_tree::ProcessSnapshotEntry;
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use serde_json::json;
use tempfile::tempdir;

use super::ci_evidence::{
    get_failed_receipt_delivery_claim, get_observation_matching_field,
    get_unresolved_observation_lines, resolve_failed_run_verdict, test_ci_cleared_failure,
};
use super::cli::{apply_disposition_cli, audit_evidence_cli, resolve_incident_cli};
use super::evidence::{
    RunEntry, StateEntry, get_active_marker_state, get_incident_reason_from_doc,
    read_recovery_receipt, test_observation_superseded,
};
use super::ledger::CompletionLedger;
use super::output::{OutputEnv, RunClass};
use super::tail::{TailGateCtx, UnresolvedTailCtx, check_unresolved_tail, finish_note_dd_and_tail};
use super::{execute, get_coverage_threshold_advisory};

fn repo_state(root: &str, state: &str, fp: &str) -> RepositoryStateEvidence {
    RepositoryStateEvidence {
        binding_fingerprint: fp.into(),
        project_key: "proj".into(),
        repository_state_fingerprint: fp.into(),
        state: state.into(),
        diagnosis: if state == "unavailable" {
            "denied".into()
        } else {
            String::new()
        },
        repository_root: root.into(),
        git_environment: Default::default(),
    }
}

#[test]
fn coverage_threshold_advisory_flags_missing_low_and_workflow_thresholds() {
    let dir = tempdir().unwrap();
    let root = dir.path().to_str().unwrap();

    assert!(
        get_coverage_threshold_advisory(Some(&json!({"coverage":null})), root)
            .unwrap()
            .contains("missing")
    );
    assert!(
        get_coverage_threshold_advisory(Some(&json!({"lineCoverage":72.5})), root)
            .unwrap()
            .contains("72.5%")
    );
    assert!(get_coverage_threshold_advisory(Some(&json!({"coveragePct":91.0})), root).is_none());
    assert!(
        get_coverage_threshold_advisory(Some(&json!({"coverageStatus":"skipped"})), root)
            .unwrap()
            .contains("skipped")
    );
    assert!(get_coverage_threshold_advisory(Some(&json!({"coverageStatus":"ok"})), root).is_none());

    let wf = dir.path().join(".github/workflows");
    fs::create_dir_all(&wf).unwrap();
    fs::write(wf.join("ci.yml"), "run: cargo llvm-cov --fail-under=60\n").unwrap();
    assert!(
        get_coverage_threshold_advisory(None, root)
            .unwrap()
            .contains("60%")
    );
    fs::write(wf.join("ci.yml"), "run: cargo llvm-cov --fail-under=88\n").unwrap();
    assert!(get_coverage_threshold_advisory(None, root).is_none());
}

#[test]
fn tail_gates_cover_malformed_unknown_unresolved_notes_and_deep_debug() {
    let dir = tempdir().unwrap();
    let state = dir.path().join("state");
    fs::create_dir(&state).unwrap();
    let root = dir.path().to_str().unwrap();
    let mut ledger = CompletionLedger::load(&state, root, "proj", 12);
    let input = HookInput::from_value(json!({"session_id":"sess-t"})).unwrap();
    let cfg = HashMap::new();
    let env = OutputEnv {
        input: &input,
        event_name: "Stop",
        client: Some(ClientId::Claude),
        deep_debug_active: true,
        advisory_only: true,
        expired_now: &[],
        config: &cfg,
    };
    let rs = repo_state(root, "available", "fp1");
    let mut warnings = Vec::new();

    // 1. Malformed evidence
    let bad = check_unresolved_tail(
        &env,
        &UnresolvedTailCtx {
            active_pid: 0,
            leaked: &[],
            malformed_evidence: &["bad.json".into()],
            rep: None,
            rep_accounted: false,
            result_doc: None,
            observed_current: false,
            observed: None,
            repo_state: &rs,
            result_is_current: false,
            result_is_current_evidence: false,
            overall: "",
            cwd: root,
            evidence_minutes: 60,
        },
        &mut ledger,
        &warnings,
    )
    .unwrap();
    assert!(bad.message.contains("malformed"));

    // 2. UnknownNegative
    let neg_doc = json!({"runId":"u1","commandFingerprint":"c1","overall":"weird"});
    let neg_run = RunEntry {
        observed: None,
        result_entry: Some(StateEntry {
            doc: neg_doc.clone(),
            path: "".into(),
            mtime_utc: None,
        }),
        same_cmd_entry: None,
        has_observed: false,
        matches: false,
    };
    let rep_tuple = (RunClass::UnknownNegative, &neg_run);
    let unk = check_unresolved_tail(
        &env,
        &UnresolvedTailCtx {
            active_pid: 0,
            leaked: &[],
            malformed_evidence: &[],
            rep: Some(&rep_tuple),
            rep_accounted: false,
            result_doc: Some(&neg_doc),
            observed_current: false,
            observed: None,
            repo_state: &rs,
            result_is_current: false,
            result_is_current_evidence: false,
            overall: "weird",
            cwd: root,
            evidence_minutes: 60,
        },
        &mut ledger,
        &warnings,
    )
    .unwrap();
    assert!(unk.message.contains("overall:unknownOrMalformed"));

    // 3. Unresolved observed_current
    let obs = json!({"runId":"o1","commandFingerprint":"c1","observedUtc":"2026-01-01T00:00:00Z","guarded":false});
    let unres = check_unresolved_tail(
        &env,
        &UnresolvedTailCtx {
            active_pid: 0,
            leaked: &[],
            malformed_evidence: &[],
            rep: None,
            rep_accounted: false,
            result_doc: None,
            observed_current: true,
            observed: Some(&obs),
            repo_state: &rs,
            result_is_current: false,
            result_is_current_evidence: false,
            overall: "",
            cwd: root,
            evidence_minutes: 60,
        },
        &mut ledger,
        &warnings,
    )
    .unwrap();
    assert!(unres.message.contains("UNGUARDED"));

    // 4. Clean pass -> None
    assert!(
        check_unresolved_tail(
            &env,
            &UnresolvedTailCtx {
                active_pid: 0,
                leaked: &[],
                malformed_evidence: &[],
                rep: None,
                rep_accounted: true,
                result_doc: None,
                observed_current: false,
                observed: None,
                repo_state: &rs,
                result_is_current: true,
                result_is_current_evidence: true,
                overall: "ok",
                cwd: root,
                evidence_minutes: 60,
            },
            &mut ledger,
            &warnings,
        )
        .is_none()
    );

    // 5. finish_note_dd_and_tail: overflow, owed note, deep-debug complete, deep-debug stale.
    let dd_gate = state.join("ddgate.txt");
    ledger.pending_overflow = true;
    let ov = finish_note_dd_and_tail(
        &env,
        &TailGateCtx {
            cwd: root,
            session_id: "sess-t",
            project_key: "proj",
            state_fp: "fp1",
            overall: "ok",
            result_is_current_evidence: true,
            active_pid: 0,
            leaked: &[],
            timing_regression_lines: &[],
            dd_gate_path: &dd_gate,
        },
        &mut ledger,
        &mut warnings,
    );
    assert!(ov.message.contains("note ledger FULL"));
    ledger.pending_overflow = false;

    let res_path = state.join("TestRunGuard-result-proj-r1.json");
    fs::write(
        &res_path,
        json!({"runId":"r1","commandFingerprint":"c1","workingDirectory":root,"overall":"terminated"}).to_string(),
    )
    .unwrap();
    let org = ledger.new_note_origin("result", res_path.to_str().unwrap());
    ledger.register_pending_note("k-owed", "timeout hit", org);
    let owed = finish_note_dd_and_tail(
        &env,
        &TailGateCtx {
            cwd: root,
            session_id: "sess-t",
            project_key: "proj",
            state_fp: "fp1",
            overall: "ok",
            result_is_current_evidence: true,
            active_pid: 0,
            leaked: &[],
            timing_regression_lines: &[],
            dd_gate_path: &dd_gate,
        },
        &mut ledger,
        &mut warnings,
    );
    assert!(owed.message.contains(".ai/ note owed"));
    ledger.add_resolved_incident("k-owed");
    let _ = fs::remove_file(&ledger.state_path);

    let complete = finish_note_dd_and_tail(
        &env,
        &TailGateCtx {
            cwd: root,
            session_id: "sess-t",
            project_key: "proj",
            state_fp: "fp1",
            overall: "ok",
            result_is_current_evidence: true,
            active_pid: 0,
            leaked: &[],
            timing_regression_lines: &["timing note".into()],
            dd_gate_path: &dd_gate,
        },
        &mut ledger,
        &mut warnings,
    );
    assert!(complete.message.contains("DEEP DEBUG: COMPLETE"));
    assert!(complete.message.contains("timing note"));

    let dd_gate_stale = state.join("ddgate-stale.txt");
    let stale = finish_note_dd_and_tail(
        &env,
        &TailGateCtx {
            cwd: root,
            session_id: "sess-stale",
            project_key: "proj",
            state_fp: "fp2",
            overall: "failed",
            result_is_current_evidence: false,
            active_pid: 0,
            leaked: &[],
            timing_regression_lines: &[],
            dd_gate_path: &dd_gate_stale,
        },
        &mut ledger,
        &mut warnings,
    );
    assert!(stale.message.contains("STALE/nonclean/noncurrent"));
}

#[test]
fn ci_evidence_matching_fields_failed_verdict_and_delivery_claim() {
    let dir = tempdir().unwrap();
    let root = dir.path().to_str().unwrap();
    let state = dir.path().join("state");
    fs::create_dir(&state).unwrap();

    assert_eq!(
        get_observation_matching_field(None, None, "fp"),
        "resultDocument:missing"
    );
    assert_eq!(
        get_observation_matching_field(Some(&json!({})), None, "fp"),
        "resultDocument:missing"
    );
    assert_eq!(
        get_observation_matching_field(Some(&json!({})), Some(&json!({})), "fp"),
        "commandFingerprint:missing"
    );
    assert_eq!(
        get_observation_matching_field(
            Some(&json!({"commandFingerprint":"c","projectFingerprint":"p"})),
            Some(&json!({"commandFingerprint":"c","projectFingerprint":"p"})),
            "p"
        ),
        "startedUtc:invalid"
    );
    assert_eq!(
        get_observation_matching_field(
            Some(&json!({"commandFingerprint":"c","projectFingerprint":"p"})),
            Some(
                &json!({"commandFingerprint":"c","projectFingerprint":"p","startedUtc":"2026-01-01T10:00:00Z"})
            ),
            "p"
        ),
        "endedUtc:invalid"
    );
    assert_eq!(
        get_observation_matching_field(
            Some(&json!({"commandFingerprint":"c2","projectFingerprint":"p"})),
            Some(
                &json!({"commandFingerprint":"c1","projectFingerprint":"p","startedUtc":"2026-01-01T10:00:00Z","endedUtc":"2026-01-01T10:01:00Z"})
            ),
            "p"
        ),
        "commandFingerprint:mismatch"
    );
    assert_eq!(
        get_observation_matching_field(
            Some(&json!({"commandFingerprint":"c1","projectFingerprint":"p2"})),
            Some(
                &json!({"commandFingerprint":"c1","projectFingerprint":"p1","startedUtc":"2026-01-01T10:00:00Z","endedUtc":"2026-01-01T10:01:00Z"})
            ),
            "p1"
        ),
        "projectFingerprint:mismatch"
    );
    assert_eq!(
        get_observation_matching_field(
            Some(&json!({"commandFingerprint":"c1","projectFingerprint":"p1"})),
            Some(
                &json!({"commandFingerprint":"c1","projectFingerprint":"p1","startedUtc":"2026-01-01T10:00:00Z","endedUtc":"2026-01-01T10:01:00Z"})
            ),
            "other-fp"
        ),
        "repositoryStateFingerprint:mismatch"
    );
    assert_eq!(
        get_observation_matching_field(
            Some(
                &json!({"commandFingerprint":"c1","projectFingerprint":"p1","observedUtc":"2026-01-01T10:05:00Z"})
            ),
            Some(
                &json!({"commandFingerprint":"c1","projectFingerprint":"p1","startedUtc":"2026-01-01T10:00:00Z","endedUtc":"2026-01-01T10:01:00Z"})
            ),
            "p1"
        ),
        "startedUtc:beforeObservation"
    );
    assert_eq!(
        get_observation_matching_field(
            Some(
                &json!({"commandFingerprint":"c1","projectFingerprint":"p1","observedUtc":"2026-01-01T09:59:00Z"})
            ),
            Some(
                &json!({"commandFingerprint":"c1","projectFingerprint":"p1","startedUtc":"2026-01-01T10:05:00Z","endedUtc":"2026-01-01T10:00:00Z"})
            ),
            "p1"
        ),
        "endedUtc:beforeStart"
    );
    assert_eq!(
        get_observation_matching_field(
            Some(
                &json!({"commandFingerprint":"c1","projectFingerprint":"p1","runId":"r1","runIdControlled":true})
            ),
            Some(
                &json!({"commandFingerprint":"c1","projectFingerprint":"p1","runId":"r2","startedUtc":"2026-01-01T10:00:00Z","endedUtc":"2026-01-01T10:01:00Z"})
            ),
            "p1"
        ),
        "runId:mismatch"
    );
    assert_eq!(
        get_observation_matching_field(
            Some(
                &json!({"commandFingerprint":"c1","projectFingerprint":"p1","runId":"r1","runIdControlled":true})
            ),
            Some(
                &json!({"commandFingerprint":"c1","projectFingerprint":"p1","runId":"r1","startedUtc":"2026-01-01T10:00:00Z","endedUtc":"2026-01-01T10:01:00Z"})
            ),
            "p1"
        ),
        "resultAssignment:alreadyConsumedOrUnproven"
    );

    let obs = json!({"runId":"r1","commandFingerprint":"c1","projectFingerprint":"fp1","observedUtc":"2026-01-01T09:59:00Z","guarded":false});
    let res = json!({"runId":"r1","commandFingerprint":"c1","projectFingerprint":"fp1","startedUtc":"2026-01-01T10:00:00Z","endedUtc":"2026-01-01T10:01:00Z","overall":"failed"});
    let unavail = repo_state(root, "unavailable", "");
    let unavail_lines =
        get_unresolved_observation_lines(Some(&obs), Some(&res), &unavail, false, root, 30);
    assert!(
        unavail_lines
            .iter()
            .any(|l| l.contains("owner consent required"))
    );
    let stale_lines = get_unresolved_observation_lines(
        Some(&obs),
        Some(&res),
        &repo_state(root, "available", "fp1"),
        false,
        root,
        30,
    );
    assert!(stale_lines.iter().any(|l| l.contains("STALE >30min")));

    let err_no_end = test_ci_cleared_failure(root, None, &state).unwrap_err();
    assert!(err_no_end.contains("no failure end time"));
    let err_no_remote = test_ci_cleared_failure(root, Some(Utc::now()), &state).unwrap_err();
    assert!(err_no_remote.contains("no GitHub remote"));

    let mut ledger = CompletionLedger::load(&state, root, "proj", 12);
    let no_allow =
        resolve_failed_run_verdict(&res, "", "halfway", root, false, "unproven", &mut ledger);
    assert!(no_allow.blocking);
    assert!(no_allow.lines[0].contains("unproven"));
    let allow = resolve_failed_run_verdict(&res, "", "halfway", root, true, "", &mut ledger);
    assert!(allow.blocking);
    assert!(allow.lines.iter().any(|l| l.contains("Progress: halfway")));

    let rec_path = state.join("rec.json");
    let failed_doc = json!({
        "schema":2,"overall":"failed","exitCode":1,"terminated":false,
        "leakedProcessIds":[],"workingDirectory":root
    });
    fs::write(&rec_path, failed_doc.to_string()).unwrap();
    let input = HookInput::from_value(json!({
        "session_id":"s1","cwd":root,"hook_event_name":"Stop","stop_hook_active":false
    }))
    .unwrap();
    let _claim = get_failed_receipt_delivery_claim(
        &input,
        &failed_doc,
        rec_path.to_str().unwrap(),
        &[rec_path.to_string_lossy().into_owned()],
        &state,
    );
    assert!(
        get_failed_receipt_delivery_claim(
            &input,
            &failed_doc,
            rec_path.to_str().unwrap(),
            &[],
            &state
        )
        .is_none()
    );
}

#[test]
fn evidence_active_marker_states_reasons_and_superseded_observations() {
    let dir = tempdir().unwrap();
    let now = Utc::now();
    let old = (now - Duration::from_hours(20)).to_rfc3339();
    let recent = (now - Duration::from_mins(1)).to_rfc3339();
    let my_pid = std::process::id();

    let no_pid = get_active_marker_state(&json!({"ownerPid":0}), "", 12, &[], None);
    assert_eq!(no_pid.state, "unknown");

    let snap = vec![ProcessSnapshotEntry {
        process_id: my_pid,
        parent_process_id: 1,
        creation_date: Some(now),
        name: "test".into(),
        executable_path: "/usr/bin/my-exe".into(),
        command_line: "test".into(),
    }];
    let live = get_active_marker_state(
        &json!({"ownerPid":my_pid,"ownerProcessStartUtc":now.to_rfc3339(),"ownerExecutablePath":"/usr/bin/my-exe"}),
        "",
        12,
        &[],
        Some(&snap),
    );
    assert_eq!(live.state, "live");

    let exe_diff = get_active_marker_state(
        &json!({"ownerPid":my_pid,"ownerProcessStartUtc":now.to_rfc3339(),"ownerExecutablePath":"/other/exe"}),
        "",
        12,
        &[],
        Some(&snap),
    );
    assert_eq!(exe_diff.state, "unknown");
    assert!(exe_diff.detail.contains("owner differs"));

    let reused = get_active_marker_state(
        &json!({"ownerPid":my_pid,"ownerProcessStartUtc":old,"markerCreatedUtc":recent}),
        "",
        12,
        &[],
        Some(&snap),
    );
    assert_eq!(reused.state, "died");
    assert!(reused.detail.contains("reused PID"));

    let snap_no_start = vec![ProcessSnapshotEntry {
        process_id: my_pid,
        parent_process_id: 1,
        creation_date: None,
        name: "test".into(),
        executable_path: String::new(),
        command_line: String::new(),
    }];
    let unreadable = get_active_marker_state(
        &json!({"ownerPid":my_pid,"ownerProcessStartUtc":recent,"markerCreatedUtc":recent}),
        "",
        12,
        &[],
        Some(&snap_no_start),
    );
    assert!(unreadable.detail.contains("start unreadable"));
    assert_eq!(unreadable.state, "unknown");

    let missing_start = get_active_marker_state(
        &json!({"ownerPid":my_pid,"markerCreatedUtc":recent}),
        "",
        12,
        &[],
        Some(&snap),
    );
    assert!(missing_start.detail.contains("missing/invalid"));

    assert!(
        get_incident_reason_from_doc(
            &json!({"overall":"terminated","terminateReason":"timeout","terminateDetail":"30s"})
        )
        .contains(": 30s")
    );
    assert!(
        get_incident_reason_from_doc(&json!({"overall":"ok","leakedProcessIds":[42]}))
            .contains("42")
    );
    assert!(get_incident_reason_from_doc(&json!({"overall":"ok"})).is_empty());

    let obs = json!({"commandFingerprint":"c1","observedUtc":"2026-01-01T10:00:00Z"});
    let newer_obs = json!({"commandFingerprint":"c1","observedUtc":"2026-01-01T10:05:00Z"});
    let clean_res = StateEntry {
        doc: json!({
            "overall":"ok","terminated":false,"exitCode":0,"leakedProcessIds":[],
            "commandFingerprint":"c1","projectFingerprint":"fp1","startedUtc":"2026-01-01T10:05:01Z","endedUtc":"2026-01-01T10:06:00Z"
        }),
        path: "clean.json".into(),
        mtime_utc: None,
    };
    assert!(!test_observation_superseded(&obs, &[], ""));
    assert!(!test_observation_superseded(&json!({}), &[], "fp1"));
    assert!(test_observation_superseded(
        &obs,
        &[(newer_obs, Some(clean_res))],
        "fp1"
    ));

    let big = dir.path().join("big.json");
    fs::File::create(&big).unwrap().set_len(1_048_577).unwrap();
    assert!(read_recovery_receipt(&big).is_err());
}

#[test]
fn cli_validation_and_execute_guard_rails() {
    let dir = tempdir().unwrap();
    let root = dir.path().to_str().unwrap();

    assert!(resolve_incident_cli("bad", "r1", root, "short").is_err());
    assert!(audit_evidence_cli(root, &dir.path().join("missing/audit.json")).is_err());
    assert!(
        apply_disposition_cli(
            root,
            &dir.path().join("missing-req.json"),
            &dir.path().join("missing-tx.jsonl"),
            "bad"
        )
        .is_err()
    );

    // Non-stop event and missing cwd stay silent.
    let wrong_ev = HookInput {
        hook_event_name: Some("PreToolUse".into()),
        ..Default::default()
    };
    assert_eq!(
        execute(&wrong_ev, Some(ClientId::Claude)).kind,
        HookResultKind::Silent
    );
    let bad_cwd = HookInput {
        hook_event_name: Some("Stop".into()),
        cwd: Some(dir.path().join("nope").to_string_lossy().into_owned()),
        ..Default::default()
    };
    assert_eq!(
        execute(&bad_cwd, Some(ClientId::Claude)).kind,
        HookResultKind::Silent
    );

    // Real git repo Stop run returns Silent (and cleans up its own state files).
    let _ = Command::new("git")
        .current_dir(dir.path())
        .args(["init"])
        .output();
    let stop_in = HookInput {
        hook_event_name: Some("Stop".into()),
        cwd: Some(root.to_owned()),
        session_id: Some("cov-stop-sess".into()),
        ..Default::default()
    };
    let out = execute(&stop_in, Some(ClientId::Claude));
    assert_eq!(out.kind, HookResultKind::Silent);

    if let Some(sd) = crate::common::hookmaker_state_dir() {
        let pk = nhm_protocol::stop_ledger::get_local_project_key(&normalize_path(root));
        for prefix in ["TestCompletionCheck-", "TestRunGuard-"] {
            if let Ok(rd) = fs::read_dir(&sd) {
                for e in rd.flatten() {
                    let name = e.file_name().to_string_lossy().into_owned();
                    if name.starts_with(prefix) && name.contains(&pk) {
                        let _ = fs::remove_file(e.path());
                    }
                }
            }
        }
    }
}
