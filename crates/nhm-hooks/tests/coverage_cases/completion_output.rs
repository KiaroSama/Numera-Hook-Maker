use std::{collections::HashMap, fs};

use nhm_core::clock::{Duration, Utc};
use nhm_core::git_meta::RepositoryStateEvidence;
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use serde_json::{Value, json};

use super::{
    evidence::{RunEntry, StateEntry},
    ledger::CompletionLedger,
    output::{
        FindingMeta, OutputEnv, RunClass, classify_run, compute_timing_regression_lines,
        dd_gate_should_report, select_rep, write_finding,
    },
};

#[test]
fn timing_advisory_compares_matching_successful_workers_without_counting_current_run() {
    let dir = tempfile::tempdir().unwrap();
    let result = json!({
        "projectKey":"app","commandFingerprint":"unit","runId":"now","workerBudget":2,
    });
    let row = |id, secs, workers, outcome| json!({"runId":id,"elapsedSeconds":secs,"workerCeiling":workers,"outcome":outcome});
    fs::write(
        dir.path().join("TestTiming-app-unit.json"),
        json!({"samples":[row("a",4,2,"ok"),row("b",6,2,"ok"),row("now",200,2,"ok"),
            row("c",100,8,"ok"),row("d",90,2,"failed")]})
        .to_string(),
    )
    .unwrap();
    let compare = |seconds| compute_timing_regression_lines(Some(&result), dir.path(), seconds);
    assert!(compare(9.9).is_empty());
    let lines = compare(10.0);
    assert_eq!(lines.len(), 1);
    assert!(lines[0].contains("10.0s vs median 5.0s/2 (workers=2)"));
    assert!(lines[0].contains("non-blocking"));
}

fn record(doc: Option<Value>) -> RunEntry {
    RunEntry {
        observed: None,
        result_entry: doc.map(|doc| StateEntry {
            doc,
            path: "".into(),
            mtime_utc: None,
        }),
        same_cmd_entry: None,
        has_observed: false,
        matches: false,
    }
}

#[test]
fn completion_prioritizes_unresolved_incident_over_new_success() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().to_str().unwrap();
    let ledger = CompletionLedger::load(dir.path(), root, "s", 1);
    let recent = Utc::now().to_rfc3339();
    let old = (Utc::now() - Duration::from_hours(24)).to_rfc3339();
    let runs = [
        record(Some(
            json!({"overall":"ok","startedUtc":recent,"endedUtc":recent,"projectFingerprint":"exact","exitCode":0,"terminated":false,"leakedProcessIds":[]}),
        )),
        record(Some(
            json!({"overall":"failed","endedUtc":recent,"projectFingerprint":"exact"}),
        )),
        record(Some(
            json!({"overall":"terminated","endedUtc":old,"projectFingerprint":"exact"}),
        )),
        record(Some(
            json!({"overall":"failed","endedUtc":old,"projectFingerprint":"exact"}),
        )),
        record(None),
    ];
    let classify = |run| classify_run(run, "clean", "project", "exact", 30);
    let rows: Vec<_> = runs.iter().map(|run| (classify(run), run)).collect();
    for (row, want) in rows.iter().zip([
        RunClass::Clean,
        RunClass::Failed,
        RunClass::Incident,
        RunClass::Unproven,
        RunClass::NoResult,
    ]) {
        assert!(row.0 == want);
    }
    let repo = RepositoryStateEvidence {
        binding_fingerprint: "exact".into(),
        project_key: "project".into(),
        repository_state_fingerprint: "exact".into(),
        state: "clean".into(),
        diagnosis: String::new(),
        repository_root: root.into(),
        git_environment: Default::default(),
    };
    let choice = select_rep(&rows, &runs, &[], &ledger, &repo).unwrap();
    assert!(std::ptr::eq(choice.1, &runs[2]));
    let choice = select_rep(&rows[..2], &runs, &[], &ledger, &repo).unwrap();
    assert!(std::ptr::eq(choice.1, &runs[1]));
}

#[test]
fn completion_advisory_retains_context_and_does_not_duplicate_a_final_verdict() {
    let input = HookInput::from_value(json!({"session_id":"fixture"})).unwrap();
    let config = HashMap::new();
    let env = OutputEnv {
        input: &input,
        event_name: "SubagentStop",
        client: Some(ClientId::Claude),
        deep_debug_active: true,
        advisory_only: true,
        expired_now: &["old-run".into()],
        config: &config,
    };
    let emit = |lines: &[String]| {
        write_finding(
            &env,
            FindingMeta {
                blocking: true,
                completed_failure: false,
                active_pid: 15,
                config_warnings: &["invalid duration".into()],
                ledger_write_failed: "unavailable",
            },
            &[],
            lines,
        )
    };
    let result = emit(&["Run evidence is incomplete. Check the log.".into()]);
    assert_eq!(result.kind, HookResultKind::Advisory);
    assert!(result.message.contains("DEEP DEBUG: BLOCKED"));
    assert!(result.message.contains("old-run"));
    assert!(result.message.contains("invalid duration"));
    assert!(result.message.contains("ledger write failed"));
    let result = emit(&["## **FINAL CLOSURE: BLOCKED**".into()]);
    assert!(result.message.contains("FINAL CLOSURE: BLOCKED"));
    assert!(!result.message.contains("DEEP DEBUG: BLOCKED"));

    let dir = tempfile::tempdir().unwrap();
    let gate = dir.path().join("state/gate");
    assert!(dd_gate_should_report(&gate, "token", "first"));
    assert!(!dd_gate_should_report(&gate, "token", "first"));
    assert!(dd_gate_should_report(&gate, "token", "second"));
    assert!(dd_gate_should_report(&gate, "changed", "second"));
}
