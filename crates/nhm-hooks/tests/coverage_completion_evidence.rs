use nhm_hooks::test_completion_check::evidence::*;
use serde_json::Value;
use serde_json::json;
use tempfile::tempdir;

#[test]
fn state_inventory_only_accepts_scoped_object_records_and_lists_malformed() {
    let dir = tempdir().expect("temporary state");
    for (name, value) in [
        ("TestRunGuard-Result-local.json", "{\"legacy\":true}"),
        ("TestRunGuard-Result-local-2.json", "{\"id\":2}"),
        ("TestRunGuard-Result-local-3.json", "[3]"),
        ("TestRunGuard-Result-local-4.json", "{"),
        ("TestRunGuard-Observation-local-4.json", "{}"),
        ("TestRunGuard-Result-other-1.json", "{}"),
        ("TestRunGuard-Result-local-0.txt", "{}"),
    ] {
        std::fs::write(dir.path().join(name), value).expect("fixture");
    }
    let mut malformed = Vec::new();
    let entries = get_completion_state_entries(dir.path(), "local", "Result", &mut malformed);
    assert_eq!(entries.len(), 2);
    assert!(
        entries
            .iter()
            .all(|entry| entry.doc.is_object() && entry.mtime_utc.is_some())
    );
    assert_eq!(malformed.len(), 2);
    assert!(malformed[0].ends_with("local-3.json"));
    assert!(malformed[1].ends_with("local-4.json"));
    assert!(
        get_completion_state_entries(
            &dir.path().join("missing"),
            "local",
            "Result",
            &mut malformed
        )
        .is_empty()
    );
}

#[test]
fn result_recency_uses_explicit_times_before_mtime() {
    let dt = |input| convert_to_utc_time(Some(&json!(input)));
    let utc = dt("2026-01-03T11:00:00Z");
    assert_eq!(dt("2026-01-03T12:00:00+01:00"), utc);
    assert_eq!(dt("2026-01-03 11:00:00"), utc);
    assert!(dt("bad").is_none());
    assert!(dt("").is_none());
    let dir = tempdir().expect("fixture");
    let file = dir.path().join("record.json");
    std::fs::write(&file, "{}").expect("fixture record");
    let file = file.to_str().expect("UTF-8");
    assert_eq!(
        get_result_recorded_time(
            &json!({"recordedUtc":"2026-01-03T11:00:00Z", "endedUtc":"2026-01-03T12:00:00Z"}),
            file
        ),
        utc
    );
    assert_eq!(
        get_result_recorded_time(
            &json!({"recordedUtc":"invalid","endedUtc":"2026-01-03T11:00:00Z"}),
            file
        ),
        utc
    );
    assert!(get_result_recorded_time(&json!({}), file).is_some());
    assert!(get_result_recorded_time(&json!({}), "").is_none());
}

#[test]
fn incident_fingerprints_are_stable_but_leaks_and_termination_are_not_clean() {
    let ok = json!({"overall":"OK", "leakedProcessIds":[null,""]});
    assert_eq!(get_result_incident_key(&ok, ""), "");
    assert_eq!(get_result_incident_key_legacy(&ok, ""), "");
    let leaked = json!({"overall":"ok","leakedProcessIds":[123,"456",null,""]});
    let terminated = json!({"overall":"ok","terminated":true,"terminateReason":"timeout"});
    assert_eq!(non_empty_leaks(&leaked), ["123", "456"]);
    let key = get_result_incident_key(&leaked, "");
    assert!(!key.is_empty());
    assert_eq!(get_result_incident_key(&leaked, ""), key);
    assert_ne!(get_result_incident_key(&terminated, ""), key);
    assert!(!get_result_incident_key_legacy(&terminated, "").is_empty());
    assert_eq!(
        get_observed_fingerprint(&json!({"projectFingerprint":"preferred","fingerprint":"legacy"})),
        "preferred"
    );
    assert_eq!(
        get_observed_fingerprint(&json!({"projectFingerprint":" ","fingerprint":"legacy"})),
        "legacy"
    );
}

fn entry(path: &str, doc: Value) -> StateEntry {
    StateEntry {
        doc,
        path: path.into(),
        mtime_utc: None,
    }
}

#[test]
fn matching_allocates_each_result_once_and_prefers_controlled_identity() {
    let first = entry(
        "first-observation",
        json!({
            "observedUtc":"2026-01-03T11:00:00Z", "commandFingerprint":"cmd",
            "projectFingerprint":"state", "runId":"manual"
        }),
    );
    let controlled = entry(
        "controlled-observation",
        json!({
            "observedUtc":"2026-01-03T11:00:01Z", "commandFingerprint":"cmd",
            "projectFingerprint":"state", "runId":"controlled", "runIdControlled":true
        }),
    );
    let shared = entry(
        "result-A",
        json!({
            "startedUtc":"2026-01-03T11:00:02Z", "endedUtc":"2026-01-03T11:00:03Z",
            "commandFingerprint":"cmd", "projectFingerprint":"state", "runId":"controlled"
        }),
    );
    let assignment = get_observed_result_assignment(
        &[controlled.clone(), first.clone()],
        std::slice::from_ref(&shared),
        "state",
    );
    assert_eq!(assignment.sorted_observed[0].path, "first-observation");
    assert!(!assignment.map.contains_key(&0));
    assert_eq!(assignment.map[&1].path, "result-A");
    assert_eq!(assignment.assigned_paths.len(), 1);
    assert!(!test_result_matches_observed(
        &shared.doc,
        &controlled.doc,
        "other-state"
    ));
    let mut stale = shared.doc.clone();
    stale["startedUtc"] = json!("2026-01-03T10:59:00Z");
    assert!(!test_result_matches_observed(&stale, &first.doc, "state"));
    let mut wrong_run = shared.doc.clone();
    wrong_run["runId"] = json!("manual");
    assert!(!test_result_matches_observed(
        &wrong_run,
        &controlled.doc,
        "state"
    ));
}

#[test]
fn only_newer_clean_same_command_supersedes_a_failure() {
    let rec = |path, when, overall, leaks| {
        entry(
            path,
            json!({
                "commandFingerprint":"cmd","recordedUtc":when,"startedUtc":when,"endedUtc":when,
                "exitCode":if overall=="ok"{0}else{1},"terminated":false,"overall":overall,"leakedProcessIds":leaks
            }),
        )
    };
    let t1 = "2026-01-03T11:00:01Z";
    let t2 = "2026-01-03T11:00:02Z";
    let t3 = "2026-01-03T11:00:03Z";
    let old = rec("old", t1, "ok", json!([]));
    let recent = rec("recent", t2, "ok", json!([]));
    let leak = rec("leak", t3, "ok", json!([123]));
    let negative = rec("failed", t3, "failed", json!([]));
    let clean = get_latest_clean_result_entries(&[old, recent, leak, negative.clone()]);
    assert_eq!(clean.len(), 1);
    assert_eq!(clean[0].path, "recent");
    assert!(test_result_superseded(
        &negative.doc,
        convert_to_utc_time(Some(&json!(t1))),
        &clean
    ));
    assert!(!test_result_superseded(
        &negative.doc,
        convert_to_utc_time(Some(&json!(t3))),
        &clean
    ));
    assert!(!test_result_superseded(&negative.doc, None, &clean));
}
