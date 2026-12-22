use std::fs;

use nhm_core::clock::{Duration, Utc};
use nhm_core::guarded_identity::state_path;
use nhm_core::hash::short_hash;
use nhm_core::paths::normalize_path;
use nhm_core::process_tree::{ProcessIdentity, ProcessSnapshotEntry, get_process_identity};
use nhm_hooks::test_completion_check::evidence::{
    get_active_marker_state, get_completion_state_entries_for_project, leaked_identities,
    verified_live_leaks,
};
use nhm_protocol::stop_ledger::get_local_project_key;
use serde_json::json;

#[test]
fn leaked_pid_is_usable_only_with_the_matching_birth_identity() {
    let pid = std::process::id();
    let actual = get_process_identity(pid)
        .and_then(|entry| entry.creation_date)
        .unwrap();
    let owned = ProcessIdentity {
        id: pid,
        created: actual,
    };
    let reused = ProcessIdentity {
        id: pid,
        created: actual - Duration::from_secs(10),
    };
    let current = json!({"leakedProcessIds":[pid],"leakedProcessIdentities":[owned]});
    assert_eq!(leaked_identities(&current).unwrap(), vec![owned.clone()]);
    assert_eq!(verified_live_leaks(&current), vec![pid.to_string()]);
    let old = json!({"leakedProcessIds":[pid],"leakedProcessIdentities":[reused]});
    assert!(leaked_identities(&old).is_some());
    assert!(verified_live_leaks(&old).is_empty());
    for malformed in [
        json!({"leakedProcessIds":[pid]}),
        json!({"leakedProcessIds":[0],"leakedProcessIdentities":[owned]}),
        json!({"leakedProcessIds":[pid,pid],"leakedProcessIdentities":[owned]}),
        json!({"leakedProcessIds":[pid],"leakedProcessIdentities":[owned,owned]}),
        json!({"leakedProcessIds":[pid],"leakedProcessIdentities":[{"Id":pid,"Created":"invalid"}]}),
    ] {
        assert!(leaked_identities(&malformed).is_none(), "{malformed}");
        assert!(verified_live_leaks(&malformed).is_empty(), "{malformed}");
    }
}

#[test]
fn unverified_marker_is_retained_until_a_complete_inventory_proves_absence() {
    let created = Utc::now() - Duration::from_secs(30);
    let marker =
        json!({"ownerPid":12345,"ownerProcessStartUtc":created.to_rfc3339(),"runId":"run-one"});
    let absent = [];
    let row = ProcessSnapshotEntry {
        process_id: 12345,
        parent_process_id: 0,
        creation_date: Some(created),
        name: String::new(),
        executable_path: String::new(),
        command_line: String::new(),
    };
    let unreadable = ProcessSnapshotEntry {
        creation_date: None,
        ..row.clone()
    };
    let reused = ProcessSnapshotEntry {
        creation_date: Some(created + Duration::from_secs(5)),
        ..row.clone()
    };
    assert_eq!(
        get_active_marker_state(&marker, "", 12, &[], None).state,
        "unknown"
    );
    assert_eq!(
        get_active_marker_state(&marker, "", 12, &[], Some(&[unreadable])).state,
        "unknown"
    );
    assert_eq!(
        get_active_marker_state(&marker, "", 12, &[], Some(&[row])).state,
        "live"
    );
    assert_eq!(
        get_active_marker_state(&marker, "", 12, &[], Some(&[reused])).state,
        "died"
    );
    assert_eq!(
        get_active_marker_state(&marker, "", 12, &[], Some(&absent)).state,
        "died"
    );
    let legacy = json!({"ownerPid":12345,"runId":"run-one"});
    assert_eq!(
        get_active_marker_state(&legacy, "", 12, &[], Some(&absent)).state,
        "unknown"
    );
}

#[test]
fn legacy_result_requires_verified_project_path_and_current_filename_requires_raw_run_id() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("Case-sensitive پروژه");
    let state = directory.path().join("HookMaker").join("state");
    let legacy_state = directory.path().join("NumeraHookMaker").join("state");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(&state).unwrap();
    fs::create_dir_all(&legacy_state).unwrap();
    let root = normalize_path(&root.to_string_lossy());
    let key = get_local_project_key(&root);
    let legacy_key = short_hash(&root.to_ascii_lowercase());
    let previous = legacy_state.join(format!("TestCompletion-Result-{legacy_key}-oldrun.json"));
    let document = json!({"schema":2,"runId":"old-run","workingDirectory":root,"overall":"ok"});
    fs::write(&previous, document.to_string()).unwrap();
    let current = state_path(&state, "result", &key, "new-run");
    fs::write(
        &current,
        json!({"schema":3,"runId":"newrun","projectKey":key,"workingDirectory":root}).to_string(),
    )
    .unwrap();
    let mut malformed = Vec::new();
    let results = get_completion_state_entries_for_project(
        &state,
        &key,
        "result",
        Some(&root),
        &mut malformed,
    );
    assert_eq!(results.len(), 1);
    assert_eq!(results[0].doc, document);
    assert_eq!(malformed.len(), 1);
    let mut other = document.clone();
    other["workingDirectory"] = json!(directory.path().join("different"));
    fs::write(previous, other.to_string()).unwrap();
    let mut malformed = Vec::new();
    assert!(
        get_completion_state_entries_for_project(
            &state,
            &key,
            "result",
            Some(&root),
            &mut malformed
        )
        .is_empty()
    );
}
