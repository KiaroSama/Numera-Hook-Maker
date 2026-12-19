use super::*;
use chrono::Duration;
use serde_json::json;

fn entry(pid: u32, ppid: u32, created: Option<DateTime<Utc>>) -> ProcessSnapshotEntry {
    ProcessSnapshotEntry {
        process_id: pid,
        parent_process_id: ppid,
        creation_date: created,
        name: format!("proc-{pid}"),
        executable_path: String::new(),
        command_line: String::new(),
    }
}

fn utc(secs: i64, nanos: u32) -> DateTime<Utc> {
    DateTime::from_timestamp(secs, nanos).expect("valid utc")
}

#[test]
fn snapshot_rejects_negative_timeout_and_contains_current_process() {
    assert!(get_process_snapshot(-1).is_none());
    let snap = get_process_snapshot(5).expect("live process snapshot");
    let my_pid = std::process::id();
    let me = snap
        .iter()
        .find(|e| e.process_id == my_pid)
        .expect("current process in snapshot");
    assert!(me.creation_date.is_some());
    assert!(!me.name.is_empty());
}

#[test]
fn timestamp_validation_parsing_and_matching_cover_boundaries() {
    assert!(validate_process_utc(DateTime::<Utc>::MIN_UTC).is_none());
    assert!(validate_process_utc(DateTime::<Utc>::MAX_UTC).is_none());
    assert!(validate_process_utc(utc(-62_135_596_800, 0)).is_none()); // year 0001
    let sample = utc(1_735_689_600, 0);
    assert_eq!(validate_process_utc(sample), Some(sample));

    assert!(convert_to_process_created_utc(None).is_none());
    assert!(convert_to_process_created_utc(Some(&json!(42))).is_none());
    assert!(convert_to_process_created_utc(Some(&json!("   "))).is_none());
    assert!(convert_to_process_created_utc(Some(&json!("not-a-date"))).is_none());
    assert!(convert_to_process_created_utc(Some(&json!("0001-01-01"))).is_none());
    assert!(convert_to_process_created_utc(Some(&json!("9999-12-31T00:00:00Z"))).is_none());

    assert_eq!(
        convert_to_process_created_utc(Some(&json!("2025-01-01T00:00:00Z"))),
        Some(sample)
    );
    assert_eq!(
        convert_to_process_created_utc(Some(&json!("2025-01-01T02:00:00+02:00"))),
        Some(sample)
    );
    assert_eq!(
        convert_to_process_created_utc(Some(&json!("2025-01-01 00:00:00.5"))),
        Some(utc(1_735_689_600, 500_000_000))
    );
    assert_eq!(
        convert_to_process_created_utc(Some(&json!("2025-01-01T00:00:00.25"))),
        Some(utc(1_735_689_600, 250_000_000))
    );
    assert_eq!(
        convert_to_process_created_utc(Some(&json!("2025-01-01 00:00:00"))),
        Some(sample)
    );
    assert_eq!(
        convert_to_process_created_utc(Some(&json!("2025-01-01T00:00:00"))),
        Some(sample)
    );
    assert_eq!(
        convert_to_process_created_utc(Some(&json!("2025-01-01"))),
        Some(sample)
    );

    assert!(!process_creation_times_match(None, Some(sample)));
    assert!(!process_creation_times_match(Some(sample), None));
    assert!(process_creation_times_match(
        Some(sample),
        Some(sample + Duration::nanoseconds(999))
    ));
    assert!(!process_creation_times_match(
        Some(sample),
        Some(sample + Duration::nanoseconds(1000))
    ));
    assert!(!process_creation_times_match(
        Some(utc(0, 0)),
        Some(utc(10_000_000_000, 0))
    ));

    let a = json!("2025-01-01T00:00:00Z");
    let b = json!("2025-01-01T02:00:00+02:00");
    let c = json!("2025-01-01T00:00:01Z");
    assert!(test_process_creation_match(Some(&a), Some(&b)));
    assert!(!test_process_creation_match(Some(&a), Some(&c)));
}

#[test]
fn owned_descendants_enforces_identity_clock_depth_node_and_cycle_bounds() {
    let t0 = utc(1_735_689_600, 0);
    let t1 = t0 + Duration::seconds(5);
    let t2 = t0 + Duration::seconds(10);

    // Missing root creation time truncates immediately.
    let no_root = get_owned_descendant_id(10, None, &[entry(11, 10, Some(t1))]);
    assert!(no_root.ids.is_empty() && no_root.truncated);

    // Duplicate PID sets truncated.
    let dup = get_owned_descendant_id(
        10,
        Some(t0),
        &[entry(11, 10, Some(t1)), entry(11, 10, Some(t2))],
    );
    assert_eq!(dup.ids, vec![11]);
    assert!(dup.truncated);

    // Mismatched live root denies all descendants.
    let mismatch = get_owned_descendant_id(
        10,
        Some(t0),
        &[entry(10, 1, Some(t1)), entry(11, 10, Some(t2))],
    );
    assert!(mismatch.ids.is_empty() && mismatch.truncated);

    // Exited root (absent from snapshot), direct-parent clock check, missing child time, cycle.
    let mixed = get_owned_descendant_id(
        10,
        Some(t0),
        &[
            entry(20, 10, Some(t2)),
            entry(21, 20, Some(t1)), // older than direct parent 20 even though newer than root 10
            entry(22, 20, None),     // unreadable child creation -> truncated
            entry(23, 20, Some(t2)),
            entry(20, 23, Some(t2)), // duplicate/cycle ignored safely
        ],
    );
    assert_eq!(mixed.ids, vec![20, 23]);
    assert_eq!(mixed.identities.len(), 2);
    assert!(mixed.truncated);

    // Depth limit: build chain of length PROCESS_TREE_MAX_DEPTH + 2.
    let mut chain = vec![entry(100, 1, Some(t0))];
    for depth in 1..=(PROCESS_TREE_MAX_DEPTH as u32 + 2) {
        chain.push(entry(
            100 + depth,
            99 + depth,
            Some(t0 + Duration::seconds(i64::from(depth))),
        ));
    }
    let deep = get_owned_descendant_id(100, Some(t0), &chain);
    assert_eq!(deep.ids.len(), PROCESS_TREE_MAX_DEPTH);
    assert!(deep.truncated);

    // Node cap: root with PROCESS_TREE_MAX_NODES + 5 direct children.
    let mut wide = vec![entry(1, 0, Some(t0))];
    for i in 0..(PROCESS_TREE_MAX_NODES as u32 + 5) {
        wide.push(entry(1000 + i, 1, Some(t1)));
    }
    let capped = get_owned_descendant_id(1, Some(t0), &wide);
    assert_eq!(capped.ids.len(), PROCESS_TREE_MAX_NODES);
    assert!(capped.truncated);
}

#[test]
fn test_process_gone_handles_invalid_zero_live_and_mismatched_identities() {
    assert!(test_process_gone(-1, None));
    assert!(test_process_gone(i64::MAX, None));
    assert!(!test_process_gone(0, None));
    assert!(!test_process_gone_json(0, None));
    assert!(test_process_gone_json(
        0,
        Some(&json!("2025-01-01T00:00:00Z"))
    ));

    let my_pid = i64::from(std::process::id());
    let snap = get_process_snapshot(5).expect("live snapshot");
    let me = snap
        .iter()
        .find(|e| i64::from(e.process_id) == my_pid)
        .expect("self in snapshot");

    assert!(!test_process_gone(my_pid, None));
    assert!(!test_process_gone(my_pid, me.creation_date));
    let wrong_time = me.creation_date.map(|d| d - Duration::hours(1));
    assert!(test_process_gone(my_pid, wrong_time));
    assert!(test_process_gone_json(
        my_pid,
        Some(&json!("not-a-timestamp"))
    ));

    if let Some(created) = me.creation_date {
        let val = json!(created.to_rfc3339());
        assert!(!test_process_gone_json(my_pid, Some(&val)));
    }

    let absent_pid: u32 = 999_999_999;
    if !snap.iter().any(|e| e.process_id == absent_pid) {
        assert!(test_process_gone(i64::from(absent_pid), None));
    }
}

#[cfg(windows)]
#[test]
fn filetime_to_utc_handles_pre_epoch_and_valid_ticks() {
    use windows_sys::Win32::Foundation::FILETIME;
    let pre = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    assert!(filetime_to_utc(&pre).is_none());

    let raw = FILETIME_UNIX_EPOCH_TICKS + 1_735_689_600 * 10_000_000 + 5_000_000;
    let ft = FILETIME {
        dwLowDateTime: raw as u32,
        dwHighDateTime: (raw >> 32) as u32,
    };
    assert_eq!(filetime_to_utc(&ft), Some(utc(1_735_689_600, 500_000_000)));
}

#[cfg(not(windows))]
#[test]
fn linux_proc_helpers_parse_current_and_reject_absent_pid() {
    let btime = read_linux_boot_time_secs();
    assert!(btime.is_some_and(|t| t > 0));
    let parsed = parse_proc_stat(std::process::id(), btime);
    assert!(parsed.is_some());
    assert!(parse_proc_stat(999_999_999, btime).is_none());
}
