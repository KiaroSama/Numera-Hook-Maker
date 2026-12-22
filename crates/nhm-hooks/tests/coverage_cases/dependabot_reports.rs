use super::*;
use serde_json::json;

#[test]
fn dependency_report_categorizes_update_titles_and_label_priority() {
    for (pr, expected) in [
        (
            json!({"title":"Bump palette from 1.0 to 2.0","labels":[{"name":"docs"},{"name":"Security"}]}),
            "SECURITY",
        ),
        (json!({"title":"Security update for palette"}), "SECURITY"),
        (
            json!({"title":"Bump the drawing group with three updates"}),
            "grouped",
        ),
        (
            json!({"title":"Bump palette from 1.0 to 2.0-rc.2"}),
            "PRERELEASE",
        ),
        (json!({"title":"Bump palette from 1.0 to 2.0"}), "MAJOR"),
        (json!({"title":"Bump palette from 1.1.0 to 1.2.0"}), "minor"),
        (json!({"title":"Bump palette from 1.1.0 to 1.1.1"}), "patch"),
        (json!({"title":"Refresh palette dependency"}), "update"),
    ] {
        assert_eq!(update_kind(&pr), expected, "{pr}");
    }
}

#[test]
fn dependency_report_distinguishes_completed_pending_and_missing_checks() {
    assert_eq!(check_summary(&json!({})), "no checks reported");
    assert_eq!(
        check_summary(&json!({"statusCheckRollup":[null]})),
        "no checks reported"
    );
    let rollup = json!({"statusCheckRollup":[
        null,
        {"status":"completed","conclusion":"success"},
        {"status":"COMPLETED","conclusion":"NEUTRAL"},
        {"status":"COMPLETED","conclusion":"SKIPPED"},
        {"status":"COMPLETED","conclusion":"FAILURE"},
        {"status":"COMPLETED","conclusion":"TIMED_OUT"},
        {"status":"COMPLETED","conclusion":"CANCELLED"},
        {"status":"COMPLETED","conclusion":"STARTUP_FAILURE"},
        {"status":"COMPLETED","conclusion":"STALE"},
        {"status":"COMPLETED","conclusion":"ACTION_REQUIRED"},
        {"status":"IN_PROGRESS","conclusion":"SUCCESS"},
        {"status":"COMPLETED","conclusion":null},
    ]});
    assert_eq!(
        check_summary(&rollup),
        "1 pass, 6 FAILED, 1 skipped, 1 neutral, 2 pending"
    );
    assert_eq!(
        check_summary(&json!({"statusCheckRollup":[{"status":"QUEUED"}]})),
        "1 pending"
    );
}

#[test]
fn dependency_report_cooldown_deduplicates_only_the_same_recent_report() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("nested/cache.txt");
    assert_eq!(read_cached_cooldown(&state), (String::new(), Utc::MIN));
    let report = |gate: &CooldownGate<'_>, fp| {
        context_if_new(
            gate,
            fp,
            "UserPromptSubmit",
            "Palette updates".into(),
            Some(ClientId::Claude),
        )
    };
    let empty = CooldownGate {
        state_path: Some(&state),
        last_fp: "",
        last_time: Utc::MIN,
        cooldown_minutes: 10,
    };
    assert_eq!(report(&empty, "report-one").message, "Palette updates");
    let (fingerprint, time) = read_cached_cooldown(&state);
    assert_eq!(fingerprint, "report-one");
    let recent = CooldownGate {
        last_fp: &fingerprint,
        last_time: time,
        ..empty
    };
    assert_eq!(report(&recent, "report-one").kind, HookResultKind::Silent);
    assert_eq!(report(&recent, "report-two").kind, HookResultKind::Context);
    let expired = CooldownGate {
        last_time: Utc::now() - nhm_core::clock::Duration::from_mins(20),
        ..recent
    };
    assert_eq!(report(&expired, "report-one").kind, HookResultKind::Context);
    fs::write(&state, "one-line-only").unwrap();
    assert_eq!(read_cached_cooldown(&state), (String::new(), Utc::MIN));
    fs::write(&state, "report-two\nnot a timestamp\n").unwrap();
    assert_eq!(
        read_cached_cooldown(&state),
        ("report-two".into(), Utc::MIN)
    );
}

#[test]
fn regression_ci165_bot_checks() {
    let value = json!({"statusCheckRollup":[{"state":"SUCCESS"},{"status":"COMPLETED","conclusion":"SKIPPED"},{"status":"COMPLETED","conclusion":"NEUTRAL"},{"state":"ERROR"},{"state":"future"}]});
    assert_eq!(
        check_summary(&value),
        "1 pass, 1 FAILED, 1 skipped, 1 neutral, 1 pending"
    );
}
