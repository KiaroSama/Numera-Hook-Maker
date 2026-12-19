use super::*;

fn entries(path: &Path) -> Vec<Value> {
    fs::read_to_string(path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line.split_once("[AUDIT] ").unwrap().1).unwrap())
        .collect()
}

#[test]
fn explicit_audit_appends_correlated_events_without_touching_default_directory() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("audit.log");
    let mut first = ManagementAuditSession::start(dir.path(), "sample", Some(&path));
    assert_eq!(first.log_path(), Some(path.as_path()));
    first.write_component("inventory", "ok", "read complete");
    first.write_event("summary", json!({"details":["first\nsecond", 7, false]}));
    let _second = ManagementAuditSession::start(dir.path(), "sample", Some(&path));
    assert!(!dir.path().join("logs").exists());

    let rows = entries(&path);
    assert_eq!(rows.len(), 4);
    assert_eq!(rows[0]["event"], "execution");
    assert_eq!(rows[0]["data"]["tool"], "sample");
    assert_eq!(rows[0]["data"]["identity"]["runId"], rows[0]["runId"]);
    assert_eq!(rows[0]["data"]["identity"]["processId"], std::process::id());
    assert_eq!(rows[1]["runId"], rows[0]["runId"]);
    assert_eq!(
        rows[1]["data"],
        json!({"component":"inventory","status":"ok","reason":"read complete"})
    );
    assert_eq!(rows[2]["runId"], rows[0]["runId"]);
    assert_eq!(
        rows[2]["data"]["details"],
        json!(["first second", 7, false])
    );
    assert_ne!(rows[3]["runId"], rows[0]["runId"]);
}

#[test]
fn allocator_never_overwrites_a_previous_log_and_checks_directory_errors() {
    let dir = tempfile::tempdir().unwrap();
    let logs = dir.path().join("nested").join("logs");
    let first = allocate_log_file(&logs, "Inventory").unwrap();
    fs::write(&first, "retain earlier audit").unwrap();
    let second = allocate_log_file(&logs, "Inventory").unwrap();
    assert_ne!(first, second);
    assert_eq!(fs::read_to_string(first).unwrap(), "retain earlier audit");
    assert_eq!(fs::metadata(&second).unwrap().len(), 0);
    assert!(allocate_log_file(&second, "Inventory").is_err());
}

#[test]
fn unavailable_audit_is_nonfatal_and_warns_only_once_per_session() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("uncreated").join("audit.log");
    let mut session = ManagementAuditSession::start(dir.path(), "sample", Some(&path));
    assert!(session.warned);
    assert!(!path.exists());
    fs::create_dir(path.parent().unwrap()).unwrap();
    session.write_component("inventory", "ok", "later write");
    let rows = entries(&path);
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["data"]["reason"], "later write");
}

#[test]
fn audit_preserves_unicode_boundary_and_limits_nested_data() {
    let sample = format!("{}💬rest", "x".repeat(2047));
    assert_eq!(
        sanitize_audit_text(&sample),
        format!("{}[TRUNCATED]", "x".repeat(2047))
    );
    let mut inner = json!("deep value");
    for _ in 0..11 {
        inner = json!([inner]);
    }
    let sanitized = sanitize_audit_value(inner, 0);
    let mut node = &sanitized;
    for _ in 0..11 {
        node = &node[0];
    }
    assert_eq!(*node, "[TRUNCATED]");
    assert_eq!(sanitize_record_id("0123456789"), "0123456789");
    assert_eq!(sanitize_record_id("disc-0123456789"), "disc-0123456789");
    assert_eq!(sanitize_record_id("ordinary display label"), "unknown");
}
