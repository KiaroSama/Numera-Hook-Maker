use std::{env, fs, process::Command};

use chrono::{Duration, Utc};
use nhm_hooks::session_summary_check::generation::{
    get_generation_record, observe_generation_summary, publish_generation_summary,
};
use nhm_protocol::{
    receipts::{complete_stop_gate_receipt, get_required_stop_gates, start_stop_gate_receipt},
    task_identity::register_user_task_boundary,
};
use serde_json::{Value, json};

const GATE: &str = "Git-Sync-Check";

fn payload(root: &std::ffi::OsStr, session: &str) -> Value {
    let mut payload = json!({
        "cwd": root.to_str().unwrap(),
        "session_id": session,
        "turn_id": "turn1",
        "hook_event_name": "UserPromptSubmit",
        "prompt": "Inspect the current task",
        "last_assistant_message": "**DONE: implemented and checked**\n\n\n**REMAINING: none**"
    });
    register_user_task_boundary(&mut payload);
    payload["hook_event_name"] = json!("Stop");
    payload
}

fn receipt(payload: &Value, blocked: bool) {
    let handle = start_stop_gate_receipt(payload, GATE).expect("record fixture verdict");
    complete_stop_gate_receipt(Some(&handle), blocked);
}

fn check_generation_lifecycle(root: &std::ffi::OsStr) {
    let since = Utc::now() - Duration::seconds(1);
    let same_task = payload(root, "promotion");
    let sibling = payload(root, "sibling");
    assert_ne!(
        nhm_protocol::receipts::get_stop_receipt_scope(Some(&same_task)),
        nhm_protocol::receipts::get_stop_receipt_scope(Some(&sibling)),
    );
    receipt(&sibling, false);
    observe_generation_summary(&same_task, Some(since));
    let initial = get_generation_record(&same_task).unwrap();
    assert_eq!(initial["state"], "validating");
    assert_eq!(initial["publication"]["ready"], false);
    assert!(
        initial["publication"]["failure"]
            .as_str()
            .unwrap()
            .contains("Git-Sync-Check:no-receipt")
    );
    let replay = publish_generation_summary(&same_task, false, &[]);
    assert!(replay.already_published && !replay.published && !replay.revalidated);
    assert_eq!(get_generation_record(&same_task).unwrap(), initial);

    receipt(&same_task, false);
    observe_generation_summary(&same_task, Some(since));
    let settled = get_generation_record(&same_task).unwrap();
    assert_eq!(settled["state"], "finalized");
    assert_eq!(settled["publication"]["ready"], true);
    assert_eq!(settled["publication"]["at"], initial["publication"]["at"]);
    assert_eq!(
        settled["publication"]["firstFailure"],
        initial["publication"]["failure"],
    );
    observe_generation_summary(&same_task, Some(since));
    assert_eq!(get_generation_record(&same_task).unwrap(), settled);

    let blocked = payload(root, "blocked");
    receipt(&blocked, true);
    receipt(&blocked, false);
    observe_generation_summary(&blocked, Some(since));
    let blocked_record = get_generation_record(&blocked).unwrap();
    assert_eq!(blocked_record["state"], "validating");
    assert_eq!(blocked_record["publication"]["ready"], false);
    assert!(
        blocked_record["publication"]["failure"]
            .as_str()
            .unwrap()
            .contains("Git-Sync-Check:block")
    );
}

#[test]
fn rust_installer_stop_commands_register_managed_receipt_gates() {
    const CHILD: &str = "NHM_RECEIPT_REGISTRATION_FIXTURE";
    if let Some(root) = env::var_os(CHILD) {
        let registration = get_required_stop_gates(&json!({
            "cwd": root.to_str().unwrap(), "hook_event_name": "Stop"
        }));
        assert!(registration.known);
        assert!(registration.observer, "{registration:?}");
        assert_eq!(registration.gates, [GATE]);
        check_generation_lifecycle(&root);
        return;
    }
    let root = tempfile::tempdir().unwrap();
    let config = root.path().join(".claude");
    fs::create_dir(&config).unwrap();
    fs::write(
        config.join("settings.local.json"),
        json!({"hooks":{"Stop":[{"hooks":[
            {"type":"command","command":"\"/fixture/bin/Numera Hook Maker\" hook Git-Sync-Check --client claude"},
            {"type":"command","command":"\"/fixture/bin/Numera Hook Maker\" hook Session-Summary-Check --client claude"}
        ]}]}}).to_string(),
    ).unwrap();
    let result = Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "rust_installer_stop_commands_register_managed_receipt_gates",
            "--nocapture",
        ])
        .env(CHILD, root.path())
        .env("NHM_CLIENT", "claude")
        .env("CLAUDE_PROJECT_DIR", root.path())
        .env("HOME", root.path())
        .env("LOCALAPPDATA", root.path())
        .env("USERPROFILE", root.path())
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
}
