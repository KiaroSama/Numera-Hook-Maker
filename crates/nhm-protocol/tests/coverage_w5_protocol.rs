use std::env;
use std::path::PathBuf;
use std::process::Command;

use nhm_protocol::task_identity::{
    add_task_block_fingerprint, get_current_user_task_identity, get_task_prompt_fingerprint,
    get_task_scope, register_task_continuation, register_user_task_boundary,
};
use serde_json::json;
use tempfile::tempdir;

#[test]
fn w5_task_identity_boundary_continuation_and_degraded_paths() {
    const CHILD: &str = "NHM_W5_TASK_ID";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = PathBuf::from(sb);
        let proj = root.join("proj");
        std::fs::create_dir_all(&proj).unwrap();

        assert!(get_task_prompt_fingerprint("   ").is_empty());
        assert_eq!(get_task_prompt_fingerprint("hello world").len(), 64);
        assert!(get_task_scope(None).is_none());
        assert!(get_task_scope(Some(&json!({}))).is_none());

        let mut inp = json!({
            "hook_event_name": "UserPromptSubmit",
            "cwd": proj.to_string_lossy(),
            "session_id": "w5-task-sess",
            "prompt": "Build the Wave 5 coverage suite"
        });
        assert!(get_task_scope(Some(&inp)).is_some());

        register_user_task_boundary(&mut inp);
        let id = get_current_user_task_identity(&inp);
        assert!(!id.degraded);
        assert!(!id.task_id.is_empty());

        let mut stop_inp = inp.clone();
        stop_inp["hook_event_name"] = json!("Stop");
        register_user_task_boundary(&mut stop_inp);

        let cont = register_task_continuation(&inp, "First block reason", true);
        assert!(cont.ok, "state={}", cont.state);
        assert!(
            cont.text
                .as_deref()
                .is_some_and(|t| t.starts_with("[HOOKMAKER-CORRECTION:"))
        );

        add_task_block_fingerprint(&inp, "Second block reason");

        // Empty reason returns identity-unavailable.
        let bad = register_task_continuation(&inp, "   ", false);
        assert!(!bad.ok);
        assert_eq!(bad.state, "identity-unavailable");

        // Missing session/cwd returns degraded identity.
        let deg = get_current_user_task_identity(&json!({}));
        assert!(deg.degraded);
        return;
    }
    let dir = tempdir().unwrap();
    let out = Command::new(env::current_exe().unwrap())
        .args([
            "--exact",
            "w5_task_identity_boundary_continuation_and_degraded_paths",
            "--nocapture",
        ])
        .current_dir(dir.path())
        .env(CHILD, dir.path())
        .env("HOME", dir.path().join("home"))
        .env("USERPROFILE", dir.path().join("home"))
        .env("LOCALAPPDATA", dir.path().join("localdata"))
        .env("XDG_DATA_HOME", dir.path().join("xdgdata"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "stdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
