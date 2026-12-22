use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use nhm_core::clock::{Duration, Utc};
use nhm_core::json_io::acquire_file_lock;
use nhm_protocol::client::ClientId;
use nhm_protocol::client_override::push_hook_client_override;
use nhm_protocol::delivery::{get_delivery_hash, invoke_delivery_claim};
use nhm_protocol::stop_ledger::{
    StopLedgerReadState, get_stop_agent_key, get_stop_correction_budget, get_stop_event_id,
    get_stop_ledger_keys, get_stop_ledger_path, get_stop_ledger_state, get_stop_project_key,
    get_stop_session_gate_history, get_stop_unresolved_history, invoke_stop_admission,
    new_stop_ledger_document, remove_retired_stop_chains, resolve_stop_chain,
    test_stop_ledger_writable, test_stop_stand_down_ledger,
};
use nhm_protocol::task_identity::{
    add_task_block_fingerprint, get_current_user_task_identity, get_task_prompt_fingerprint,
    get_task_scope, read_task_identity_record, register_task_continuation,
    register_user_task_boundary,
};
use serde_json::{Map, Value, json};
use tempfile::tempdir;

#[path = "../../nhm-core/tests/support/isolated.rs"]
mod isolated;

fn run_isolated(test_name: &str, sentinel: &str, root: &Path, extra_env: &[(&str, &str)]) {
    let mut cmd = isolated::command(test_name, sentinel, root);
    cmd.env_remove("HOOKMAKER_STOP_CORRECTION_BUDGET");
    isolated::run(cmd, extra_env);
}

#[test]
fn w6_task_identity_error_capacity_and_edge_branches() {
    const CHILD: &str = "NHM_W6_TASK_ID";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let cwd = proj.to_string_lossy().into_owned();
        let _cg = push_hook_client_override(Some(ClientId::OpenCode));

        let make_ev = |event: &str, session: &str, prompt: &str, turn: Option<&str>| {
            let mut v = json!({"hook_event_name": event, "cwd": cwd, "session_id": session});
            if !prompt.is_empty() {
                v["prompt"] = json!(prompt);
            }
            if let Some(t) = turn {
                v["turn_id"] = json!(t);
            }
            v
        };
        let make_rec =
            |sess: &str, client: &str, task: &str, phase: &str, fps: Value, turns: Value| {
                json!({
                    "schema": 2,
                    "sessionId": sess,
                    "client": client,
                    "taskId": task,
                    "dispatchId": "d1",
                    "promptFingerprint": "fp",
                    "phase": phase,
                    "blockFingerprints": fps,
                    "turnIds": turns
                })
            };

        // Missing scope on UserPromptSubmit sets identity-unavailable; on Stop it returns early.
        let mut no_scope_submit =
            json!({"hook_event_name": "UserPromptSubmit", "cwd": cwd, "prompt": "hi"});
        register_user_task_boundary(&mut no_scope_submit);
        assert_eq!(
            no_scope_submit["hookmaker_identity_error"],
            "identity-unavailable"
        );
        let mut no_scope_stop = json!({"hook_event_name": "Stop", "cwd": cwd});
        register_user_task_boundary(&mut no_scope_stop);
        assert!(no_scope_stop.get("hookmaker_identity_error").is_none());

        // Oversized session_id (> 64 KiB) fails post-write validation cleanly.
        let huge_sess = "s".repeat(70_000);
        let mut huge_inp = make_ev(
            "UserPromptSubmit",
            &huge_sess,
            "oversized session",
            Some("t1"),
        );
        register_user_task_boundary(&mut huge_inp);
        assert_eq!(
            huge_inp["hookmaker_identity_error"],
            "mutation-invalid-or-capacity"
        );

        // Record validation edge cases via read_task_identity_record.
        let edge_file = root.join("edge.json");
        let valid_no_started = make_rec(
            "s-edge",
            "opencode",
            "t-edge",
            "stopped",
            json!([]),
            json!([]),
        );
        fs::write(&edge_file, valid_no_started.to_string()).unwrap();
        let parsed = read_task_identity_record(&edge_file).unwrap();
        assert_eq!(parsed.phase, "stopped");
        assert!(parsed.started_utc.is_empty());

        let too_many_turns: Vec<String> = (0..33).map(|i| format!("turn-{i}")).collect();
        let mut bad_schema = make_rec("s", "opencode", "t", "working", json!([]), json!([]));
        bad_schema["schema"] = json!("2");
        for bad in [
            bad_schema,
            make_rec("   ", "opencode", "t", "working", json!([]), json!([])),
            make_rec("s", "opencode", "   ", "working", json!([]), json!([])),
            make_rec(
                "s",
                "opencode",
                "t",
                "working",
                json!(["x".repeat(257)]),
                json!([]),
            ),
            make_rec(
                "s",
                "opencode",
                "t",
                "working",
                json!([]),
                json!(too_many_turns),
            ),
        ] {
            fs::write(&edge_file, bad.to_string()).unwrap();
            assert!(read_task_identity_record(&edge_file).is_none());
        }
        fs::write(&edge_file, [0xFF_u8, 0xFE_u8]).unwrap();
        assert!(read_task_identity_record(&edge_file).is_none());

        // Mismatched session_id and client fail closed for both lookup and update.
        let s_mismatch = "s-mismatch";
        let scope_m = get_task_scope(Some(&json!({"cwd": cwd, "session_id": s_mismatch}))).unwrap();
        let path_m = PathBuf::from(&scope_m.path);
        fs::create_dir_all(path_m.parent().unwrap()).unwrap();
        for (rec_sess, rec_client) in [("other-session", "opencode"), (s_mismatch, "claude")] {
            let rec = make_rec(
                rec_sess,
                rec_client,
                "t-m",
                "working",
                json!([]),
                json!(["d1"]),
            );
            fs::write(&path_m, rec.to_string()).unwrap();
            let mut inp = make_ev("UserPromptSubmit", s_mismatch, "try update", Some("d2"));
            assert!(get_current_user_task_identity(&inp).degraded);
            register_user_task_boundary(&mut inp);
            assert_eq!(inp["hookmaker_identity_error"], "persistence-failed");
        }

        // Unsupported schema returns "unsupported" on update.
        fs::write(&path_m, json!({"schema": 99}).to_string()).unwrap();
        let mut unsup_inp = make_ev("UserPromptSubmit", s_mismatch, "try unsup", Some("d3"));
        register_user_task_boundary(&mut unsup_inp);
        assert_eq!(unsup_inp["hookmaker_identity_error"], "unsupported");

        // Lock path created as a directory forces acquire_file_lock failure.
        let s_lock = "s-lockfail";
        let scope_l = get_task_scope(Some(&json!({"cwd": cwd, "session_id": s_lock}))).unwrap();
        let lock_dir = format!("{}.lock", scope_l.path);
        fs::create_dir_all(&lock_dir).unwrap();
        let mut lock_inp = make_ev("UserPromptSubmit", s_lock, "locked", Some("t1"));
        register_user_task_boundary(&mut lock_inp);
        assert_eq!(lock_inp["hookmaker_identity_error"], "persistence-failed");
        let _ = fs::remove_dir_all(lock_dir);

        // Task turn capacity limit (32 turn_ids) when replaying a valid continuation receipt.
        let s_turn = "s-turncap";
        let scope_t = get_task_scope(Some(&json!({"cwd": cwd, "session_id": s_turn}))).unwrap();
        let full_turns: Vec<String> = (0..32).map(|i| format!("t-{i}")).collect();
        let replay_fp = get_task_prompt_fingerprint("replay under full turns");
        let full_rec = make_rec(
            s_turn,
            "opencode",
            "task-full",
            "working",
            json!([replay_fp]),
            json!(full_turns),
        );
        fs::write(&scope_t.path, full_rec.to_string()).unwrap();
        let mut over_turn = make_ev(
            "UserPromptSubmit",
            s_turn,
            "replay under full turns",
            Some("t-32"),
        );
        register_user_task_boundary(&mut over_turn);
        assert_eq!(over_turn["hookmaker_identity_error"], "capacity");

        // Empty turn_id lifecycle, idempotency, Stop mismatch/empty, bare token, legacy replay.
        let s_flow = "s-flow";
        let scope_f = get_task_scope(Some(&json!({"cwd": cwd, "session_id": s_flow}))).unwrap();
        let path_f = PathBuf::from(&scope_f.path);
        let mut submit_empty_turn = make_ev("UserPromptSubmit", s_flow, "empty turn task", None);
        register_user_task_boundary(&mut submit_empty_turn);
        let id1 = get_current_user_task_identity(&submit_empty_turn);
        assert!(!id1.degraded);
        assert!(
            read_task_identity_record(&path_f)
                .unwrap()
                .turn_ids
                .is_empty()
        );

        register_user_task_boundary(&mut submit_empty_turn);
        assert_eq!(
            get_current_user_task_identity(&submit_empty_turn).task_id,
            id1.task_id
        );

        let mut submit_new = make_ev("UserPromptSubmit", s_flow, "brand new task", Some("turn-a"));
        register_user_task_boundary(&mut submit_new);
        let id2 = get_current_user_task_identity(&submit_new);
        assert_ne!(id2.task_id, id1.task_id);

        let mut stop_wrong_turn = make_ev("Stop", s_flow, "", Some("turn-other"));
        register_user_task_boundary(&mut stop_wrong_turn);
        assert_eq!(read_task_identity_record(&path_f).unwrap().phase, "working");

        let mut stop_empty_turn = make_ev("Stop", s_flow, "", None);
        register_user_task_boundary(&mut stop_empty_turn);
        assert_eq!(read_task_identity_record(&path_f).unwrap().phase, "stopped");

        add_task_block_fingerprint(&submit_new, "legacy-once");
        add_task_block_fingerprint(&submit_new, "legacy-once");
        assert_eq!(
            read_task_identity_record(&path_f)
                .unwrap()
                .block_fingerprints
                .len(),
            1
        );
        let bad_cont = register_task_continuation(&submit_new, "   \r\n", true);
        assert!(!bad_cont.ok);
        assert_eq!(bad_cont.state, "identity-unavailable");
        assert!(bad_cont.text.is_none());

        let mut legacy_replay = make_ev("UserPromptSubmit", s_flow, "legacy-once", Some("turn-b"));
        register_user_task_boundary(&mut legacy_replay);
        assert_eq!(
            get_current_user_task_identity(&legacy_replay).task_id,
            id2.task_id
        );
        let mut rec_tok = read_task_identity_record(&path_f).unwrap();
        assert_eq!(rec_tok.phase, "working");
        assert!(rec_tok.block_fingerprints.is_empty());

        let bare_tok = "0123456789abcdef0123456789abcdef";
        rec_tok.block_fingerprints.push(format!("token:{bare_tok}"));
        fs::write(&path_f, serde_json::to_string(&rec_tok).unwrap()).unwrap();
        let tok_prompt = format!("[HOOKMAKER-CORRECTION:{bare_tok}]");
        let mut tok_replay = make_ev("UserPromptSubmit", s_flow, &tok_prompt, Some("turn-c"));
        register_user_task_boundary(&mut tok_replay);
        assert_eq!(
            get_current_user_task_identity(&tok_replay).task_id,
            id2.task_id
        );
        assert!(
            read_task_identity_record(&path_f)
                .unwrap()
                .block_fingerprints
                .is_empty()
        );

        let unk_prompt = "[HOOKMAKER-CORRECTION:fedcba9876543210fedcba9876543210]\nnew";
        let mut unk_tok = make_ev("UserPromptSubmit", s_flow, unk_prompt, Some("turn-d"));
        register_user_task_boundary(&mut unk_tok);
        assert_ne!(
            get_current_user_task_identity(&unk_tok).task_id,
            id2.task_id
        );
        return;
    }
    let dir = tempdir().unwrap();
    run_isolated(
        "w6_task_identity_error_capacity_and_edge_branches",
        CHILD,
        dir.path(),
        &[],
    );
}

#[test]
fn w6_stop_ledger_budget_validation_locks_and_admission_edges() {
    const CHILD: &str = "NHM_W6_STOP_LEDGER";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let cwd = proj.to_string_lossy().into_owned();
        let _cg = push_hook_client_override(Some(ClientId::OpenCode));

        #[cfg(windows)]
        assert_eq!(
            get_stop_project_key("./a/b/../c"),
            get_stop_project_key("a/c")
        );
        assert_eq!(get_stop_project_key("   "), get_stop_project_key(""));
        assert!(!get_stop_project_key(".").is_empty());
        assert!(!get_stop_project_key("..").is_empty());
        let fallback_agent = json!({
            "hook_event_name": "SubagentStop",
            "agent_transcript_path": "   ",
            "agent_id": "sub-42"
        });
        assert!(get_stop_agent_key(&fallback_agent).starts_with("a:"));
        let blank_main = json!({
            "hook_event_name": "Stop",
            "agent_transcript_path": "  ",
            "agent_id": "  "
        });
        assert_eq!(get_stop_agent_key(&blank_main), "main");

        assert!(!test_stop_ledger_writable(Path::new("")));
        let blocker_file = root.join("blocker");
        fs::write(&blocker_file, "x").unwrap();
        assert!(!test_stop_ledger_writable(
            &blocker_file.join("ledger.json")
        ));

        let val_path = root.join("validate.json");
        let padded = json!({"version": " 1 ", "chains": {}, "entries": {}, "unresolved": {}});
        fs::write(&val_path, padded.to_string()).unwrap();
        assert_eq!(
            get_stop_ledger_state(&val_path).state,
            StopLedgerReadState::Valid
        );
        for bad in [
            json!({"chains": {}, "entries": {}, "unresolved": {}}),
            json!({"version": true, "chains": {}, "entries": {}, "unresolved": {}}),
            json!({"version": 1.5, "chains": {}, "entries": {}, "unresolved": {}}),
            json!({"version": 1, "chains": {}, "unresolved": {}}),
            json!({"version": 1, "chains": {"k": {"id": "a", "blocks": "nope"}}, "entries": {}, "unresolved": {}}),
            json!({"version": 1, "chains": {"k": {"id": "a", "blocks": -1}}, "entries": {}, "unresolved": {}}),
        ] {
            fs::write(&val_path, bad.to_string()).unwrap();
            assert_eq!(
                get_stop_ledger_state(&val_path).state,
                StopLedgerReadState::Corrupt
            );
        }
        fs::write(&val_path, [0xFF_u8, 0xFE_u8]).unwrap();
        assert_eq!(
            get_stop_ledger_state(&val_path).state,
            StopLedgerReadState::Corrupt
        );

        let now_ts = Utc::now().to_rfc3339();
        let old_ts = (Utc::now() - Duration::from_hours(720)).to_rfc3339();
        let mut full_entries = Map::new();
        for i in 0..4097 {
            full_entries.insert(format!("e{i}"), json!({"blockedUtc": now_ts}));
        }
        let over_cap = json!({"version": 1, "chains": {}, "entries": Value::Object(full_entries.clone()), "unresolved": {}});
        fs::write(&val_path, over_cap.to_string()).unwrap();
        assert_eq!(
            get_stop_ledger_state(&val_path).state,
            StopLedgerReadState::Corrupt
        );

        let mut retire_doc = json!({
            "version": 1,
            "chains": {
                "c|s-mix|main": {"id": "1", "blocks": 1, "eventUtc": old_ts},
                "no-pipe-key": {"id": "2", "blocks": 0, "eventUtc": "not-a-timestamp"}
            },
            "entries": {
                "c|s-mix|main|H": {"blockedUtc": now_ts},
                "c|s-explicit|main|H": {"session": "s-keep", "blockedUtc": old_ts}
            },
            "unresolved": {}
        });
        remove_retired_stop_chains(&mut retire_doc, "s-keep").unwrap();
        assert!(
            retire_doc["chains"]
                .as_object()
                .unwrap()
                .contains_key("c|s-mix|main")
        );
        assert!(
            retire_doc["chains"]
                .as_object()
                .unwrap()
                .contains_key("no-pipe-key")
        );
        assert!(
            retire_doc["entries"]
                .as_object()
                .unwrap()
                .contains_key("c|s-explicit|main|H")
        );

        assert!(resolve_stop_chain(&mut json!([]), "ck", false, "t:1").is_err());
        let mut empty_id_doc = json!({
            "version": 1,
            "chains": {"ck": {"id": "  ", "blocks": 1, "event": "t:1"}},
            "entries": {},
            "unresolved": {}
        });
        let rotated = resolve_stop_chain(&mut empty_id_doc, "ck", true, "t:1").unwrap();
        assert!(!rotated["id"].as_str().unwrap().trim().is_empty());

        let mut task_inp = json!({
            "hook_event_name": "UserPromptSubmit",
            "cwd": cwd,
            "session_id": "s-task-stop",
            "prompt": "do work",
            "turn_id": "t1"
        });
        register_user_task_boundary(&mut task_inp);
        assert!(get_stop_event_id(&task_inp).starts_with("t:"));
        assert!(!test_stop_stand_down_ledger(&task_inp, "GateA", true));

        let lp = get_stop_ledger_path(&cwd).unwrap();
        let stop_inp = json!({"hook_event_name": "Stop", "cwd": cwd, "session_id": "s-adm-w6"});
        let lock_dir = format!("{}.lock", lp.display());
        fs::create_dir_all(&lock_dir).unwrap();
        let lock_fail = invoke_stop_admission(&stop_inp, "GateA", false, "fp-1");
        assert!(!lock_fail.admitted && lock_fail.degraded);
        assert_eq!(lock_fail.reason, "persistence-failed");
        let _ = fs::remove_dir_all(lock_dir);

        {
            let _held = acquire_file_lock(&lp, 500).unwrap();
            let busy = invoke_stop_admission(&stop_inp, "GateA", false, "fp-1");
            assert!(!busy.admitted && busy.degraded);
            assert_eq!(busy.reason, "busy");
        }

        let unsup_doc = json!({"version": 2, "chains": {}, "entries": {}, "unresolved": {}});
        fs::write(&lp, unsup_doc.to_string()).unwrap();
        let unsup = invoke_stop_admission(&stop_inp, "GateA", false, "fp-1");
        assert!(!unsup.admitted && unsup.degraded);
        assert_eq!(unsup.reason, "ledger-unsupported");

        full_entries.remove("e4096");
        let cap_doc = json!({"version": 1, "chains": {}, "entries": Value::Object(full_entries), "unresolved": {}});
        fs::write(&lp, cap_doc.to_string()).unwrap();
        let cap_fail = invoke_stop_admission(&stop_inp, "CapGate", false, "fp-cap");
        assert!(!cap_fail.admitted && cap_fail.degraded);
        assert_eq!(cap_fail.reason, "mutation-invalid-or-capacity");

        fs::write(&lp, new_stop_ledger_document().to_string()).unwrap();
        assert!(invoke_stop_admission(&stop_inp, "GateA", false, "fp-1").admitted);
        let keys = get_stop_ledger_keys(&stop_inp, "GateA");
        assert!(!test_stop_stand_down_ledger(&stop_inp, "GateB", true));

        let dup_empty_fp = invoke_stop_admission(&stop_inp, "GateA", true, "");
        assert!(!dup_empty_fp.admitted);
        assert_eq!(dup_empty_fp.reason, "already-claimed");

        let mut doc = get_stop_ledger_state(&lp).doc;
        doc["entries"][keys.entry_key.as_str()]["finding"] = json!("");
        fs::write(&lp, doc.to_string()).unwrap();
        let dup_empty_rec = invoke_stop_admission(&stop_inp, "GateA", true, "fp-new");
        assert!(!dup_empty_rec.admitted);
        assert_eq!(dup_empty_rec.reason, "already-claimed");

        doc["entries"][keys.entry_key.as_str()]["event"] = json!("other-event");
        fs::write(&lp, doc.to_string()).unwrap();
        assert!(invoke_stop_admission(&stop_inp, "GateA", true, "fp-new").admitted);

        let mut doc2 = get_stop_ledger_state(&lp).doc;
        doc2["entries"][keys.entry_key.as_str()]["chain"] = json!("other-chain");
        doc2["chains"][keys.chain_key.as_str()]["blocks"] = json!(1);
        fs::write(&lp, doc2.to_string()).unwrap();
        assert!(!test_stop_stand_down_ledger(&stop_inp, "GateA", true));
        assert!(invoke_stop_admission(&stop_inp, "GateA", true, "fp-new").admitted);

        let mut doc3 = get_stop_ledger_state(&lp).doc;
        doc3["chains"][keys.chain_key.as_str()]["blocks"] = json!(6);
        fs::write(&lp, doc3.to_string()).unwrap();
        assert!(test_stop_stand_down_ledger(
            &stop_inp,
            "GateNeverSeen",
            true
        ));

        let mut unresolved = Map::new();
        unresolved.insert("null-row".to_owned(), Value::Null);
        unresolved.insert(
            "blank-hook".to_owned(),
            json!({"hook": "  ", "reason": "blocked", "lastUtc": now_ts, "session": "s-hist"}),
        );
        for i in 0..45 {
            unresolved.insert(
                format!("r-{i}"),
                json!({"hook": format!("Hook{i}"), "reason": "blocked", "lastUtc": now_ts, "session": "s-hist"}),
            );
        }
        let hist_doc = json!({"version": 1, "chains": {}, "entries": {}, "unresolved": Value::Object(unresolved)});
        fs::write(&lp, hist_doc.to_string()).unwrap();
        assert_eq!(get_stop_unresolved_history(&cwd, "s-hist").len(), 40);
        let gates = get_stop_session_gate_history(&cwd, "s-hist");
        assert!(gates.iter().all(|g| !g.trim().is_empty()) && !gates.is_empty());
        return;
    }
    let dir = tempdir().unwrap();
    run_isolated(
        "w6_stop_ledger_budget_validation_locks_and_admission_edges",
        CHILD,
        dir.path(),
        &[],
    );
}

#[test]
fn w6_stop_ledger_budget_env_and_unwritable_state_dir() {
    const CHILD: &str = "NHM_W6_STOP_ENV";
    if let Some(mode) = env::var_os(CHILD) {
        match mode.to_string_lossy().as_ref() {
            "valid" => assert_eq!(get_stop_correction_budget(), 12),
            "min" => assert_eq!(get_stop_correction_budget(), 1),
            "max" => assert_eq!(get_stop_correction_budget(), 50),
            "invalid" => assert_eq!(get_stop_correction_budget(), 6),
            "unwritable" => {
                let _cg = push_hook_client_override(Some(ClientId::OpenCode));
                let inp = json!({"hook_event_name": "Stop", "cwd": "c:/fake/proj", "session_id": "s-unw"});
                assert!(test_stop_stand_down_ledger(&inp, "GateU", true));
                let res = invoke_stop_admission(&inp, "GateU", false, "fp-u");
                assert!(!res.admitted && res.degraded);
                assert_eq!(res.reason, "persistence-failed");
            }
            other => panic!("unexpected mode: {other}"),
        }
        return;
    }

    let dir = tempdir().unwrap();
    let blocker = dir.path().join("file-as-localappdata");
    fs::write(&blocker, "not-a-dir").unwrap();
    let blocker_str = blocker.to_string_lossy().into_owned();

    for (mode, env_key, env_val) in [
        ("valid", "HOOKMAKER_STOP_CORRECTION_BUDGET", " 12 "),
        ("min", "HOOKMAKER_STOP_CORRECTION_BUDGET", "1"),
        ("max", "HOOKMAKER_STOP_CORRECTION_BUDGET", "50"),
        ("invalid", "HOOKMAKER_STOP_CORRECTION_BUDGET", "0"),
        ("invalid", "HOOKMAKER_STOP_CORRECTION_BUDGET", "51"),
        ("invalid", "HOOKMAKER_STOP_CORRECTION_BUDGET", "abc"),
        ("unwritable", "LOCALAPPDATA", blocker_str.as_str()),
    ] {
        let mut cmd = Command::new(env::current_exe().unwrap());
        cmd.args([
            "--exact",
            "w6_stop_ledger_budget_env_and_unwritable_state_dir",
            "--nocapture",
        ])
        .env(CHILD, mode)
        .env("HOME", dir.path().join("home"))
        .env("USERPROFILE", dir.path().join("home"))
        .env("LOCALAPPDATA", dir.path().join("localdata"))
        .env("XDG_DATA_HOME", dir.path().join("xdgdata"))
        .env_remove("HOOKMAKER_STOP_CORRECTION_BUDGET")
        .env(env_key, env_val);
        let out = cmd.output().unwrap();
        assert!(
            out.status.success(),
            "mode={mode} failed:\nstdout={}\nstderr={}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
}

#[test]
fn w6_delivery_claim_capacity_lock_and_invalid_tick_branches() {
    let dir = tempdir().unwrap();
    let claim_path = dir.path().join("claims.json");

    let persist = invoke_delivery_claim(&claim_path, "actor-persist", "fp-p", -1, false).unwrap();
    assert!(persist.ok && persist.admitted);
    let raw: Value = serde_json::from_str(&fs::read_to_string(&claim_path).unwrap()).unwrap();
    let key = get_delivery_hash("actor-persist");
    assert_eq!(raw["entries"][key.as_str()]["expiresTicks"], "0");

    let dir_target = dir.path().join("dir-target");
    fs::create_dir_all(&dir_target).unwrap();
    let dir_res = invoke_delivery_claim(&dir_target, "actor-d", "fp-d", 10, false).unwrap();
    assert!(!dir_res.ok && dir_res.reason == "state-unavailable");

    let locked_path = dir.path().join("locked-claims.json");
    fs::create_dir_all(format!("{}.lock", locked_path.display())).unwrap();
    let lock_res = invoke_delivery_claim(&locked_path, "actor-l", "fp-l", 10, false).unwrap();
    assert!(!lock_res.ok && lock_res.reason == "state-unavailable");

    let big_path = dir.path().join("big-claims.json");
    fs::write(&big_path, vec![b' '; 1_048_577]).unwrap();
    let big_res = invoke_delivery_claim(&big_path, "actor-b", "fp-b", 10, false).unwrap();
    assert!(!big_res.ok && big_res.reason == "capacity");

    let bad_path = dir.path().join("bad-claims.json");
    let valid_fp = get_delivery_hash("fp");
    let now_ticks = 621_355_968_000_000_000_i64 + Utc::now().timestamp() * 10_000_000;
    let future_ticks = now_ticks + 600 * 10_000_000;
    let bad_entry = |reserved: String, expires: String| {
        let mut m = Map::new();
        m.insert(
            key.clone(),
            json!({"fingerprint": valid_fp.as_str(), "reservedTicks": reserved, "expiresTicks": expires}),
        );
        json!({"schema": 1, "entries": Value::Object(m)})
    };
    for doc in [
        json!({"schema": 1}),
        bad_entry("abc".to_owned(), "0".to_owned()),
        bad_entry(now_ticks.to_string(), "abc".to_owned()),
        bad_entry("0".to_owned(), "0".to_owned()),
        bad_entry(future_ticks.to_string(), "0".to_owned()),
        bad_entry(now_ticks.to_string(), (now_ticks - 10).to_string()),
    ] {
        fs::write(&bad_path, doc.to_string()).unwrap();
        let res = invoke_delivery_claim(&bad_path, "actor-bad", "fp", 10, false).unwrap();
        assert!(!res.ok);
        assert_eq!(res.reason, "invalid-state");
    }

    let cap_path = dir.path().join("cap-claims.json");
    let mut entries = Map::new();
    for i in 0..1024 {
        entries.insert(
            get_delivery_hash(&format!("k-{i}")),
            json!({"fingerprint": valid_fp.as_str(), "reservedTicks": now_ticks.to_string(), "expiresTicks": "0"}),
        );
    }
    let at_cap_doc = json!({"schema": 1, "entries": Value::Object(entries.clone())});
    fs::write(&cap_path, at_cap_doc.to_string()).unwrap();
    let at_cap = invoke_delivery_claim(&cap_path, "brand-new-actor", "fp", 10, false).unwrap();
    assert!(!at_cap.ok);
    assert_eq!(at_cap.reason, "capacity");

    entries.insert(
        get_delivery_hash("k-1024"),
        json!({"fingerprint": valid_fp.as_str(), "reservedTicks": now_ticks.to_string(), "expiresTicks": "0"}),
    );
    let over_cap_doc = json!({"schema": 1, "entries": Value::Object(entries)});
    fs::write(&cap_path, over_cap_doc.to_string()).unwrap();
    let over_cap = invoke_delivery_claim(&cap_path, "k-0", "fp", 10, true).unwrap();
    assert!(!over_cap.ok);
    assert_eq!(over_cap.reason, "capacity");
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;

#[test]
fn regression_fleet_delivery_and_bridge() {
    use nhm_protocol::bridge::{translate_antigravity_to_claude, translate_opencode_to_claude};
    use nhm_protocol::client::{HookInput, HookOutput, HookResultKind, deliver_hook_result};
    use nhm_protocol::receipts::parse_native_hook_command;
    const CHILD: &str = "NHM_FLEET_DELIVERY_BRIDGE";
    if let Some(root) = child_root::resolve(CHILD) {
        let _cg = push_hook_client_override(Some(ClientId::Codex));
        let root = Path::new(&root);
        let cwd = root.to_str().unwrap();
        let marker = root.join("marker.txt");
        let input = HookInput::from_value(
            json!({"cwd":cwd,"session_id":"delivery","hook_event_name":"UserPromptSubmit"}),
        )
        .unwrap();
        let output = HookOutput::new("UserPromptSubmit", HookResultKind::Context)
            .with_hook_name("Fixture")
            .with_message("new notification")
            .with_delivery_marker(Some((marker.clone(), "committed".into())));
        let failed = deliver_hook_result(&output, Some(&input), |_| {
            Err(std::io::Error::other("broken pipe"))
        });
        assert!(failed.is_err());
        assert!(!marker.exists());
        assert!(
            deliver_hook_result(&output, Some(&input), |_| Ok(()))
                .unwrap()
                .emitted
        );
        assert_eq!(fs::read_to_string(marker).unwrap(), "committed");
        assert!(
            !deliver_hook_result(&output, Some(&input), |_| panic!("proven duplicate wrote"))
                .unwrap()
                .emitted
        );
        let missing =
            HookInput::from_value(json!({"cwd":cwd,"hook_event_name":"UserPromptSubmit"})).unwrap();
        assert!(
            deliver_hook_result(&output, Some(&missing), |_| Ok(()))
                .unwrap()
                .degraded
        );
        let mut new_session = input;
        new_session.session_id = Some("new-session".into());
        assert!(
            deliver_hook_result(&output, Some(&new_session), |_| Ok(()))
                .unwrap()
                .emitted
        );

        let base = json!({"hookEventName":"PreInvocation","conversationId":"ag","invocationId":"one","lastUserInput":"hello"});
        assert!(
            !translate_antigravity_to_claude(&base, root)
                .unwrap()
                .deduped
        );
        assert!(
            translate_antigravity_to_claude(&base, root)
                .unwrap()
                .deduped
        );
        let mut next = base.clone();
        next["invocationId"] = json!("two");
        assert!(
            !translate_antigravity_to_claude(&next, root)
                .unwrap()
                .deduped
        );
        let mut unbound = next.clone();
        unbound.as_object_mut().unwrap().remove("conversationId");
        assert!(
            !translate_antigravity_to_claude(&unbound, root)
                .unwrap()
                .deduped
        );
        assert!(
            !translate_antigravity_to_claude(&unbound, root)
                .unwrap()
                .deduped
        );
        let stop = translate_opencode_to_claude(&json!({"hook":"Stop"}), root).unwrap();
        assert!(stop.payload.get("session_id").is_none());
        assert!(stop.payload.get("last_assistant_message").is_none());
        let stop = translate_opencode_to_claude(
            &json!({"hook":"Stop","sessionID":"default","lastAssistantMessage":""}),
            root,
        )
        .unwrap();
        assert_eq!(stop.payload["session_id"], "default");
        assert_eq!(stop.payload["last_assistant_message"], "");

        let registration = parse_native_hook_command(r#""C:/Program Files/Numera Hook Maker.exe" hook Speckit-Check --client codex --profile "Case A" --config-path "C:/a b/config.json" --record-id abcdef1234"#).unwrap().unwrap();
        assert_eq!(registration.hook, "Speckit-Check");
        assert_eq!(registration.profile.as_deref(), Some("Case A"));
        assert_eq!(registration.record_id.as_deref(), Some("abcdef1234"));
        assert!(
            parse_native_hook_command(
                "numera-hook-maker hook Speckit-Check --client codex --client claude"
            )
            .is_err()
        );
        assert!(
            parse_native_hook_command(
                "numera-hook-maker hook Speckit-Check --client codex --record-id invalid"
            )
            .is_err()
        );
        assert!(
            parse_native_hook_command(
                "numera-hook-maker hook Speckit-Check --client codex --profile"
            )
            .is_err()
        );
        assert!(
            parse_native_hook_command("echo numera-hook-maker hook Speckit-Check")
                .unwrap()
                .is_none()
        );

        let lower = get_stop_project_key(&format!("{cwd}/foo"));
        let upper = get_stop_project_key(&format!("{cwd}/Foo"));
        assert_eq!(lower == upper, cfg!(windows));
        return;
    }
    let root = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
    run_isolated(
        "regression_fleet_delivery_and_bridge",
        CHILD,
        root.path(),
        &[],
    );
}
