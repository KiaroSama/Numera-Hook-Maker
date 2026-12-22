use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_hooks::{
    speckit_check::{self, get_spec_kit_class_finding, test_spec_kit_typed_prompt},
    synapse_rules_check,
};
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use nhm_protocol::evidence::{TranscriptEventKind, TranscriptToolEvent};
use serde_json::{Value, json};
use tempfile::tempdir;

fn run_isolated(test_name: &str, env_var: &str, root: &Path) {
    let status = Command::new(env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(env_var, root)
        .env("NHM_CLIENT", "claude")
        .env("CLAUDE_PROJECT_DIR", root)
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("LOCALAPPDATA", root)
        .env("HOOKMAKER_ROOT", root)
        .output()
        .unwrap();
    assert!(
        status.status.success(),
        "{test_name} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&status.stdout),
        String::from_utf8_lossy(&status.stderr)
    );
}

fn write_hook_env(root: &Path, hook_name: &str, body: &str) {
    let path = root.join("hooks").join(hook_name).join(".env");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
}

fn write_jsonl(path: &Path, lines: &[Value]) {
    let mut text = String::new();
    for line in lines {
        text.push_str(&line.to_string());
        text.push('\n');
    }
    fs::write(path, text).unwrap();
}

fn prompt_line(text: &str) -> Value {
    json!({
        "type": "user",
        "message": { "role": "user", "content": text }
    })
}

fn tool_use_line(name: &str, input: Value) -> Value {
    json!({
        "type": "assistant",
        "message": {
            "role": "assistant",
            "content": [{ "type": "tool_use", "name": name, "input": input }]
        }
    })
}

fn ev(kind: TranscriptEventKind, value: &str) -> TranscriptToolEvent {
    TranscriptToolEvent {
        kind,
        value: value.to_owned(),
        added: String::new(),
    }
}

#[test]
fn speckit_classify_enforces_declaration_chain_order_and_exemptions() {
    assert!(test_spec_kit_typed_prompt("Add retry logic to client"));
    assert!(!test_spec_kit_typed_prompt("SPECKIT CHECK: missing"));
    assert!(!test_spec_kit_typed_prompt(
        "<system-reminder>internal</system-reminder>"
    ));

    let dir = tempdir().unwrap();
    let cwd = dir.path().to_str().unwrap();
    let hook = |msg: &str| {
        json!({
            "session_id": "sk-class",
            "last_assistant_message": msg
        })
    };

    // No edits -> None.
    assert!(get_spec_kit_class_finding(&hook("Done"), &[], cwd).is_none());

    // Single non-sensitive edit with missing declaration -> missing.
    let one_edit = [
        ev(TranscriptEventKind::Prompt, "Fix typo in handler"),
        ev(TranscriptEventKind::Write, "src/handler.rs"),
    ];
    assert_eq!(
        get_spec_kit_class_finding(&hook("Done"), &one_edit, cwd)
            .unwrap()
            .kind,
        "missing"
    );
    // Single non-sensitive edit with EXEMPT -> allowed.
    assert!(
        get_spec_kit_class_finding(&hook("Spec Kit: EXEMPT (SMALL)"), &one_edit, cwd).is_none()
    );
    // Single edit claimed as question -> exempt mismatch.
    assert_eq!(
        get_spec_kit_class_finding(&hook("Spec Kit: EXEMPT (question)"), &one_edit, cwd)
            .unwrap()
            .kind,
        "exempt"
    );
    // Single sensitive edit with EXEMPT -> exempt mismatch.
    let sensitive_edit = [
        ev(TranscriptEventKind::Prompt, "Bump dep"),
        ev(TranscriptEventKind::Write, "Cargo.toml"),
    ];
    assert_eq!(
        get_spec_kit_class_finding(&hook("Spec Kit: EXEMPT (SMALL)"), &sensitive_edit, cwd)
            .unwrap()
            .kind,
        "exempt"
    );
    // Two edits with EXEMPT -> exempt mismatch.
    let two_edits = [
        ev(TranscriptEventKind::Prompt, "Update two files"),
        ev(TranscriptEventKind::Write, "src/a.rs"),
        ev(TranscriptEventKind::Write, "src/b.rs"),
    ];
    assert_eq!(
        get_spec_kit_class_finding(&hook("Spec Kit: EXEMPT (SMALL)"), &two_edits, cwd)
            .unwrap()
            .kind,
        "exempt"
    );
    // CHAIN without evidence -> chain.
    assert_eq!(
        get_spec_kit_class_finding(&hook("Spec Kit: CHAIN"), &one_edit, cwd)
            .unwrap()
            .kind,
        "chain"
    );
    // CHAIN with edit before speckit-implement -> order.
    let out_of_order = [
        ev(TranscriptEventKind::Prompt, "Add feature"),
        ev(TranscriptEventKind::Skill, "speckit-specify"),
        ev(TranscriptEventKind::Write, "src/a.rs"),
        ev(TranscriptEventKind::Skill, "speckit-implement"),
    ];
    assert_eq!(
        get_spec_kit_class_finding(&hook("Spec Kit: CHAIN"), &out_of_order, cwd)
            .unwrap()
            .kind,
        "order"
    );
    // CHAIN with specs write and speckit-implement before code edit -> allowed.
    let valid_chain = [
        ev(TranscriptEventKind::Prompt, "Add feature"),
        ev(TranscriptEventKind::Write, "specs/001-demo/spec.md"),
        ev(
            TranscriptEventKind::Read,
            "/skills/speckit-implement/SKILL.md",
        ),
        ev(TranscriptEventKind::Write, "src/a.rs"),
    ];
    assert!(get_spec_kit_class_finding(&hook("Spec Kit: CHAIN"), &valid_chain, cwd).is_none());
}

#[test]
fn speckit_execute_covers_session_prompt_pointer_and_stop_blocks() {
    const CHILD: &str = "NHM_COV_SPECKIT_ROOT";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);
        let proj = root_path.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let cwd = proj.to_str().unwrap();

        // Non-applicable event and missing cwd stay silent.
        let other = HookInput {
            hook_event_name: Some("PreToolUse".to_owned()),
            cwd: Some(cwd.to_owned()),
            ..HookInput::default()
        };
        assert_eq!(
            speckit_check::execute(&other, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        let missing = HookInput {
            hook_event_name: Some("SessionStart".to_owned()),
            cwd: Some(root_path.join("nope").to_str().unwrap().to_owned()),
            ..HookInput::default()
        };
        assert_eq!(
            speckit_check::execute(&missing, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // No .specify/ suggests speckit-init.
        let start = HookInput {
            hook_event_name: Some("SessionStart".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("sk-1".to_owned()),
            ..HookInput::default()
        };
        let out0 = speckit_check::execute(&start, Some(ClientId::Claude));
        assert_eq!(out0.kind, HookResultKind::Context);
        assert!(out0.message.contains("speckit-init"));
        // Deduplicated second run.
        assert_eq!(
            speckit_check::execute(&start, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // .specify/ without constitution or spec.
        let spec_dir = proj.join(".specify");
        fs::create_dir_all(&spec_dir).unwrap();
        let out1 = speckit_check::execute(&start, Some(ClientId::Claude));
        assert!(out1.message.contains("speckit-constitution FIRST"));

        // Feature pointer with unchecked tasks.
        let feat = proj.join("specs").join("001-widget");
        fs::create_dir_all(&feat).unwrap();
        fs::write(feat.join("spec.md"), "# Spec\n").unwrap();
        fs::write(feat.join("tasks.md"), "- [ ] task 1\n- [x] task 2\n").unwrap();
        fs::write(
            spec_dir.join("feature.json"),
            json!({"feature_directory": "specs/001-widget"}).to_string(),
        )
        .unwrap();
        let out2 = speckit_check::execute(&start, Some(ClientId::Claude));
        assert!(out2.message.contains("1 unchecked -> speckit-implement"));

        // Non-changing UserPromptSubmit stays silent.
        let ups_q = HookInput {
            hook_event_name: Some("UserPromptSubmit".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("sk-1".to_owned()),
            prompt: Some("What does this function do?".to_owned()),
            ..HookInput::default()
        };
        assert_eq!(
            speckit_check::execute(&ups_q, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Stop blocks when 3+ project files edited with no speckit-* step.
        let transcript = root_path.join("sk-stop.jsonl");
        write_jsonl(
            &transcript,
            &[
                prompt_line("Implement a new retry queue feature in this repository"),
                tool_use_line("Write", json!({"file_path": "src/a.rs"})),
                tool_use_line("Write", json!({"file_path": "src/b.rs"})),
                tool_use_line("Write", json!({"file_path": "src/c.rs"})),
            ],
        );
        let stop = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("sk-stop".to_owned()),
            transcript_path: Some(transcript.to_str().unwrap().to_owned()),
            last_assistant_message: Some(json!("Done.")),
            has_last_assistant_message: true,
            ..HookInput::default()
        };
        let s_out = speckit_check::execute(&stop, Some(ClientId::Claude));
        assert_eq!(s_out.kind, HookResultKind::Block);
        assert!(s_out.message.contains("SPECKIT CHECK"));
        return;
    }

    let root = tempdir().unwrap();
    run_isolated(
        "speckit_execute_covers_session_prompt_pointer_and_stop_blocks",
        CHILD,
        root.path(),
    );
}

#[test]
fn synapse_rules_check_covers_session_mid_reminder_stop_block_and_opt_out() {
    const CHILD: &str = "NHM_COV_SYNAPSE_ROOT";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);
        let proj = root_path.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let cwd = proj.to_str().unwrap();

        // Unconfigured stays silent.
        let start = HookInput {
            hook_event_name: Some("SessionStart".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("syn-1".to_owned()),
            ..HookInput::default()
        };
        assert_eq!(
            synapse_rules_check::execute(&start, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Configure Synapse DB inside isolated HOME.
        let syn_dir = root_path.join(".synapse");
        fs::create_dir_all(&syn_dir).unwrap();
        fs::write(syn_dir.join("synapse.db"), b"sqlite-fixture").unwrap();

        let s_out = synapse_rules_check::execute(&start, Some(ClientId::Claude));
        assert_eq!(s_out.kind, HookResultKind::Context);
        assert!(s_out.message.contains("Synapse-Rules-Check"));

        // SubagentStop stays silent.
        let sub = HookInput {
            hook_event_name: Some("SubagentStop".to_owned()),
            ..start.clone()
        };
        assert_eq!(
            synapse_rules_check::execute(&sub, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // UserPromptSubmit mid-session reminder after Edit without synapse read.
        let t_work = root_path.join("syn-work.jsonl");
        write_jsonl(
            &t_work,
            &[tool_use_line("Edit", json!({"file_path": "src/lib.rs"}))],
        );
        let ups = HookInput {
            hook_event_name: Some("UserPromptSubmit".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("syn-1".to_owned()),
            transcript_path: Some(t_work.to_str().unwrap().to_owned()),
            ..HookInput::default()
        };
        let u_out = synapse_rules_check::execute(&ups, Some(ClientId::Claude));
        assert_eq!(u_out.kind, HookResultKind::Context);
        assert!(u_out.message.contains("memory_digest"));
        // Dedup second reminder.
        assert_eq!(
            synapse_rules_check::execute(&ups, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        // MID_SESSION_REMINDER=0 disables it.
        write_hook_env(root_path, "Synapse-Rules-Check", "MID_SESSION_REMINDER=0\n");
        assert_eq!(
            synapse_rules_check::execute(&ups, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        fs::remove_file(root_path.join("hooks/Synapse-Rules-Check/.env")).unwrap();

        // Stop blocks when edits happened without read or write.
        let stop_miss = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("syn-2".to_owned()),
            transcript_path: Some(t_work.to_str().unwrap().to_owned()),
            last_assistant_message: Some(json!("Finished edits.")),
            has_last_assistant_message: true,
            ..HookInput::default()
        };
        let m_out = synapse_rules_check::execute(&stop_miss, Some(ClientId::Claude));
        assert_eq!(m_out.kind, HookResultKind::Block);
        let m_msg = &m_out.message;
        assert!(m_msg.contains("Read duty:"));
        assert!(m_msg.contains("Write duty:"));

        // Stop advises when read occurred after first edit and valid opt-out given.
        let t_late = root_path.join("syn-late.jsonl");
        write_jsonl(
            &t_late,
            &[
                tool_use_line("Edit", json!({"file_path": "src/lib.rs"})),
                tool_use_line("mcp__Synapse__memory_digest", json!({"tokenBudget": 500})),
            ],
        );
        let stop_late = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("syn-3".to_owned()),
            transcript_path: Some(t_late.to_str().unwrap().to_owned()),
            last_assistant_message: Some(json!(
                "Done.\nSynapse: none - tiny formatting adjustment only"
            )),
            has_last_assistant_message: true,
            ..HookInput::default()
        };
        let l_out = synapse_rules_check::execute(&stop_late, Some(ClientId::Claude));
        assert_eq!(l_out.kind, HookResultKind::Advisory);
        assert!(l_out.message.contains("read after first"));

        // Stop silent when read precedes edit and memory_write executed.
        let t_good = root_path.join("syn-good.jsonl");
        write_jsonl(
            &t_good,
            &[
                tool_use_line("mcp__Synapse__memory_digest", json!({"tokenBudget": 500})),
                tool_use_line("Edit", json!({"file_path": "src/lib.rs"})),
                tool_use_line("mcp__Synapse__memory_write", json!({"content": "fact"})),
            ],
        );
        let stop_good = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("syn-4".to_owned()),
            transcript_path: Some(t_good.to_str().unwrap().to_owned()),
            ..HookInput::default()
        };
        assert_eq!(
            synapse_rules_check::execute(&stop_good, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        return;
    }

    let root = tempdir().unwrap();
    run_isolated(
        "synapse_rules_check_covers_session_mid_reminder_stop_block_and_opt_out",
        CHILD,
        root.path(),
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
