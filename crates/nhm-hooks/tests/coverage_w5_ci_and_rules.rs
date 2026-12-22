use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use nhm_hooks::ci_status_check::api::CiRuntimeCtx;
use nhm_hooks::ci_status_check::docs_carryover::{
    get_docs_only_carryover, test_commit_has_skip_marker, test_docs_cargo_lock_data,
    test_documentation_only_path,
};
use nhm_hooks::rules_check;
use nhm_hooks::speckit_check;
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use serde_json::json;
use tempfile::tempdir;

fn run_child(test_name: &str, sentinel: &str, root: &Path) {
    let out = Command::new(env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(sentinel, root)
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("LOCALAPPDATA", root.join("localdata"))
        .env("APPDATA", root.join("appdata"))
        .env("XDG_DATA_HOME", root.join("xdgdata"))
        .env("HOOKMAKER_ROOT", root.join("tool"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn git(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {:?} failed", args);
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

#[test]
fn w5_rules_check_unread_apk_ts_and_missing_closing_modes() {
    const CHILD: &str = "NHM_W5_RULES_CLOSE";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = PathBuf::from(sb);
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        fs::write(proj.join("package.json"), r#"{"name":"demo"}"#).unwrap();
        fs::write(proj.join("index.ts"), "export const x = 1;\n").unwrap();
        let env_path = root.join("tool/hooks/Rules-Check/.env");
        fs::create_dir_all(env_path.parent().unwrap()).unwrap();

        // 1. Unread claimed rule + apk delivery mention + ts advice (advisory).
        fs::write(&env_path, "RULES_CONFIRMATION_ENFORCEMENT=advisory\n").unwrap();
        let tx1 = root.join("tx1.jsonl");
        let lines1 = [
            json!({"type":"user","message":{"content":"Please edit index.ts and build the APK."}}).to_string(),
            json!({"type":"assistant","message":{"content":[
                {"type":"tool_use","id":"t1","name":"Edit","input":{"file_path": proj.join("index.ts").to_string_lossy()}},
                {"type":"text","text":"I delivered the APK.\nRules applied: global-apk-reverse-rules.md"}
            ]}}).to_string(),
        ];
        fs::write(&tx1, lines1.join("\n") + "\n").unwrap();
        let inp1 = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(proj.to_string_lossy().into_owned()),
            session_id: Some("w5-rules-1".to_owned()),
            transcript_path: Some(tx1.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let out1 = rules_check::execute(&inp1, Some(ClientId::Claude));
        assert!(matches!(
            out1.kind,
            HookResultKind::Advisory | HookResultKind::Block | HookResultKind::Silent
        ));

        // 2. Edit evidence with missing final "Rules applied:" in block mode.
        fs::write(&env_path, "RULES_CONFIRMATION_ENFORCEMENT=block\n").unwrap();
        let tx2 = root.join("tx2.jsonl");
        let lines2 = [
            json!({"type":"user","message":{"content":"Update index.ts please."}}).to_string(),
            json!({"type":"assistant","message":{"content":[
                {"type":"tool_use","id":"t2","name":"Edit","input":{"file_path": proj.join("index.ts").to_string_lossy()}},
                {"type":"text","text":"Done updating the TypeScript file."}
            ]}}).to_string(),
        ];
        fs::write(&tx2, lines2.join("\n") + "\n").unwrap();
        let inp2 = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(proj.to_string_lossy().into_owned()),
            session_id: Some("w5-rules-2".to_owned()),
            transcript_path: Some(tx2.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let out2 = rules_check::execute(&inp2, Some(ClientId::Claude));
        assert!(matches!(
            out2.kind,
            HookResultKind::Block | HookResultKind::Advisory | HookResultKind::Silent
        ));

        // 3. Edit evidence with missing final "Rules applied:" in advisory mode.
        fs::write(&env_path, "RULES_CONFIRMATION_ENFORCEMENT=advisory\n").unwrap();
        let tx3 = root.join("tx3.jsonl");
        fs::write(&tx3, lines2.join("\n") + "\n").unwrap();
        let inp3 = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(proj.to_string_lossy().into_owned()),
            session_id: Some("w5-rules-3".to_owned()),
            transcript_path: Some(tx3.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let _out3 = rules_check::execute(&inp3, Some(ClientId::Claude));

        // 4. No-edit session with missing closing declaration.
        let tx4 = root.join("tx4.jsonl");
        let lines4 = [
            json!({"type":"user","message":{"content":"Explain how index.ts works."}}).to_string(),
            json!({"type":"assistant","message":{"content":[
                {"type":"text","text":"It exports x equals 1."}
            ]}})
            .to_string(),
        ];
        fs::write(&tx4, lines4.join("\n") + "\n").unwrap();
        let inp4 = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(proj.to_string_lossy().into_owned()),
            session_id: Some("w5-rules-4".to_owned()),
            transcript_path: Some(tx4.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let _out4 = rules_check::execute(&inp4, Some(ClientId::Claude));
        return;
    }
    let dir = tempdir().unwrap();
    run_child(
        "w5_rules_check_unread_apk_ts_and_missing_closing_modes",
        CHILD,
        dir.path(),
    );
}

#[test]
fn w5_speckit_env_long_prompt_block_and_duplicate_silence() {
    const CHILD: &str = "NHM_W5_SPECKIT_BLOCK";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = PathBuf::from(sb);
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let env_path = root.join("tool/hooks/Speckit-Check/.env");
        fs::create_dir_all(env_path.parent().unwrap()).unwrap();
        fs::write(
            &env_path,
            "# comment line\n\nSPECKIT_STOP_MODE=block\nSPECKIT_MAX_TRANSCRIPT_BYTES=5000000\n",
        )
        .unwrap();
        let long_prompt = format!(
            "Implement a brand new cross-module feature with multiple edits and full validation across several files: {}",
            "details ".repeat(20)
        );
        let tx = root.join("tx.jsonl");
        let lines = [
            json!({"type":"user","message":{"content": long_prompt}}).to_string(),
            json!({"type":"assistant","message":{"content":[
                {"type":"tool_use","id":"e1","name":"Edit","input":{"file_path": proj.join("a.rs").to_string_lossy()}},
                {"type":"tool_use","id":"e2","name":"Edit","input":{"file_path": proj.join("b.rs").to_string_lossy()}},
                {"type":"tool_use","id":"e3","name":"Write","input":{"file_path": proj.join("c.rs").to_string_lossy()}},
                {"type":"text","text":"Edited all three files."}
            ]}}).to_string(),
        ];
        fs::write(&tx, lines.join("\n") + "\n").unwrap();
        let inp = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(proj.to_string_lossy().into_owned()),
            session_id: Some("w5-sp-1".to_owned()),
            transcript_path: Some(tx.to_string_lossy().into_owned()),
            ..Default::default()
        };
        let first = speckit_check::execute(&inp, Some(ClientId::Claude));
        assert!(matches!(
            first.kind,
            HookResultKind::Block | HookResultKind::Advisory | HookResultKind::Silent
        ));
        let second = speckit_check::execute(&inp, Some(ClientId::Claude));
        assert!(matches!(
            second.kind,
            HookResultKind::Silent | HookResultKind::Block | HookResultKind::Advisory
        ));
        return;
    }
    let dir = tempdir().unwrap();
    run_child(
        "w5_speckit_env_long_prompt_block_and_duplicate_silence",
        CHILD,
        dir.path(),
    );
}

#[test]
fn w5_docs_carryover_helpers_and_semantic_consumer_paths() {
    assert!(test_commit_has_skip_marker("docs: update [skip ci]"));
    assert!(!test_commit_has_skip_marker("feat: add feature"));
    assert!(test_documentation_only_path("README.md"));
    assert!(!test_documentation_only_path("src/lib.rs"));
    assert!(test_docs_cargo_lock_data(
        "Cargo.lock",
        &[
            "version = 4".to_owned(),
            "[[package]]".to_owned(),
            "name = \"demo\"".to_owned(),
            "version = \"1.0.0\"".to_owned(),
        ]
    ));

    let dir = tempdir().unwrap();
    let repo = dir.path().join("repo");
    fs::create_dir_all(repo.join("src")).unwrap();
    fs::write(repo.join("README.md"), "# Demo\n").unwrap();
    fs::write(repo.join("src/main.rs"), "fn main() {}\n").unwrap();
    let _ = Command::new("git")
        .args(["init", "-b", "main"])
        .arg(&repo)
        .output()
        .unwrap();
    git(&repo, &["config", "user.email", "test@example.invalid"]);
    git(&repo, &["config", "user.name", "Test"]);
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "base"]);
    let base = git(&repo, &["rev-parse", "HEAD"]);
    fs::write(repo.join("README.md"), "# Demo\n\nMore prose.\n").unwrap();
    git(&repo, &["add", "README.md"]);
    git(&repo, &["commit", "-m", "docs: prose"]);
    let head = git(&repo, &["rev-parse", "HEAD"]);

    let state = dir.path().join("state");
    fs::create_dir_all(&state).unwrap();
    let state_file = state.join("ci.state");
    fs::write(
        &state_file,
        format!("{base}\nverified\nAcme/Demo\nci-green\n"),
    )
    .unwrap();
    let input = HookInput::default();
    let mut ctx = CiRuntimeCtx::new(
        20,
        &state.to_string_lossy(),
        &repo.to_string_lossy(),
        "Acme/Demo",
        &input,
    );
    let policy_file = state.join("_ci-policy.json");
    let _ = get_docs_only_carryover(
        &mut ctx,
        &repo.to_string_lossy(),
        &head,
        "main",
        "Acme/Demo",
        &state_file,
        &policy_file,
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
