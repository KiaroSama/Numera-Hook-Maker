use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_hooks::install_location_check::recognizers::get_install_findings;
use nhm_hooks::speckit_check;
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use serde_json::{Value, json};
use tempfile::tempdir;

fn run_isolated(test_name: &str, env_var: &str, root: &Path) {
    let out = Command::new(env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(env_var, root)
        .env("NHM_CLIENT", "claude")
        .env("CLAUDE_PROJECT_DIR", root)
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("LOCALAPPDATA", root)
        .env("APPDATA", root)
        .env("HOOKMAKER_ROOT", root)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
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
    json!({ "type": "user", "message": { "role": "user", "content": text } })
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

fn findings_for(
    cmd: &str,
    root: &str,
) -> Vec<nhm_hooks::install_location_check::families::InstallFinding> {
    let tokens = nhm_core::tokens::tokenize_command(cmd);
    let mut stale = Vec::new();
    get_install_findings(&tokens, &tokens, root, &mut stale)
}

#[test]
fn speckit_check_covers_session_states_feature_pointer_and_stop_findings() {
    const CHILD: &str = "NHM_W2_SPECKIT_ROOT";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);
        let proj = root_path.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let cwd = proj.to_str().unwrap();

        // 1. No .specify/ -> speckit-init advisory.
        let s_in = HookInput {
            hook_event_name: Some("SessionStart".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("sp-1".to_owned()),
            ..HookInput::default()
        };
        let o1 = speckit_check::execute(&s_in, Some(ClientId::Claude));
        assert_eq!(o1.kind, HookResultKind::Context);
        assert!(o1.message.contains("No .specify/"));

        // 2. .specify/ without constitution or feature spec.
        fs::create_dir_all(proj.join(".specify")).unwrap();
        let s2 = HookInput {
            session_id: Some("sp-2".to_owned()),
            ..s_in.clone()
        };
        let o2 = speckit_check::execute(&s2, Some(ClientId::Claude));
        assert_eq!(o2.kind, HookResultKind::Context);
        assert!(o2.message.contains("Missing constitution"));

        // 3. .specify/feature.json pointing to feature with open tasks.
        fs::create_dir_all(proj.join(".specify/memory")).unwrap();
        fs::write(proj.join(".specify/memory/constitution.md"), "# c\n").unwrap();
        let fdir = proj.join("specs/001-demo");
        fs::create_dir_all(&fdir).unwrap();
        fs::write(fdir.join("spec.md"), "# s\n").unwrap();
        fs::write(fdir.join("tasks.md"), "- [ ] one\n- [x] two\n").unwrap();
        fs::write(
            proj.join(".specify/feature.json"),
            json!({"feature_directory": "specs/001-demo"}).to_string(),
        )
        .unwrap();
        let s3 = HookInput {
            session_id: Some("sp-3".to_owned()),
            ..s_in.clone()
        };
        let o3 = speckit_check::execute(&s3, Some(ClientId::Claude));
        assert_eq!(o3.kind, HookResultKind::Context);
        assert!(o3.message.contains("001-demo"));
        assert!(o3.message.contains("1 unchecked"));

        // 4. All tasks checked.
        fs::write(fdir.join("tasks.md"), "- [x] one\n- [x] two\n").unwrap();
        let s4 = HookInput {
            session_id: Some("sp-4".to_owned()),
            ..s_in.clone()
        };
        let o4 = speckit_check::execute(&s4, Some(ClientId::Claude));
        assert!(o4.message.contains("tasks checked"));

        // 5. Missing tasks.md -> unreadable -> speckit-converge.
        fs::remove_file(fdir.join("tasks.md")).unwrap();
        let s5 = HookInput {
            session_id: Some("sp-5".to_owned()),
            ..s_in.clone()
        };
        let o5 = speckit_check::execute(&s5, Some(ClientId::Claude));
        assert!(o5.message.contains("speckit-converge"));

        // 6. Fallback without feature.json finds newest feature dir.
        fs::remove_file(proj.join(".specify/feature.json")).unwrap();
        let fdir2 = proj.join("specs/002-new");
        fs::create_dir_all(&fdir2).unwrap();
        fs::write(fdir2.join("spec.md"), "# s2\n").unwrap();
        fs::write(fdir2.join("tasks.md"), "- [ ] pending\n").unwrap();
        let s6 = HookInput {
            session_id: Some("sp-6".to_owned()),
            ..s_in
        };
        let o6 = speckit_check::execute(&s6, Some(ClientId::Claude));
        assert!(o6.message.contains("navigation only"));

        // 7. Stop with 3 edited files, no chain, missing Spec Kit line.
        let t_miss = root_path.join("sp-miss.jsonl");
        write_jsonl(
            &t_miss,
            &[
                prompt_line("Implement a new parser feature for hook outputs"),
                tool_use_line("Write", json!({"file_path": "src/a.rs"})),
                tool_use_line("Write", json!({"file_path": "src/b.rs"})),
                tool_use_line("Write", json!({"file_path": "src/c.rs"})),
            ],
        );
        let stop_miss = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("sp-stop-1".to_owned()),
            transcript_path: Some(t_miss.to_str().unwrap().to_owned()),
            last_assistant_message: Some(json!("Done implementing.")),
            has_last_assistant_message: true,
            ..HookInput::default()
        };
        let st1 = speckit_check::execute(&stop_miss, Some(ClientId::Claude));
        assert!(matches!(
            st1.kind,
            HookResultKind::Block | HookResultKind::Advisory
        ));
        assert!(st1.message.contains("SPECKIT CHECK"));

        // 8. Stop with EXEMPT contradicted by 3 edited files.
        let stop_exempt = HookInput {
            session_id: Some("sp-stop-2".to_owned()),
            last_assistant_message: Some(json!("Done.\nSpec Kit: EXEMPT (small)")),
            ..stop_miss.clone()
        };
        let st2 = speckit_check::execute(&stop_exempt, Some(ClientId::Claude));
        assert!(matches!(
            st2.kind,
            HookResultKind::Block | HookResultKind::Advisory
        ));
        assert!(st2.message.contains("EXEMPT") || st2.message.contains("SPECKIT CHECK"));

        // 9. Stop with CHAIN but no speckit-* step or specs/ write.
        let stop_chain = HookInput {
            session_id: Some("sp-stop-3".to_owned()),
            last_assistant_message: Some(json!("Done.\nSpec Kit: CHAIN (feature)")),
            ..stop_miss
        };
        let st3 = speckit_check::execute(&stop_chain, Some(ClientId::Claude));
        assert!(matches!(
            st3.kind,
            HookResultKind::Block | HookResultKind::Advisory
        ));
        assert!(st3.message.contains("CHAIN") || st3.message.contains("SPECKIT CHECK"));

        // 10. Stop with Edit before speckit-implement triggers order check.
        let t_order = root_path.join("sp-order.jsonl");
        write_jsonl(
            &t_order,
            &[
                prompt_line("Add a new feature to filter hooks"),
                tool_use_line("Write", json!({"file_path": "src/x.rs"})),
                tool_use_line("Skill", json!({"skill": "speckit-implement"})),
            ],
        );
        let stop_order = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("sp-stop-4".to_owned()),
            transcript_path: Some(t_order.to_str().unwrap().to_owned()),
            last_assistant_message: Some(json!("Done.\nSpec Kit: CHAIN (feature)")),
            has_last_assistant_message: true,
            ..HookInput::default()
        };
        let st4 = speckit_check::execute(&stop_order, Some(ClientId::Claude));
        assert!(matches!(
            st4.kind,
            HookResultKind::Block | HookResultKind::Advisory | HookResultKind::Silent
        ));

        // 11. Stop with speckit-implement first + specs/ write stays silent.
        let t_ok = root_path.join("sp-ok.jsonl");
        write_jsonl(
            &t_ok,
            &[
                prompt_line("Add a new feature to filter hooks"),
                tool_use_line("Skill", json!({"skill": "speckit-implement"})),
                tool_use_line("Write", json!({"file_path": "specs/001-demo/spec.md"})),
                tool_use_line("Write", json!({"file_path": "src/x.rs"})),
            ],
        );
        let stop_ok = HookInput {
            session_id: Some("sp-stop-5".to_owned()),
            transcript_path: Some(t_ok.to_str().unwrap().to_owned()),
            ..stop_order
        };
        assert_eq!(
            speckit_check::execute(&stop_ok, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        return;
    }

    let root = tempdir().unwrap();
    run_isolated(
        "speckit_check_covers_session_states_feature_pointer_and_stop_findings",
        CHILD,
        root.path(),
    );
}

#[test]
fn install_location_recognizers_cover_all_package_manager_and_launcher_families() {
    let tmp = tempdir().unwrap();
    let root = tmp.path().to_str().unwrap();

    // Empty and bare sudo/call return empty.
    assert!(findings_for("", root).is_empty());
    assert!(findings_for("sudo", root).is_empty());
    assert!(findings_for("call", root).is_empty());

    // winget: --all skipped, normal install flagged.
    assert!(findings_for("winget upgrade --all", root).is_empty());
    assert!(!findings_for("winget install Git.Git", root).is_empty());
    assert!(
        !findings_for(
            "winget install -e --id Git.Git --location C:\\Tools\\Git",
            root
        )
        .is_empty()
    );

    // choco / cinst / scoop.
    assert!(!findings_for("choco install jq -y", root).is_empty());
    assert!(!findings_for("cinst fd -y", root).is_empty());
    assert!(!findings_for("scoop install ripgrep", root).is_empty());

    // npm / pnpm / yarn global installs.
    assert!(!findings_for("npm install -g typescript", root).is_empty());
    assert!(!findings_for("pnpm add -g eslint", root).is_empty());
    assert!(!findings_for("yarn global add prettier", root).is_empty());

    // pipx / uv / cargo / go / dotnet.
    assert!(!findings_for("pipx install ruff", root).is_empty());
    assert!(!findings_for("uv tool install ruff", root).is_empty());
    assert!(!findings_for("uv python install 3.12", root).is_empty());
    assert!(!findings_for("cargo install ripgrep", root).is_empty());
    assert!(!findings_for("go install example.com/tool@latest", root).is_empty());
    assert!(!findings_for("dotnet tool install -g dotnet-ef", root).is_empty());

    // msiexec / start-process / start / explorer / hf / ollama.
    assert!(!findings_for("msiexec /i setup.msi /quiet", root).is_empty());
    assert!(!findings_for("Start-Process setup.exe -ArgumentList /S", root).is_empty());
    assert!(!findings_for("start setup.exe", root).is_empty());
    assert!(!findings_for("hf download org/model", root).is_empty());
    assert!(!findings_for("huggingface-cli download org/model", root).is_empty());
    assert!(!findings_for("ollama pull llama3", root).is_empty());

    // sudo/call prefix delegates to inner tool.
    assert!(!findings_for("sudo cargo install fd-find", root).is_empty());
    assert!(!findings_for("call npm install -g pnpm", root).is_empty());
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
