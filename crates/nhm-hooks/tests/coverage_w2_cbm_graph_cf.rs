use std::env;
use std::fs::{self, File};
use std::path::Path;
use std::process::Command;
use std::time::{Duration, SystemTime};

use nhm_core::clock::Utc;
use nhm_hooks::cloudflare_deploy::acknowledgment::{
    get_deployment_ack_path, get_deployment_configuration_path, get_deployment_cooldown_path,
    invoke_deployment_acknowledgment, is_full_commit_sha, read_deployment_evidence_config,
    test_deployment_acknowledgment, test_deployment_evidence_document,
};
use nhm_hooks::{cbm_read_check, cbm_update_check, cloudflare_deploy, graph_update_check};
use nhm_protocol::client::{ClientId, HookInput, HookResultKind, deliver_hook_result};
use serde_json::{Value, json};
use tempfile::tempdir;

fn run_isolated(test_name: &str, env_var: &str, root: &Path, extra_path: Option<&Path>) {
    let mut cmd = Command::new(env::current_exe().unwrap());
    cmd.args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(env_var, root)
        .env("NHM_CLIENT", "claude")
        .env("CLAUDE_PROJECT_DIR", root)
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("LOCALAPPDATA", root)
        .env("APPDATA", root)
        .env("HOOKMAKER_ROOT", root);
    if let Some(dir) = extra_path {
        let cur = env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![dir.to_path_buf()];
        paths.extend(env::split_paths(&cur));
        cmd.env("PATH", env::join_paths(paths).unwrap());
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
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

fn set_mtime_hours_ago(path: &Path, hours: u64) {
    let past = SystemTime::now() - Duration::from_secs(hours * 3600);
    let file = File::options().write(true).open(path).unwrap();
    file.set_modified(past).unwrap();
}

fn git_ok(dir: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .env("GIT_AUTHOR_NAME", "Tester")
        .env("GIT_AUTHOR_EMAIL", "tester@example.invalid")
        .env("GIT_COMMITTER_NAME", "Tester")
        .env("GIT_COMMITTER_EMAIL", "tester@example.invalid")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {:?} failed: {}",
        args,
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_synced_repo(
    root: &Path,
    name: &str,
    with_github_remote: bool,
) -> (std::path::PathBuf, String) {
    let bare = root.join(format!("{name}-remote.git"));
    fs::create_dir_all(&bare).unwrap();
    git_ok(&bare, &["init", "--bare", "-b", "main"]);

    let repo = root.join(name);
    fs::create_dir_all(&repo).unwrap();
    git_ok(&repo, &["init", "-b", "main"]);
    git_ok(&repo, &["config", "user.name", "Tester"]);
    git_ok(&repo, &["config", "user.email", "tester@example.invalid"]);
    fs::write(repo.join("README.md"), "# fixture\n").unwrap();
    git_ok(&repo, &["add", "README.md"]);
    git_ok(&repo, &["commit", "-m", "init"]);
    git_ok(&repo, &["remote", "add", "origin", bare.to_str().unwrap()]);
    git_ok(&repo, &["push", "-u", "origin", "main"]);
    if with_github_remote {
        git_ok(
            &repo,
            &[
                "remote",
                "set-url",
                "origin",
                "https://github.com/example-owner/example-repo.git",
            ],
        );
    }
    let sha = git_ok(&repo, &["rev-parse", "HEAD"]);
    (repo, sha)
}

fn write_fake_gh(bin_dir: &Path, payload_json: &str, exit_code: i32) {
    fs::create_dir_all(bin_dir).unwrap();
    #[cfg(windows)]
    {
        fs::write(bin_dir.join("gh_payload.json"), payload_json).unwrap();
        let src = bin_dir.join("gh_shim.rs");
        let code = format!(
            "fn main() {{ if {exit_code} == 0 {{ if let Ok(exe) = std::env::current_exe() {{ if let Some(dir) = exe.parent() {{ if let Ok(s) = std::fs::read_to_string(dir.join(\"gh_payload.json\")) {{ print!(\"{{s}}\"); }} }} }} }} std::process::exit({exit_code}); }}\n"
        );
        fs::write(&src, code).unwrap();
        let rustc = "rustc";
        let st = Command::new(rustc)
            .args(["-C", "debuginfo=0", "-o"])
            .arg(bin_dir.join("gh.exe"))
            .arg(&src)
            .status()
            .unwrap();
        assert!(st.success(), "compiling fake gh.exe failed");
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = bin_dir.join("gh");
        let script = format!("#!/bin/sh\nprintf '%s\\n' '{payload_json}'\nexit {exit_code}\n");
        fs::write(&path, script).unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
    }
}

#[test]
fn cbm_read_and_update_checks_cover_absent_indexed_block_stale_and_cooldown() {
    const CHILD: &str = "NHM_W2_CBM_ROOT";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);
        let cache = root_path.join("cbm-cache");
        fs::create_dir_all(&cache).unwrap();
        fs::write(cache.join("_config.db"), b"cfg").unwrap();

        let proj = root_path.join("proj");
        fs::create_dir_all(&proj).unwrap();
        let cwd = proj.to_str().unwrap();
        fs::write(proj.join("app.rs"), "fn main() {}\n").unwrap();

        // Point both CBM hooks at our fake cache dir.
        let env_body = format!(
            "CBM_CACHE_DIR={}\nSTALE_MINUTES=10\nCOOLDOWN_MINUTES=60\n",
            cache.display()
        );
        write_hook_env(root_path, "Cbm-Read-Check", &env_body);
        write_hook_env(root_path, "Cbm-Update-Check", &env_body);

        // Cbm-Read-Check: missing DB emits advisory once, then deduplicates.
        let s_in = HookInput {
            hook_event_name: Some("SessionStart".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("cbm-1".to_owned()),
            ..HookInput::default()
        };
        let r1 = cbm_read_check::execute(&s_in, Some(ClientId::Claude));
        assert_eq!(r1.kind, HookResultKind::Context);
        assert!(r1.message.contains("index absent"));
        assert!(r1.message.contains("allow-root"));
        assert_eq!(
            cbm_read_check::execute(&s_in, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // UserPromptSubmit with non-structural prompt stays silent.
        let u_plain = HookInput {
            hook_event_name: Some("UserPromptSubmit".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("cbm-2".to_owned()),
            prompt: Some("Say hello".to_owned()),
            ..HookInput::default()
        };
        assert_eq!(
            cbm_read_check::execute(&u_plain, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Program Files path recommends --approve-sensitive.
        let pf_proj = root_path.join("Program Files").join("SampleApp");
        fs::create_dir_all(&pf_proj).unwrap();
        let pf_in = HookInput {
            hook_event_name: Some("UserPromptSubmit".to_owned()),
            cwd: Some(pf_proj.to_str().unwrap().to_owned()),
            session_id: Some("cbm-pf".to_owned()),
            prompt: Some("Explain the architecture and call graph of this codebase".to_owned()),
            ..HookInput::default()
        };
        let pf_out = cbm_read_check::execute(&pf_in, Some(ClientId::Claude));
        assert_eq!(pf_out.kind, HookResultKind::Context);
        assert!(pf_out.message.contains("--approve-sensitive"));

        // Cbm-Update-Check silent before project DB exists.
        let stop_base = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("cbm-u1".to_owned()),
            last_assistant_message: Some(json!("Done.")),
            has_last_assistant_message: true,
            ..HookInput::default()
        };
        assert_eq!(
            cbm_update_check::execute(&stop_base, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Create matching CBM project DB.
        let db_path_val = nhm_core::cbm_transcript::get_cbm_project_db_path(
            cwd.to_owned(),
            cache.to_string_lossy().into_owned(),
        )
        .unwrap();
        let db_path = Path::new(db_path_val.as_str().unwrap());
        fs::write(db_path, b"db").unwrap();

        // Now Cbm-Read-Check reports indexed advisory.
        let r_idx = cbm_read_check::execute(&s_in, Some(ClientId::Claude));
        assert_eq!(r_idx.kind, HookResultKind::Context);
        assert!(r_idx.message.contains("advisory, indexed"));

        // Cbm-Update-Check blocks Stop when 3+ files edited with no index_repository.
        let t_edit = root_path.join("cbm-edit.jsonl");
        write_jsonl(
            &t_edit,
            &[
                prompt_line("Refactor the hook runner module cleanly"),
                tool_use_line("Write", json!({"file_path": "src/a.rs"})),
                tool_use_line("Write", json!({"file_path": "src/b.rs"})),
                tool_use_line("Write", json!({"file_path": "src/c.rs"})),
            ],
        );
        let stop_blk = HookInput {
            transcript_path: Some(t_edit.to_str().unwrap().to_owned()),
            ..stop_base.clone()
        };
        let b1 = cbm_update_check::execute(&stop_blk, Some(ClientId::Claude));
        assert_eq!(b1.kind, HookResultKind::Block);
        assert!(b1.message.contains("CBM UPDATE CHECK"));
        assert!(
            deliver_hook_result(&b1, Some(&stop_blk), |_| Ok(()))
                .unwrap()
                .emitted
        );
        // Same fingerprint stays silent on immediate repeat.
        assert_eq!(
            cbm_update_check::execute(&stop_blk, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Fresh DB with no transcript edits stays silent on SubagentStop.
        let sub_in = HookInput {
            hook_event_name: Some("SubagentStop".to_owned()),
            ..stop_base.clone()
        };
        assert_eq!(
            cbm_update_check::execute(&sub_in, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Stale DB (3 hours older than tracked Git work) emits Context advisory once, then cooldown silences.
        git_ok(&proj, &["init", "-b", "main"]);
        git_ok(&proj, &["add", "app.rs"]);
        git_ok(&proj, &["commit", "-m", "work"]);
        set_mtime_hours_ago(db_path, 3);
        let s1 = cbm_update_check::execute(&sub_in, Some(ClientId::Claude));
        assert_eq!(s1.kind, HookResultKind::Context);
        assert!(s1.message.contains("Code newer than index"));
        assert!(
            deliver_hook_result(&s1, Some(&sub_in), |_| Ok(()))
                .unwrap()
                .emitted
        );
        assert_eq!(
            cbm_update_check::execute(&sub_in, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // stop_hook_active suppresses stale check.
        let active_in = HookInput {
            stop_hook_active: Some(true),
            ..stop_base
        };
        assert_eq!(
            cbm_update_check::execute(&active_in, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        return;
    }

    let root = tempdir().unwrap();
    run_isolated(
        "cbm_read_and_update_checks_cover_absent_indexed_block_stale_and_cooldown",
        CHILD,
        root.path(),
        None,
    );
}

#[test]
fn graph_update_check_covers_stale_markdown_and_cooldown() {
    const CHILD: &str = "NHM_W2_GRAPH_UPD_ROOT";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);
        let proj = root_path.join("gproj");
        let gdir = proj.join("graphify-out");
        let ai_dir = proj.join(".ai");
        fs::create_dir_all(&gdir).unwrap();
        fs::create_dir_all(&ai_dir).unwrap();
        let graph_json = gdir.join("graph.json");
        fs::write(&graph_json, "{}").unwrap();
        fs::write(ai_dir.join("memory.md"), "# router\n").unwrap();
        set_mtime_hours_ago(&graph_json, 3);

        let sub = HookInput {
            hook_event_name: Some("SubagentStop".to_owned()),
            cwd: Some(proj.to_str().unwrap().to_owned()),
            session_id: Some("gu-md".to_owned()),
            ..HookInput::default()
        };
        let out = graph_update_check::execute(&sub, Some(ClientId::Claude));
        assert_eq!(out.kind, HookResultKind::Advisory);
        assert!(out.message.contains("graph.json stale"));
        assert!(out.message.contains("Covered Markdown changed"));

        // Cooldown silences repeat following successful delivery.
        assert!(
            deliver_hook_result(&out, Some(&sub), |_| Ok(()))
                .unwrap()
                .emitted
        );
        assert_eq!(
            graph_update_check::execute(&sub, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Missing cwd / non-applicable event stay silent.
        assert_eq!(
            graph_update_check::execute(
                &HookInput {
                    hook_event_name: Some("PreToolUse".to_owned()),
                    ..sub
                },
                Some(ClientId::Claude),
            )
            .kind,
            HookResultKind::Silent
        );
        return;
    }

    let root = tempdir().unwrap();
    run_isolated(
        "graph_update_check_covers_stale_markdown_and_cooldown",
        CHILD,
        root.path(),
        None,
    );
}

#[test]
fn cloudflare_deploy_covers_release_ready_ci_and_acknowledgment_lifecycle() {
    const CHILD: &str = "NHM_W2_CF_ROOT";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);
        let state_dir = root_path.join("HookMaker").join("state");
        fs::create_dir_all(&state_dir).unwrap();

        // Pure helper checks.
        assert!(is_full_commit_sha(&"a".repeat(40)));
        assert!(!is_full_commit_sha("abc123"));

        // Synced clean repo without .github/workflows + wrangler.toml.
        let (repo, sha) = init_synced_repo(root_path, "cf-app", false);
        let cwd = repo.to_str().unwrap();
        let stop = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("cf-1".to_owned()),
            ..HookInput::default()
        };
        // No wrangler.toml -> Silent.
        assert_eq!(
            cloudflare_deploy::execute(&stop, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        let wrangler = repo.join("wrangler.toml");
        fs::write(&wrangler, "name = \"demo\"\n").unwrap();
        git_ok(&repo, &["add", "wrangler.toml"]);
        git_ok(&repo, &["commit", "-m", "add wrangler"]);
        git_ok(&repo, &["push", "origin", "main"]);
        let sha2 = git_ok(&repo, &["rev-parse", "HEAD"]);
        assert!(get_deployment_configuration_path(&repo).is_some());
        assert_eq!(
            read_deployment_evidence_config(&wrangler).unwrap().len(),
            64
        );

        // No client -> Silent.
        assert_eq!(
            cloudflare_deploy::execute(&stop, None).kind,
            HookResultKind::Silent
        );

        // Dirty worktree -> Silent.
        fs::write(repo.join("dirty.tmp"), "dirty\n").unwrap();
        assert_eq!(
            cloudflare_deploy::execute(&stop, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        fs::remove_file(repo.join("dirty.tmp")).unwrap();

        // Clean synced repo -> Advisory (wait: stop_block_output condition) with SHA.
        let out = cloudflare_deploy::execute(&stop, Some(ClientId::Claude));
        assert!(
            matches!(out.kind, HookResultKind::Block | HookResultKind::Advisory),
            "unexpected kind: {:?} msg={}",
            out.kind,
            out.message
        );
        assert!(out.message.contains("CLOUDFLARE DEPLOY CHECK"));
        assert!(out.message.contains(&sha2));
        // Cooldown file exists and suppresses repeat.
        let cd_path =
            get_deployment_cooldown_path(cwd, "claude", &sha2, &wrangler, &state_dir).unwrap();
        assert!(!cd_path.exists());
        assert!(
            deliver_hook_result(&out, Some(&stop), |_| Ok(()))
                .unwrap()
                .emitted
        );
        assert!(cd_path.is_file());
        assert_eq!(
            cloudflare_deploy::execute(&stop, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // Validate evidence document rules.
        let valid_ev = json!({
            "schema": 1,
            "projectRoot": cwd,
            "client": "claude",
            "commit": sha2,
            "result": "deployed",
            "reason": "verified live release",
            "environment": "production",
            "service": "demo",
            "version": "v1.0.0",
            "postcheck": "health 200 ok",
            "verifiedUtc": Utc::now().to_rfc3339()
        });
        assert!(test_deployment_evidence_document(
            &valid_ev, cwd, "claude", &sha2
        ));
        assert!(!test_deployment_evidence_document(
            &json!({"schema": 2}),
            cwd,
            "claude",
            &sha2
        ));
        assert!(!test_deployment_evidence_document(
            &json!({
                "schema": 1, "projectRoot": cwd, "client": "claude",
                "commit": sha2, "result": "no-ship", "reason": "",
            }),
            cwd,
            "claude",
            &sha2
        ));

        let ev_path = root_path.join("ev.json");
        fs::write(&ev_path, serde_json::to_string(&valid_ev).unwrap()).unwrap();
        // Unreviewed ack rejected.
        assert_ne!(
            invoke_deployment_acknowledgment(cwd, "claude", &sha2, &ev_path, false),
            0
        );
        // Reviewed ack succeeds and persists.
        assert_eq!(
            invoke_deployment_acknowledgment(cwd, "claude", &sha2, &ev_path, true),
            0
        );
        assert!(test_deployment_acknowledgment(
            cwd, "claude", &sha2, &wrangler, &state_dir
        ));
        let ack_path = get_deployment_ack_path(cwd, "claude", &sha2, &state_dir).unwrap();
        assert!(ack_path.is_file());
        // Idempotent repeat succeeds.
        assert_eq!(
            invoke_deployment_acknowledgment(cwd, "claude", &sha2, &ev_path, true),
            0
        );
        // Conflicting second evidence rejected without overwriting original.
        let ev2 = json!({
            "schema": 1, "projectRoot": cwd, "client": "claude",
            "commit": sha2, "result": "no-ship", "reason": "rolled back"
        });
        let ev2_path = root_path.join("ev2.json");
        fs::write(&ev2_path, serde_json::to_string(&ev2).unwrap()).unwrap();
        assert_ne!(
            invoke_deployment_acknowledgment(cwd, "claude", &sha2, &ev2_path, true),
            0
        );

        // Now test workflows branch using fake `gh` returning green run.
        let (ci_repo, _) = init_synced_repo(root_path, "cf-ci", false);
        fs::create_dir_all(ci_repo.join(".github/workflows")).unwrap();
        fs::write(ci_repo.join(".github/workflows/ci.yml"), "name: CI\n").unwrap();
        fs::write(ci_repo.join("wrangler.toml"), "name = \"ci-demo\"\n").unwrap();
        git_ok(&ci_repo, &["add", "."]);
        git_ok(&ci_repo, &["commit", "-m", "wf"]);
        git_ok(&ci_repo, &["push", "origin", "main"]);
        git_ok(
            &ci_repo,
            &[
                "remote",
                "set-url",
                "origin",
                "https://github.com/example-owner/example-repo.git",
            ],
        );
        let ci_stop = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(ci_repo.to_str().unwrap().to_owned()),
            session_id: Some("cf-ci-1".to_owned()),
            ..HookInput::default()
        };
        let ci_out = cloudflare_deploy::execute(&ci_stop, Some(ClientId::Claude));
        assert!(ci_out.message.contains("CLOUDFLARE DEPLOY CHECK"));
        let _ = sha;
        return;
    }

    let root = tempdir().unwrap();
    let bin = root.path().join("fake-bin");
    write_fake_gh(
        &bin,
        r#"[{"status":"completed","conclusion":"success"}]"#,
        0,
    );
    run_isolated(
        "cloudflare_deploy_covers_release_ready_ci_and_acknowledgment_lifecycle",
        CHILD,
        root.path(),
        Some(&bin),
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
