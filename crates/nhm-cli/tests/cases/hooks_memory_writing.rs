use crate::common::{IsolatedEnv, git_commit_all, init_git_repo};
use serde_json::json;
use std::fs;

#[test]
fn ai_memory_load_reads_memory_and_dedupes_within_session() {
    let env = IsolatedEnv::new();
    let ai_dir = env.project.join(".ai");
    fs::create_dir_all(&ai_dir).expect("mkdir .ai");
    fs::write(ai_dir.join("memory.md"), "# Memory\nCurrent active goal.\n").expect("write memory");
    let proj = env.project.to_string_lossy().into_owned();

    let payload = json!({
        "session_id": "mem-load-1",
        "cwd": proj,
        "hook_event_name": "SessionStart",
        "source": "startup"
    })
    .to_string();

    let first = env.run(
        &["hook", "Ai-Memory-Load", "--client", "claude"],
        &payload,
        None,
    );
    assert_eq!(first.code, 0);
    assert!(first.stdout.contains("memory.md") || first.stdout.contains("Current active goal"));

    let ups = json!({
        "session_id": "mem-load-1",
        "cwd": proj,
        "hook_event_name": "UserPromptSubmit",
        "prompt": "Check the codebase"
    })
    .to_string();
    let second = env.run(
        &["hook", "Ai-Memory-Load", "--client", "claude"],
        &ups,
        None,
    );
    assert_eq!(second.code, 0);
}

#[test]
fn ai_memory_check_blocks_stale_memory_after_recent_commit() {
    let env = IsolatedEnv::new();
    init_git_repo(&env.project);
    let ai_dir = env.project.join(".ai");
    fs::create_dir_all(&ai_dir).expect("mkdir .ai");
    fs::write(env.project.join("src.rs"), "fn main() {}\n").expect("write src");
    git_commit_all(&env.project, "feat: add source without updating memory");

    let payload = json!({
        "session_id": "mem-chk-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "Stop",
        "stop_hook_active": false
    })
    .to_string();

    let out = env.run(
        &["hook", "Ai-Memory-Check", "--client", "claude"],
        &payload,
        None,
    );
    assert_eq!(out.code, 0);
    assert!(out.stdout.contains("memory.md"));
    assert!(out.stdout.contains("No Markdown files currently in .ai/"));
    assert!(!out.stdout.contains("Only memory.md exists"));
}

#[test]
fn session_summary_check_injects_context_on_session_start() {
    let env = IsolatedEnv::new();
    let payload = json!({
        "session_id": "sum-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "SessionStart",
        "source": "startup"
    })
    .to_string();

    let out = env.run(
        &["hook", "Session-Summary-Check", "--client", "claude"],
        &payload,
        None,
    );
    assert_eq!(out.code, 0);
    let parsed = out.stdout_json().expect("json stdout");
    let ctx = parsed["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap_or("");
    assert!(ctx.contains("DONE:") && ctx.contains("REMAINING:"));
}

#[test]
fn writing_voice_check_creates_task_identity_and_dedupes_finding() {
    let env = IsolatedEnv::new();
    let payload = json!({
        "session_id": "voice-1",
        "cwd": env.project.to_string_lossy(),
        "hook_event_name": "UserPromptSubmit",
        "prompt": "Write clean documentation for this crate."
    })
    .to_string();

    let first = env.run(
        &["hook", "Writing-Voice-Check", "--client", "claude"],
        &payload,
        None,
    );
    assert_eq!(first.code, 0);
    assert!(first.stdout.contains("humanizer:humanizer"));

    // Verify TaskIdentity and HookFinding state files were written in isolated state dir.
    let state_sub = env.local_app_data.join("HookMaker").join("state");
    let entries: Vec<String> = fs::read_dir(&state_sub)
        .expect("state dir")
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    assert!(
        entries
            .iter()
            .any(|n| n.starts_with("TaskIdentity-") && n.ends_with(".json"))
    );
    assert!(
        entries
            .iter()
            .any(|n| n.starts_with("HookFinding-") && n.ends_with(".json"))
    );

    // Repeating same session+language should stay silent (deduped).
    let second = env.run(
        &["hook", "Writing-Voice-Check", "--client", "claude"],
        &payload,
        None,
    );
    assert_eq!(second.code, 0);
    assert!(second.stdout.trim().is_empty());
}

#[test]
fn cross_project_sync_acknowledge_validates_required_params_and_runs_with_config() {
    let env = IsolatedEnv::new();
    let cfg = env.root.join("sync.json");
    let src_dir = env.root.join("src_proj");
    let dst_dir = env.root.join("dst_proj");
    fs::create_dir_all(src_dir.join(".ai")).expect("src .ai");
    fs::create_dir_all(dst_dir.join(".ai")).expect("dst .ai");
    fs::write(src_dir.join(".ai").join("memory.md"), "# Src\n").expect("src mem");
    fs::write(
        &cfg,
        json!({
            "profiles": [{
                "id": "pair",
                "name": "Pair",
                "routes": [{
                    "id": "r1",
                    "source": { "root": src_dir.to_string_lossy(), "name": "Src" },
                    "destination": { "root": dst_dir.to_string_lossy(), "name": "Dst" }
                }]
            }]
        })
        .to_string(),
    )
    .expect("write cfg");

    let cfg_str = cfg.to_string_lossy().into_owned();
    let payload = json!({
        "session_id": "sync-1",
        "cwd": dst_dir.to_string_lossy(),
        "hook_event_name": "SessionStart",
        "source": "startup"
    })
    .to_string();

    let run = env.run(
        &[
            "hook",
            "Cross-Project-.ai-Knowledge-Sync",
            "--client",
            "claude",
            "--profile",
            "pair",
            "--config-path",
            &cfg_str,
        ],
        &payload,
        Some(&dst_dir),
    );
    assert_eq!(run.code, 0);

    let bad_ack = env.run(
        &[
            "hook",
            "Cross-Project-.ai-Knowledge-Sync",
            "--acknowledge",
            "--project-root",
            &dst_dir.to_string_lossy(),
        ],
        "",
        None,
    );
    assert_ne!(bad_ack.code, 0);
}

#[test]
fn sync_notice_native_acknowledgment_persists_review_and_advances_pages() {
    let env = IsolatedEnv::new();
    let src = env.root.join("source notes with spaces");
    let dst = env.root.join("destination notes with spaces");
    fs::create_dir_all(src.join(".ai")).unwrap();
    fs::create_dir_all(dst.join(".ai")).unwrap();
    for index in 0..26 {
        fs::write(
            src.join(".ai").join(format!("note-{index:02}.md")),
            "# Local fixture\n",
        )
        .unwrap();
    }
    let cfg = env.tool_root.join("sync-hooks.json");
    let config = |mode: &str| {
        json!({"defaults":{"initialSyncMode": mode}, "profiles":[{
            "id":"pair","routes":[{"id":"route","source":{"root":src},"destination":{"root":dst}}]
        }]})
    };
    fs::write(&cfg, config("review").to_string()).unwrap();
    let root = env.tool_root.to_str().unwrap();
    // Cargo's finished binary is never opened for writing by test setup.
    let bin = std::path::Path::new(IsolatedEnv::bin_path());
    let isolated = |cmd: &mut std::process::Command| {
        cmd.current_dir(&dst)
            .env("HOOKMAKER_ROOT", root)
            .env("HOME", &env.home_dir)
            .env("USERPROFILE", &env.home_dir)
            .env("LOCALAPPDATA", &env.local_app_data)
            .env("HOOKMAKER_STATE_DIR", &env.state_dir);
    };
    let review = |session: &str| {
        use std::io::Write;
        use std::process::{Command, Stdio};
        let mut cmd = Command::new(bin);
        isolated(&mut cmd);
        let mut child = cmd
            .args([
                "hook",
                "Cross-Project-.ai-Knowledge-Sync",
                "--client",
                "claude",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(
            json!({"session_id":session,"cwd":dst,"hook_event_name":"SessionStart","source":"startup"})
                .to_string().as_bytes()
        ).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&out.stdout)
            .ok()
            .and_then(|v| {
                v["hookSpecificOutput"]["additionalContext"]
                    .as_str()
                    .map(str::to_owned)
            })
            .unwrap_or_default()
    };
    let first = review("sync-review");
    assert!(!first.contains(".ps1"), "{first}");
    let state_dir = dst.join(".ai/.cross-project-sync/state");
    let state_path = fs::read_dir(&state_dir)
        .unwrap()
        .map(|r| r.unwrap().path())
        .find(|p| p.to_string_lossy().ends_with(".v3.json"))
        .expect("saved route state");
    let read =
        || serde_json::from_slice::<serde_json::Value>(&fs::read(&state_path).unwrap()).unwrap();
    assert_eq!(read()["pending"]["pagePaths"].as_array().unwrap().len(), 24);
    let command = first.split("~~~").nth(1).unwrap().trim();
    assert!(command.contains("--acknowledge"));
    let ack = |command: &str| {
        let state = read();
        let fingerprint = state["pending"]["reviewFingerprint"].as_str().unwrap();
        let quote = |value: &std::path::Path| {
            let value = value.to_str().unwrap();
            let escaped = if cfg!(windows) {
                value.replace('\'', "''")
            } else {
                value.replace('\'', "'\\''")
            };
            format!("'{escaped}'")
        };
        let invoke = if cfg!(windows) { "& " } else { "" };
        assert_eq!(
            command,
            format!(
                "{invoke}{} hook Cross-Project-.ai-Knowledge-Sync --acknowledge --project-root {} --profile 'pair' --route 'route' --config-path {} --content-fingerprint '{fingerprint}'",
                quote(bin),
                quote(std::path::Path::new(&nhm_core::paths::normalize_path(
                    dst.to_str().unwrap()
                ))),
                quote(&cfg)
            )
        );
        let mut process = std::process::Command::new(bin);
        process
            .args([
                "hook",
                "Cross-Project-.ai-Knowledge-Sync",
                "--acknowledge",
                "--project-root",
            ])
            .arg(&dst)
            .args(["--profile", "pair", "--route", "route", "--config-path"])
            .arg(&cfg)
            .args(["--content-fingerprint", fingerprint]);
        isolated(&mut process);
        let out = process.output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(String::from_utf8_lossy(&out.stdout).contains("Review acknowledged."));
    };
    ack(command);
    assert!(read()["pending"].is_null());
    assert_eq!(read()["lastAppliedFiles"].as_array().unwrap().len(), 24);
    let next = review("sync-review");
    assert_eq!(read()["pending"]["pagePaths"].as_array().unwrap().len(), 2);
    ack(next.split("~~~").nth(1).unwrap().trim());
    assert_eq!(read()["lastAppliedFiles"].as_array().unwrap().len(), 26);
    assert!(review("another-session").is_empty());

    fs::remove_dir_all(dst.join(".ai/.cross-project-sync")).unwrap();
    fs::write(&cfg, config("baseline").to_string()).unwrap();
    assert!(review("baseline-session").is_empty());
    assert!(read()["pending"].is_null());
    assert_eq!(read()["lastAppliedFiles"].as_array().unwrap().len(), 26);

    // Simulate an unavailable state destination without changing permissions.
    fs::remove_dir_all(&state_dir).unwrap();
    fs::create_dir_all(&state_path).unwrap();
    fs::write(&cfg, config("review").to_string()).unwrap();
    assert!(review("failed-save-session").is_empty());
    assert!(!state_path.with_extension("scan").exists());
}

#[test]
fn writing_voice_reloads_on_mixed_case_resume_and_compact_sources() {
    let env = IsolatedEnv::new();
    for (source, expected) in [
        (
            "COMPACT",
            Some("Session compacted: reload voice skill now."),
        ),
        ("Resume", Some("Session resumed: reload voice skill now.")),
        ("startup", None),
        (" compact ", None),
    ] {
        let input = json!({
            "cwd": env.project,
            "hook_event_name": "SessionStart",
            "source": source,
            "session_id": format!("voice-reload-{source:?}")
        });
        let result = env.run(
            &["hook", "Writing-Voice-Check", "--client", "claude"],
            &input.to_string(),
            None,
        );
        assert_eq!(result.code, 0, "{}", result.stderr);
        assert!(result.stdout.contains("WRITING VOICE"), "{}", result.stdout);
        if let Some(notice) = expected {
            assert!(
                result.stdout.contains(notice),
                "{source}: {}",
                result.stdout
            );
        } else {
            assert!(
                !result.stdout.contains("reload voice skill now"),
                "{source}: {}",
                result.stdout
            );
        }
    }
}

struct SyncReviewFixture {
    env: IsolatedEnv,
    source: std::path::PathBuf,
    destination: std::path::PathBuf,
}

impl SyncReviewFixture {
    fn new(mode: &str) -> Self {
        let env = IsolatedEnv::new();
        let source_root = env.root.join("knowledge-source");
        let destination_root = env.root.join("knowledge-destination");
        let source = source_root.join(".ai");
        let destination = destination_root.join(".ai");
        fs::create_dir_all(&source).unwrap();
        fs::create_dir_all(&destination).unwrap();
        fs::create_dir_all(&env.tool_root).unwrap();
        fs::write(
            env.tool_root.join("sync-hooks.json"),
            json!({
                "defaults": { "initialSyncMode": mode },
                "profiles": [{
                    "id": "review-pair",
                    "routes": [{
                        "id": "source-to-destination",
                        "source": { "root": source_root, "name": "Source" },
                        "destination": { "root": destination_root, "name": "Destination" }
                    }]
                }]
            })
            .to_string(),
        )
        .unwrap();
        Self {
            env,
            source,
            destination,
        }
    }

    fn scan(&self, session: &str) -> String {
        let payload = json!({
            "session_id": session,
            "cwd": self.destination.parent().unwrap(),
            "hook_event_name": "SessionStart",
            "source": "startup"
        });
        let result = self.env.run_with_env(
            &[
                "hook",
                "Cross-Project-.ai-Knowledge-Sync",
                "--client",
                "claude",
            ],
            &payload.to_string(),
            self.destination.parent(),
            &std::collections::BTreeMap::from([(
                "HOOKMAKER_ROOT",
                self.env.tool_root.to_str().unwrap(),
            )]),
        );
        assert_eq!(result.code, 0, "{}", result.stderr);
        result.stdout
    }
}

#[test]
fn sync_review_lists_a_bounded_batch_of_source_notes_without_copying_them() {
    let fixture = SyncReviewFixture::new("review");
    for i in 0..26 {
        fs::write(
            fixture.source.join(format!("note-{i:02}.md")),
            format!("# Note {i}\n"),
        )
        .unwrap();
    }
    fs::write(
        fixture.source.join("not-markdown.txt"),
        "not part of review",
    )
    .unwrap();
    let notice = fixture.scan("first");
    assert!(notice.contains("advisory"));
    assert!(notice.contains("source-to-destination"));
    assert!(notice.contains("note-00.md"));
    assert!(notice.contains("note-23.md"));
    assert!(!notice.contains("note-24.md"));
    assert!(!notice.contains("not-markdown.txt"));
    assert!(!fixture.destination.join("note-00.md").exists());
    assert_eq!(
        fs::read_to_string(fixture.source.join("note-00.md")).unwrap(),
        "# Note 0\n"
    );
}

#[test]
fn sync_baseline_keeps_existing_notes_quiet_and_does_not_copy_them() {
    let fixture = SyncReviewFixture::new("baseline");
    let file = fixture.source.join("existing.md");
    fs::write(&file, "# First edition\n").unwrap();
    assert!(fixture.scan("baseline").trim().is_empty());
    assert_eq!(fs::read_to_string(file).unwrap(), "# First edition\n");
    assert!(!fixture.destination.join("existing.md").exists());
}
