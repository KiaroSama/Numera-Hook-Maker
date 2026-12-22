use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use nhm_core::clock::{Duration, Utc};
use nhm_core::hash::{sha256_hex, short_hash};
use nhm_core::paths::normalize_path;
use nhm_core::process_tree::get_process_snapshot;
use nhm_hooks::git_sync_check;
use nhm_hooks::git_sync_check::extras::{
    BranchDisposition, format_branch_disposition_instruction, get_commit_identity_reminder,
    get_commit_identity_report,
};
use nhm_hooks::test_completion_check::{apply_disposition_cli, resolve_incident_cli};
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use serde_json::{Value, json};
use tempfile::tempdir;

const REASON_80: &str = "Verified repair with equivalent full test suite coverage across affected crates after root cause fix.";

fn canonical_dir(path: &Path) -> PathBuf {
    let raw = fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    PathBuf::from(normalize_path(&raw.to_string_lossy()))
}

fn run_isolated(test_name: &str, sentinel: &str, root: &Path, extra_env: &[(&str, &str)]) {
    let mut cmd = Command::new(std::env::current_exe().unwrap());
    cmd.args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(sentinel, root)
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("LOCALAPPDATA", root.join("localdata"))
        .env("APPDATA", root.join("appdata"))
        .env("XDG_DATA_HOME", root.join("xdgdata"))
        .env("HOOKMAKER_STATE_DIR", root.join("state"))
        .env("HOOKMAKER_ROOT", root.join("hmroot"))
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE");
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\n{}\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn write_json(path: &Path, val: &Value) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, val.to_string()).unwrap();
}

fn read_json(path: &Path) -> Value {
    serde_json::from_str(&fs::read_to_string(path).unwrap()).unwrap()
}

fn git(dir: &Path, args: &[&str]) {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn commit_file(dir: &Path, name: &str, content: &str, msg: &str) {
    fs::write(dir.join(name), content).unwrap();
    git(dir, &["add", name]);
    git(
        dir,
        &[
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=.git/no-hooks",
            "commit",
            "-m",
            msg,
        ],
    );
}

fn hook_input(event: &str, cwd: &str, sid: &str) -> HookInput {
    HookInput {
        hook_event_name: Some(event.to_owned()),
        cwd: Some(cwd.to_owned()),
        session_id: Some(sid.to_owned()),
        ..Default::default()
    }
}

fn git_run(input: HookInput) -> nhm_protocol::client::HookOutput {
    git_sync_check::execute(&input, Some(ClientId::Claude))
}

#[test]
fn w6_git_sync_pretool_stop_advisory_dirty_and_extras() {
    const CHILD: &str = "NHM_W6_GIT_SYNC";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = canonical_dir(Path::new(&sb));
        let (origin, repo) = (root.join("origin.git"), root.join("repo"));
        let (wt1, wt2) = (root.join("wt1"), root.join("wt2"));
        let state = root.join("localdata").join("HookMaker").join("state");
        fs::create_dir_all(&origin).unwrap();
        fs::create_dir_all(&repo).unwrap();
        fs::create_dir_all(&state).unwrap();
        let cwd = repo.to_string_lossy().into_owned();

        git(&origin, &["init", "--bare", "-b", "main"]);
        git(&repo, &["init", "-b", "main"]);
        git(&repo, &["config", "user.name", "Fixture"]);
        git(&repo, &["config", "user.email", "Kiaro.Sama.Dev@gmail.com"]);
        git(
            &repo,
            &["remote", "add", "origin", &origin.to_string_lossy()],
        );
        commit_file(&repo, "seed.txt", "v1\n", "seed");
        git(&repo, &["push", "-u", "origin", "main"]);
        git(&repo, &["branch", "merged-side"]);
        git(
            &repo,
            &[
                "worktree",
                "add",
                "--detach",
                &wt1.to_string_lossy(),
                "main",
            ],
        );
        git(
            &repo,
            &[
                "worktree",
                "lock",
                "--reason",
                "hold",
                &wt1.to_string_lossy(),
            ],
        );
        git(
            &repo,
            &[
                "worktree",
                "add",
                "--detach",
                &wt2.to_string_lossy(),
                "main",
            ],
        );
        fs::remove_dir_all(&wt2).unwrap();

        let mut pre = hook_input("PreToolUse", &cwd, "w6-git-pre");
        pre.tool_input = Some(json!({"command": "git push"}));
        let pre_out = git_run(pre.clone());
        assert_eq!(pre_out.kind, HookResultKind::Context);
        assert!(pre_out.message.contains("Snyk") && pre_out.message.contains("Semgrep"));
        pre.tool_input = Some(json!({"command": "git status"}));
        assert_eq!(git_run(pre).kind, HookResultKind::Silent);

        let start = hook_input("SessionStart", &cwd, "w6-git-adv");
        assert_eq!(git_run(start).kind, HookResultKind::Context);
        let baseline_path = fs::read_dir(&state)
            .unwrap()
            .filter_map(Result::ok)
            .map(|e| e.path())
            .find(|p| {
                p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
                    n.starts_with("GitSyncCheck-baseline-") && n.ends_with(".json")
                })
            })
            .unwrap();
        let mut baseline = read_json(&baseline_path);
        let wt1_norm = normalize_path(&wt1.to_string_lossy());
        if let Some(arr) = baseline.get_mut("worktrees").and_then(Value::as_array_mut) {
            for w in arr {
                let wp = w.get("path").and_then(Value::as_str).unwrap_or("");
                if normalize_path(wp).eq_ignore_ascii_case(&wt1_norm) {
                    w["dirty"] = json!("");
                }
            }
        }
        write_json(&baseline_path, &baseline);

        git(&repo, &["config", "user.email", "other@example.invalid"]);
        commit_file(&repo, "after.txt", "v2\n", "after");
        git(&repo, &["push", "origin", "main"]);
        let adv = git_run(hook_input("Stop", &cwd, "w6-git-adv"));
        assert_eq!(adv.kind, HookResultKind::Advisory, "msg={}", adv.message);
        for needle in [
            "COMMIT IDENTITY",
            "locked (hold)",
            "prunable",
            "dirty-state UNKNOWN",
            "Merged side branch(es) still present (merged-side)",
        ] {
            assert!(
                adv.message.contains(needle),
                "missing {needle}: {}",
                adv.message
            );
        }

        let env_dir = root.join("hmroot").join("hooks").join("Git-Sync-Check");
        fs::create_dir_all(&env_dir).unwrap();
        fs::write(env_dir.join(".env"), "HOOK_ENFORCEMENT=block\n").unwrap();
        let _ = git_run(hook_input("SessionStart", &cwd, "w6-git-dirty"));
        fs::write(wt1.join("changed.txt"), "dirty\n").unwrap();
        let blk = git_run(hook_input("Stop", &cwd, "w6-git-dirty"));
        assert_eq!(blk.kind, HookResultKind::Block, "reason={}", blk.reason);
        assert!(
            blk.reason.contains("dirty state changed during this task"),
            "{}",
            blk.reason
        );

        git(
            &repo,
            &[
                "-c",
                "user.email=other@example.invalid",
                "tag",
                "-a",
                "v1-w6",
                "-m",
                "tag",
            ],
        );
        let id_rep = get_commit_identity_report(&cwd, "");
        assert!(id_rep.other_tags >= 1);
        let id_msg = get_commit_identity_reminder(&id_rep, "history");
        assert!(id_msg.contains("tag(s) have another tagger"), "{id_msg}");
        let capped = BranchDisposition {
            base: "main".to_owned(),
            merged: vec!["b1".to_owned()],
            unique: Vec::new(),
            partial: Vec::new(),
            capped: true,
        };
        let cap_msg = format_branch_disposition_instruction(&capped);
        assert!(
            cap_msg.contains("capped at 40/kind; more exist."),
            "{cap_msg}"
        );
        return;
    }
    let dir = tempdir().unwrap();
    let root = canonical_dir(dir.path());
    run_isolated(
        "w6_git_sync_pretool_stop_advisory_dirty_and_extras",
        CHILD,
        &root,
        &[],
    );
}

#[test]
fn w6_completion_cli_resolve_and_disposition_end_to_end() {
    const CHILD: &str = "NHM_W6_TCC_CLI";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = canonical_dir(Path::new(&sb));
        let proj = root.join("proj");
        let state = root.join("state");
        fs::create_dir_all(proj.join(".ai")).unwrap();
        fs::create_dir_all(&state).unwrap();
        git(&proj, &["init", "-b", "main"]);
        git(&proj, &["config", "user.name", "Fixture"]);
        git(&proj, &["config", "user.email", "Kiaro.Sama.Dev@gmail.com"]);
        commit_file(&proj, "seed.txt", "ok\n", "seed");

        let cwd = normalize_path(&proj.to_string_lossy());
        let pk = nhm_protocol::stop_ledger::get_local_project_key(&cwd);
        let now = Utc::now();
        let ledger_path = state.join(format!("TestCompletionCheck-{pk}.json"));

        // 1. Disposition CLI errors + valid end-to-end save.
        let (ev_path, rec_doc) = (root.join("ev.json"), root.join("disp_rec.json"));
        let (req_path, tx_path) = (root.join("req.json"), root.join("tx.jsonl"));
        let record_id = "11111111-2222-3333-4444-555555555555";
        fs::write(&ev_path, r#"{"evidence":"w6"}"#).unwrap();
        fs::write(&rec_doc, r#"{"runId":"disp-w6"}"#).unwrap();
        let ev_sha = sha256_hex(&fs::read(&ev_path).unwrap());
        let rec_sha = sha256_hex(&fs::read(&rec_doc).unwrap());

        write_json(&req_path, &json!({"runId": "disp-w6"}));
        fs::write(&tx_path, "").unwrap();
        let err_time = apply_disposition_cli(&cwd, &req_path, &tx_path, record_id).unwrap_err();
        assert!(err_time.contains("invalid/missing"), "{err_time}");

        let created = (now - Duration::from_secs(10)).to_rfc3339();
        let req_val = json!({
            "createdUtc": created, "runId": "disp-w6", "disposition": "obsolete",
            "evidencePath": ev_path.to_string_lossy(), "evidenceSha256": ev_sha, "receiptSha256": rec_sha
        });
        write_json(&req_path, &req_val);
        let req_sha = sha256_hex(&fs::read(&req_path).unwrap());

        let err_missing = apply_disposition_cli(&cwd, &req_path, &tx_path, record_id).unwrap_err();
        assert!(err_missing.contains("missing, duplicated"), "{err_missing}");

        let tx_ts = (now - Duration::from_secs(2)).to_rfc3339();
        let auth_text = format!("::test-disposition {req_sha}");
        let bad_tx = json!({
            "uuid": record_id, "type": "user", "sessionId": "w6-disp",
            "cwd": root.join("other").to_string_lossy(), "timestamp": tx_ts,
            "message": {"role": "user", "content": auth_text}
        });
        fs::write(&tx_path, format!("{bad_tx}\n")).unwrap();
        let err_cwd = apply_disposition_cli(&cwd, &req_path, &tx_path, record_id).unwrap_err();
        assert!(
            err_cwd.contains("fresh exact-project human record"),
            "{err_cwd}"
        );

        let good_tx = json!({
            "uuid": record_id, "type": "user", "sessionId": "w6-disp", "cwd": cwd, "timestamp": tx_ts,
            "message": {"role": "user", "content": auth_text}
        });
        fs::write(&tx_path, format!("{good_tx}\n")).unwrap();
        apply_disposition_cli(&cwd, &req_path, &tx_path, record_id).unwrap();
        let disp_ledger = read_json(&ledger_path);
        let disps = disp_ledger["historicalDispositions"].as_array().unwrap();
        assert_eq!(disps.len(), 1);
        assert_eq!(disps[0]["runId"], "disp-w6");
        assert_eq!(disps[0]["requestSha256"], req_sha);
        assert_eq!(disps[0]["authorization"]["recordId"], record_id);

        // 2. Resolve incident CLI error checks + valid end-to-end recovery.
        let _ = fs::remove_file(&ledger_path);
        let incident_key = short_hash("cargo-test-w6|failed||");
        let neg_path = state.join(format!("TestRunGuard-result-{pk}-negw6.json"));
        let rec_path = state.join(format!("TestRunGuard-result-{pk}-recw6.json"));
        let (t_ns, t_ne) = (
            (now - Duration::from_secs(120)).to_rfc3339(),
            (now - Duration::from_secs(100)).to_rfc3339(),
        );
        let (t_rs, t_re) = (
            (now - Duration::from_secs(60)).to_rfc3339(),
            (now - Duration::from_secs(30)).to_rfc3339(),
        );
        let res_doc = |id: &str, ov: &str, ec: i64, s: &str, e: Option<&str>| {
            let mut v = json!({
                "runId": id, "workingDirectory": cwd, "commandFingerprint": "cargo-test-w6",
                "projectFingerprint": pk, "overall": ov, "exitCode": ec, "terminated": false,
                "terminateReason": "", "leakedProcessIds": [], "startedUtc": s
            });
            if let Some(end) = e {
                v["endedUtc"] = json!(end);
                v["recordedUtc"] = json!(end);
            }
            v
        };
        write_json(
            &neg_path,
            &res_doc("negw6", "failed", 1, &t_ns, Some(&t_ne)),
        );
        write_json(&rec_path, &res_doc("recw6", "ok", 0, &t_rs, None));
        let err_ts = resolve_incident_cli(&incident_key, "recw6", &cwd, REASON_80).unwrap_err();
        assert!(
            err_ts.contains("valid ordered nonfuture timestamps"),
            "{err_ts}"
        );
        write_json(&rec_path, &res_doc("recw6", "ok", 0, &t_rs, Some(&t_re)));

        let pid_u32 = std::process::id();
        let owner_start = get_process_snapshot(5)
            .and_then(|s| s.into_iter().find(|e| e.process_id == pid_u32))
            .and_then(|e| e.creation_date)
            .unwrap_or(now);
        let act_path = state.join(format!("TestRunGuard-active-{pk}-actw6.json"));
        let act_start = owner_start.to_rfc3339();
        write_json(
            &act_path,
            &json!({
                "runId": "actw6", "ownerPid": pid_u32, "ownerProcessStartUtc": act_start,
                "projectFingerprint": pk, "workingDirectory": cwd, "startedUtc": now.to_rfc3339()
            }),
        );
        let err_act = resolve_incident_cli(&incident_key, "recw6", &cwd, REASON_80).unwrap_err();
        assert!(
            err_act.contains("active") || err_act.contains("unresolved"),
            "{err_act}"
        );
        let _ = fs::remove_file(&act_path);

        write_json(
            &ledger_path,
            &json!({
                "version": 1, "projectKey": pk, "projectRoot": cwd,
                "pendingNotes": [{"key": incident_key, "reason": "legacy"}],
                "resolvedIncidents": [], "expiredMarkers": []
            }),
        );
        let err_leg = resolve_incident_cli(&incident_key, "recw6", &cwd, REASON_80).unwrap_err();
        assert!(err_leg.contains("Legacy origin UNKNOWN"), "{err_leg}");
        let _ = fs::remove_file(&ledger_path);

        resolve_incident_cli(&incident_key, "recw6", &cwd, REASON_80).unwrap();
        let rec_ledger = read_json(&ledger_path);
        let assocs = rec_ledger["recoveryAssociations"].as_array().unwrap();
        assert_eq!(assocs.len(), 1);
        assert_eq!(assocs[0]["incidentKey"], incident_key);
        assert_eq!(assocs[0]["negativeRunId"], "negw6");
        assert_eq!(assocs[0]["recoveryRunId"], "recw6");
        return;
    }
    let dir = tempdir().unwrap();
    let root = canonical_dir(dir.path());
    run_isolated(
        "w6_completion_cli_resolve_and_disposition_end_to_end",
        CHILD,
        &root,
        &[],
    );
}

#[test]
fn w6_completion_cli_unavailable_repo() {
    const CHILD: &str = "NHM_W6_TCC_UNAVAIL";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = canonical_dir(Path::new(&sb));
        let proj = root.join("proj");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(root.join("state")).unwrap();
        let cwd = normalize_path(&proj.to_string_lossy());
        let key = short_hash("cargo-test-u|failed||");
        let err = resolve_incident_cli(&key, "rec-u", &cwd, REASON_80).unwrap_err();
        assert!(err.contains("verified repository read access"), "{err}");
        return;
    }
    let dir = tempdir().unwrap();
    let root = canonical_dir(dir.path());
    let env = [("GIT_DIR", "/nonexistent-git-dir-w6")];
    run_isolated("w6_completion_cli_unavailable_repo", CHILD, &root, &env);
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
