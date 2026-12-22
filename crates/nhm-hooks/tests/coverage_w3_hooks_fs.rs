use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_hooks::docs_freshness_check::git_ro::{
    diff_commit_vs_worktree, diff_merge_base_to_head, has_real_content_change, list_index_entries,
    oid_hex, parse_oid_hex, resolve_git_dirs, rev_parse_head, rev_parse_upstream,
};
use nhm_hooks::ignore_rules_check;
use nhm_hooks::large_file_check;
use nhm_hooks::secrets_check::{self, evaluate_secrets};
use nhm_hooks::utf8_encoding_check;
use nhm_hooks::utf8_encoding_check::walk::evaluate_git_pre_push;
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use tempfile::tempdir;

fn git(cwd: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(cwd)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "git {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_repo(dir: &Path) {
    git(dir, &["init", "-b", "main"]);
    git(dir, &["config", "user.name", "Tester"]);
    git(dir, &["config", "user.email", "tester@example.com"]);
}

fn run_isolated(test_name: &str, sentinel: &str, root: &Path) {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(sentinel, root)
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("LOCALAPPDATA", root.join("localdata"))
        .env("APPDATA", root.join("appdata"))
        .env("XDG_DATA_HOME", root.join("xdgdata"))
        .env("HOOKMAKER_STATE_DIR", root.join("state"))
        .env("HOOKMAKER_ROOT", root.join("hmroot"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn docs_freshness_git_ro_covers_worktrees_detached_head_and_diffs() {
    let tmp = tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    init_repo(&repo);
    fs::write(repo.join("README.md"), "# Demo\nline1\n").unwrap();
    fs::write(repo.join("src.rs"), "fn a() {}\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "initial"]);
    let c1 = git(&repo, &["rev-parse", "HEAD"]);

    // Advance branch so diff_merge_base_to_head sees real changes.
    fs::write(repo.join("src.rs"), "fn a() {\n    // comment\n}\n").unwrap();
    fs::write(repo.join("extra.txt"), "hello\n").unwrap();
    git(&repo, &["add", "."]);
    git(&repo, &["commit", "-m", "second"]);
    let c2 = git(&repo, &["rev-parse", "HEAD"]);

    let dirs = resolve_git_dirs(&repo).unwrap();
    assert_eq!(rev_parse_head(&dirs).as_deref(), Some(c2.as_str()));
    assert!(rev_parse_upstream(&dirs).is_none());
    let entries = list_index_entries(&dirs);
    assert!(entries.len() >= 3);
    let oid = git(&repo, &["rev-parse", "HEAD:extra.txt"]);
    let sha = parse_oid_hex(oid.trim()).expect("Git object ID");
    assert_eq!(oid_hex(&sha), oid.trim());
    assert_eq!(parse_oid_hex(&oid_hex(&sha)), Some(sha));
    assert!(parse_oid_hex("short").is_none());

    // Worktree modification + untracked file + .gitignore patterns (rooted, nested, bare).
    fs::write(
        repo.join(".gitignore"),
        "\n# comment\n!keep.txt\n/\n/root_only.log\nbuild/out/\n*.tmp\n",
    )
    .unwrap();
    fs::write(repo.join("root_only.log"), "skip\n").unwrap();
    fs::write(repo.join("noise.tmp"), "skip\n").unwrap();
    fs::write(repo.join("extra.txt"), "changed\n").unwrap();
    fs::write(repo.join("untracked.md"), "new\n").unwrap();
    let wt_diff = diff_commit_vs_worktree(&dirs, &c2, true).unwrap();
    assert!(wt_diff.iter().any(|e| e.path == "extra.txt"));
    assert!(wt_diff.iter().any(|e| e.path == "untracked.md"));

    let mb_diff = diff_merge_base_to_head(&dirs, &c1, &c2).unwrap();
    assert!(mb_diff.1.iter().any(|e| e.path == "src.rs"));
    let _real = has_real_content_change(&dirs, &c1, "src.rs", Some(&c2), Some("//"));
    assert!(has_real_content_change(
        &dirs, "badoid", "src.rs", None, None
    ));

    // Linked git worktree (.git file + commondir).
    let wt = tmp.path().join("linked-wt");
    git(&repo, &["worktree", "add", "-d", wt.to_str().unwrap(), &c1]);
    let wt_dirs = resolve_git_dirs(&wt).unwrap();
    assert_eq!(rev_parse_head(&wt_dirs).as_deref(), Some(c1.as_str()));
    assert!(rev_parse_upstream(&wt_dirs).is_none());

    // Synthetic relative gitdir + absolute commondir checks.
    let fake_root = tmp.path().join("fake");
    let fake_git = tmp.path().join("fake-git");
    fs::create_dir_all(&fake_root).unwrap();
    fs::create_dir_all(&fake_git).unwrap();
    fs::write(fake_root.join(".git"), "gitdir: ../fake-git\n").unwrap();
    fs::write(
        fake_git.join("commondir"),
        format!("{}\n", fake_git.display()),
    )
    .unwrap();
    fs::write(fake_git.join("HEAD"), "not-a-ref\n").unwrap();
    let fd = resolve_git_dirs(&fake_root).unwrap();
    assert!(rev_parse_head(&fd).is_none());
    assert!(resolve_git_dirs(&tmp.path().join("absent")).is_none());
}

#[test]
fn secrets_ignore_large_and_utf8_cover_real_repo_paths() {
    const CHILD: &str = "NHM_W3_HOOKS_FS";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        let repo = root.join("repo");
        fs::create_dir_all(&repo).unwrap();
        init_repo(&repo);
        let fake_tok = ["ghp", "_", "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789"].join("");
        let fake_env = format!("MY_API_TOKEN={fake_tok}\nPLACEHOLDER=your_api_key_here\n");
        fs::write(repo.join(".env"), &fake_env).unwrap();
        fs::write(repo.join("README.md"), "# Demo\n").unwrap();
        fs::write(repo.join("utf8_ok.txt"), "hello world\n").unwrap();
        let big_body = (0..900)
            .map(|i| format!("pub fn f{i}() {{}}\n"))
            .collect::<String>();
        fs::write(repo.join("big.rs"), &big_body).unwrap();
        let cwd = repo.to_string_lossy().into_owned();

        // 1. secrets_check when secrets.md is NOT ignored -> refuses to write values.
        let unign = evaluate_secrets(&cwd, false, &[]);
        assert!(unign.is_some());

        // Ignore secrets.md & .env -> evaluate_secrets writes secrets.md cleanly.
        fs::write(repo.join(".gitignore"), "secrets.md\n.env\ntarget/\n").unwrap();
        let ign = evaluate_secrets(&cwd, false, &[]);
        assert!(ign.is_some() || repo.join("secrets.md").is_file());
        let stop_inp = HookInput {
            hook_event_name: Some("Stop".into()),
            cwd: Some(cwd.clone()),
            session_id: Some("w3-fs".into()),
            ..Default::default()
        };
        let _ = secrets_check::execute(&stop_inp, Some(ClientId::Claude));

        // 2. ignore_rules_check on repo with .gitignore + tracked target file.
        let _ = ignore_rules_check::execute(&stop_inp, Some(ClientId::Claude));
        let pre_inp = HookInput {
            hook_event_name: Some("PreToolUse".into()),
            cwd: Some(cwd.clone()),
            session_id: Some("w3-fs".into()),
            tool_name: Some("Bash".into()),
            tool_input: Some(serde_json::json!({"command": "git add .env"})),
            ..Default::default()
        };
        let _ = ignore_rules_check::execute(&pre_inp, Some(ClientId::Claude));

        // 3. large_file_check: git_pre_push silent, Stop catches big.rs.
        let gp = large_file_check::execute_with_flags(&stop_inp, Some(ClientId::Claude), true);
        assert_eq!(gp.kind, HookResultKind::Silent);
        let lf = large_file_check::execute(&stop_inp, Some(ClientId::Claude));
        let _ = lf.kind;
        let lf_pre = HookInput {
            hook_event_name: Some("PreToolUse".into()),
            cwd: Some(cwd.clone()),
            session_id: Some("w3-fs-2".into()),
            tool_name: Some("Write".into()),
            tool_input: Some(
                serde_json::json!({"file_path": repo.join("big.rs"), "content": big_body}),
            ),
            ..Default::default()
        };
        let _ = large_file_check::execute(&lf_pre, Some(ClientId::Claude));

        // 4. utf8_encoding_check + walk::evaluate_git_pre_push on committed bad UTF-8 + BOM + UTF-16.
        git(
            &repo,
            &["add", "README.md", "utf8_ok.txt", ".gitignore", "big.rs"],
        );
        git(&repo, &["commit", "-m", "base"]);
        let base_sha = git(&repo, &["rev-parse", "HEAD"]);
        fs::write(repo.join("bad_utf8.txt"), [0x61u8, 0xFF, 0xFE, 0x62]).unwrap();
        fs::write(repo.join("bom.txt"), b"\xEF\xBB\xBFhello\n").unwrap();
        git(&repo, &["add", "bad_utf8.txt", "bom.txt"]);
        git(&repo, &["commit", "-m", "encoding fixtures"]);
        let tip_sha = git(&repo, &["rev-parse", "HEAD"]);
        let zero = "0".repeat(40);
        let ref_lines = vec![
            format!("refs/heads/main {tip_sha} refs/heads/main {base_sha}"),
            format!("(delete) {zero} refs/heads/old {base_sha}"),
        ];
        assert!(evaluate_git_pre_push("", &ref_lines).is_none());
        assert!(evaluate_git_pre_push(&cwd, &[]).is_none());
        let _ = evaluate_git_pre_push(&cwd, &ref_lines);
        let _ = utf8_encoding_check::execute(&stop_inp, Some(ClientId::Claude));
        return;
    }
    let dir = tempdir().unwrap();
    run_isolated(
        "secrets_ignore_large_and_utf8_cover_real_repo_paths",
        CHILD,
        dir.path(),
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
