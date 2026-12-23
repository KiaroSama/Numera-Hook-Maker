use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_hooks::ignore_rules_check;
use nhm_hooks::secrets_check::{
    self,
    classify::{
        BUILTIN_PUBLIC_CONFIG_KEYS, Classification, DiscoveredEntry, dotnet_to_upper_invariant,
        get_key_override_list, get_key_value_classification, get_secret_value_text,
        remove_stale_public_config_entries_map, remove_stale_public_config_json,
        test_credential_like_key, test_credential_like_value, test_key_matches_override,
        test_public_config_value,
    },
    evaluate_secrets,
    git_scan::{
        GitScanContext, get_outgoing_commits, invoke_git_grep_with_value, run_git,
        scan_git_repository, scan_unused_secrets,
    },
};
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use nhm_protocol::scope::ProjectEnvFile;
use serde_json::json;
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

fn git_ok(root: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_owned()
}

fn init_repo(root: &Path) {
    git_ok(root, &["init", "-b", "main"]);
    git_ok(root, &["config", "user.name", "Fixture"]);
    git_ok(root, &["config", "user.email", "fixture@example.invalid"]);
    git_ok(
        root,
        &[
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.hooksPath=.git/no-hooks",
            "commit",
            "--allow-empty",
            "-m",
            "init",
        ],
    );
}

fn write_hook_env(root: &Path, hook_name: &str, body: &str) {
    let path = root.join("hooks").join(hook_name).join(".env");
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, body).unwrap();
}

#[test]
fn secrets_classify_covers_overrides_patterns_and_stale_public_removal() {
    assert_eq!(
        dotnet_to_upper_invariant("ab\u{00DF}\u{0131}"),
        "AB\u{00DF}\u{0131}"
    );
    assert_eq!(
        get_key_override_list(" foo, *, bar_* , "),
        vec!["FOO".to_owned(), "BAR_*".to_owned()]
    );
    assert!(get_key_override_list("  ").is_empty());
    let overrides = get_key_override_list("EXACT_KEY, PRE_*");
    assert!(test_key_matches_override("EXACT_KEY", &overrides));
    assert!(test_key_matches_override("PRE_ITEM", &overrides));
    assert!(!test_key_matches_override("OTHER", &overrides));

    assert_eq!(get_secret_value_text("\"quoted\""), "quoted");
    assert_eq!(get_secret_value_text("'single'"), "single");
    assert_eq!(get_secret_value_text("plain"), "plain");

    // Build synthetic pattern strings at runtime so static secret scanners stay green.
    let pem = format!("-----{} {}-----", "BEGIN RSA", "PRIVATE KEY");
    let gh_tok = format!("{}{}", "ghp_", "a".repeat(24));
    let slack_tok = format!("{}{}", "xoxb-", "1234567890-abc");
    let jwt = ["eyJfixtureHeader", "fixturePayload", "fakeSignature"].join(".");
    let uri_cred = format!("https://{}:{}@example.invalid/db", "user", "pass");
    let entropy = "AbCdEfGhIjKlMnOpQrSt1234";
    assert!(test_credential_like_value(&pem, true));
    assert!(test_credential_like_value(&gh_tok, true));
    assert!(test_credential_like_value(&slack_tok, true));
    assert!(test_credential_like_value(&jwt, true));
    assert!(test_credential_like_value(&uri_cred, true));
    assert!(test_credential_like_value("Bearer token-value-123", true));
    assert!(!test_credential_like_value(entropy, true));
    assert!(test_credential_like_value(entropy, false));
    assert!(!test_credential_like_value("owner@example.invalid", false));
    assert!(!test_credential_like_value("   ", false));

    assert!(test_credential_like_key("API_TOKEN"));
    assert!(test_credential_like_key("OAUTH_KEY"));
    assert!(test_credential_like_key("SERVICE_CLIENT_SECRET"));
    assert!(!test_credential_like_key("NEXT_PUBLIC_SITE_URL"));

    assert!(test_public_config_value("true"));
    assert!(test_public_config_value("8080"));
    assert!(test_public_config_value("99999"));
    assert!(test_public_config_value("production"));
    assert!(test_public_config_value("127.0.0.1"));
    assert!(test_public_config_value("https://example.invalid"));
    assert!(test_public_config_value("api.example.invalid"));
    assert!(test_public_config_value("us-east-1"));
    assert!(test_public_config_value("abc"));
    assert!(!test_public_config_value("two words"));
    assert!(!test_public_config_value(&gh_tok));

    assert_eq!(
        get_key_value_classification("PUBLIC_URL", "https://example.invalid", &[], &[]),
        Classification::PublicConfig
    );
    assert_eq!(
        get_key_value_classification("CUSTOM_FLAG", "yes", &["CUSTOM_*".to_owned()], &[]),
        Classification::Secret
    );
    assert_eq!(
        get_key_value_classification("MISC_SETTING", "alpha", &[], &["MISC_SETTING".to_owned()]),
        Classification::PublicConfig
    );
    assert_eq!(
        get_key_value_classification("OPAQUE_VALUE", "not obvious value", &[], &[]),
        Classification::Unknown
    );
    assert_eq!(Classification::Secret.as_str(), "Secret");
    assert_eq!(Classification::PublicConfig.as_str(), "PublicConfig");
    assert_eq!(Classification::Unknown.as_str(), "Unknown");

    let doc = "# Secrets\n\n## COOLDOWN_MINUTES\n- Purpose: TODO - describe what this secret is used for\n- Used by: (auto-detected from .env; update if used elsewhere)\n- Source: /tmp/.env\n- Created: 2026-01-01 (auto-added by Secrets-Check)\n- Value: 15\n\n## KEEP_KEY\n- Purpose: custom\n";
    let mut map = BTreeMap::new();
    map.insert(
        "COOLDOWN_MINUTES".to_owned(),
        DiscoveredEntry {
            value: "15".to_owned(),
            source: ".env".to_owned(),
            source_path: "/tmp/.env".to_owned(),
            classification: Classification::PublicConfig,
        },
    );
    let public_defaults: Vec<String> = BUILTIN_PUBLIC_CONFIG_KEYS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    let (cleaned, removed) =
        remove_stale_public_config_entries_map(doc, &map, &[], &public_defaults);
    assert_eq!(removed, vec!["COOLDOWN_MINUTES".to_owned()]);
    assert!(cleaned.contains("KEEP_KEY"));
    assert!(!cleaned.contains("COOLDOWN_MINUTES"));

    let json_res = remove_stale_public_config_json(
        doc,
        Some(&json!({
            "COOLDOWN_MINUTES": {
                "Value": "15",
                "Source": ".env",
                "SourcePath": "/tmp/.env",
                "Classification": "PublicConfig"
            }
        })),
    );
    assert_eq!(json_res["Removed"], json!(["COOLDOWN_MINUTES"]));
    let none_res = remove_stale_public_config_json(doc, None);
    assert_eq!(none_res["Removed"], json!([]));
}

#[test]
fn secrets_git_scan_and_execute_detect_leaks_and_manage_registry() {
    const CHILD: &str = "NHM_COV_SECRETS_ROOT";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);
        let repo = root_path.join("repo");
        fs::create_dir_all(&repo).unwrap();
        init_repo(&repo);
        let state_dir = root_path.join("HookMaker").join("state");
        fs::create_dir_all(&state_dir).unwrap();
        let cwd = repo.to_str().unwrap();

        // Empty repo without .env or secrets.md returns None / Silent.
        assert!(evaluate_secrets(cwd, false, &[]).is_none());

        let fake_val = format!("{}Zx9Q8w7E6r5T4y3U2i1O", "fixtureSec");
        assert_eq!(
            invoke_git_grep_with_value(&repo, Some(&state_dir), "", &["-l"], &["--"]).0,
            1
        );
        assert_eq!(
            invoke_git_grep_with_value(&repo, None, &fake_val, &["-l"], &["--"]).0,
            2
        );

        let leak_file = repo.join("notes.txt");
        fs::write(&leak_file, format!("leaked {fake_val}\n")).unwrap();
        git_ok(&repo, &["add", "notes.txt"]);
        git_ok(
            &repo,
            &[
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=.git/no-hooks",
                "commit",
                "-m",
                "add notes",
            ],
        );
        let head = git_ok(&repo, &["rev-parse", "HEAD"]);
        let zero = "0".repeat(40);
        let (outgoing, errs) = get_outgoing_commits(
            &repo,
            &[format!("refs/heads/main {head} refs/heads/main {zero}")],
        );
        assert!(errs.is_empty());
        assert!(outgoing.contains(&head));

        let (_, unresolved_errs) = get_outgoing_commits(
            &repo,
            &[format!(
                "refs/heads/main {head} refs/heads/main {}",
                "f".repeat(40)
            )],
        );
        assert!(!unresolved_errs.is_empty());

        let env_path = repo.join(".env");
        fs::write(&env_path, format!("API_TOKEN={fake_val}\n")).unwrap();
        fs::write(repo.join("secrets.md"), "## API_TOKEN\n- Purpose: test\n").unwrap();
        let mut discovered = BTreeMap::new();
        discovered.insert(
            "API_TOKEN".to_owned(),
            DiscoveredEntry {
                value: fake_val.clone(),
                source: ".env".to_owned(),
                source_path: env_path.to_string_lossy().into_owned(),
                classification: Classification::Secret,
            },
        );
        let env_files = vec![ProjectEnvFile {
            name: ".env".to_owned(),
            full_name: env_path.clone(),
        }];
        let mut critical = Vec::new();
        scan_git_repository(
            &GitScanContext {
                cwd_path: &repo,
                state_dir: Some(&state_dir),
                secrets_exists: true,
                env_files: &env_files,
                discovered: &discovered,
                min_secret_length: 8,
                git_pre_push: true,
                ref_update_lines: &[format!("refs/heads/main {head} refs/heads/main {zero}")],
            },
            &mut critical,
        );
        assert!(
            critical.iter().any(|c| c.contains("unignored")),
            "{critical:?}"
        );
        assert!(
            critical.iter().any(|c| c.contains("tracked leak")),
            "{critical:?}"
        );
        assert!(
            critical.iter().any(|c| c.contains("outgoing leak")),
            "{critical:?}"
        );

        let unused = scan_unused_secrets(
            &repo,
            "projhash",
            Some(&state_dir),
            "## UNUSED_KEY\n## API_TOKEN\n",
            &env_files,
            60,
        );
        assert!(unused.contains(&"UNUSED_KEY".to_owned()));
        // Cooldown prevents re-running immediately.
        assert!(
            scan_unused_secrets(
                &repo,
                "projhash",
                Some(&state_dir),
                "## UNUSED_KEY\n",
                &env_files,
                60,
            )
            .is_empty()
        );

        let stop_in = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(cwd.to_owned()),
            session_id: Some("sec-1".to_owned()),
            ..HookInput::default()
        };
        let stop_out = secrets_check::execute(&stop_in, Some(ClientId::Claude));
        assert_eq!(stop_out.kind, HookResultKind::Block);
        assert!(stop_out.message.contains("CRITICAL:"));

        // Now ignore secrets.md and test AUTO_APPEND=0 + placeholder + UNKNOWN.
        fs::write(repo.join(".gitignore"), "secrets.md\n.env\n").unwrap();
        fs::remove_file(repo.join("secrets.md")).unwrap();
        fs::write(
            &env_path,
            "DB_PASSWORD=changeme\nMYSTERY_OPT=some value here\n",
        )
        .unwrap();
        write_hook_env(
            root_path,
            "Secrets-Check",
            "AUTO_APPEND=0\nCOOLDOWN_MINUTES=60\n",
        );
        let (msg, blocking, _) = evaluate_secrets(cwd, false, &[]).unwrap();
        assert!(!blocking);
        assert!(msg.contains("AUTO_APPEND off"));
        assert!(msg.contains("Placeholder: DB_PASSWORD"));
        assert!(msg.contains("UNKNOWN: MYSTERY_OPT"));
        // Pre-push ignores non-critical advisories.
        assert!(evaluate_secrets(cwd, true, &[]).is_none());
        // SessionStart deduplicates within cooldown.
        assert!(evaluate_secrets(cwd, false, &[]).is_none());
        assert!(run_git(&repo, &["status"]).is_some());
        return;
    }

    let root = tempdir().unwrap();
    run_isolated(
        "secrets_git_scan_and_execute_detect_leaks_and_manage_registry",
        CHILD,
        root.path(),
    );
}

#[test]
fn ignore_rules_check_adds_base_patterns_flags_tracked_and_respects_modes() {
    const CHILD: &str = "NHM_COV_IGNORE_ROOT";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);
        let non_git = root_path.join("plain");
        fs::create_dir_all(&non_git).unwrap();
        let pre = HookInput {
            hook_event_name: Some("PreToolUse".to_owned()),
            cwd: Some(non_git.to_str().unwrap().to_owned()),
            ..HookInput::default()
        };
        assert_eq!(
            ignore_rules_check::execute(&pre, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );
        let start_plain = HookInput {
            hook_event_name: Some("SessionStart".to_owned()),
            ..pre.clone()
        };
        assert_eq!(
            ignore_rules_check::execute(&start_plain, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        let repo = root_path.join("repo");
        fs::create_dir_all(&repo).unwrap();
        init_repo(&repo);
        fs::write(repo.join("AGENTS.md"), "Never commit `local-scratch/`.\n").unwrap();
        fs::write(repo.join("secrets.md"), "placeholder\n").unwrap();
        git_ok(&repo, &["add", "secrets.md"]);

        write_hook_env(
            root_path,
            "Ignore-Rules-Check",
            "RULE_FILE_PATTERNS=advisory\nEXTRA_PATTERNS=/custom-local/\n",
        );
        let stop_in = HookInput {
            hook_event_name: Some("Stop".to_owned()),
            cwd: Some(repo.to_str().unwrap().to_owned()),
            session_id: Some("ig-1".to_owned()),
            ..HookInput::default()
        };
        let out = ignore_rules_check::execute(&stop_in, Some(ClientId::Claude));
        assert_eq!(out.kind, HookResultKind::Block);
        let msg = &out.message;
        assert!(msg.contains("Added "), "{msg}");
        assert!(
            msg.contains("TRACKED, preserve/untrack: secrets.md"),
            "{msg}"
        );
        assert!(msg.contains("STAGED, index only: secrets.md"), "{msg}");
        assert!(msg.contains("local-scratch/"), "{msg}");
        let gitignore = fs::read_to_string(repo.join(".gitignore")).unwrap();
        assert!(gitignore.contains("/.ai/"));
        assert!(gitignore.contains("/custom-local/"));

        // Second run with stop_hook_active stands down.
        let cont = HookInput {
            stop_hook_active: Some(true),
            ..stop_in.clone()
        };
        assert_eq!(
            ignore_rules_check::execute(&cont, Some(ClientId::Claude)).kind,
            HookResultKind::Silent
        );

        // GitPrePush with write mode adds harvested rule pattern as context.
        write_hook_env(
            root_path,
            "Ignore-Rules-Check",
            "RULE_FILE_PATTERNS=write\n",
        );
        let push_in = HookInput {
            hook_event_name: Some("GitPrePush".to_owned()),
            ..stop_in
        };
        let push_out = ignore_rules_check::execute(&push_in, Some(ClientId::Claude));
        assert_eq!(push_out.kind, HookResultKind::Context);
        let updated_ignore = fs::read_to_string(repo.join(".gitignore")).unwrap();
        assert!(updated_ignore.contains("/local-scratch/"));
        return;
    }

    let root = tempdir().unwrap();
    run_isolated(
        "ignore_rules_check_adds_base_patterns_flags_tracked_and_respects_modes",
        CHILD,
        root.path(),
    );
}

#[test]
fn ignore_rules_check_respects_wildcard_and_negation_under_agents() {
    const CHILD: &str = "NHM_COV_IGNORE_AGENTS_ROOT";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);
        write_hook_env(
            root_path,
            "Ignore-Rules-Check",
            "RULE_FILE_PATTERNS=advisory\nECOSYSTEM_PATTERNS=report\n",
        );

        let base_without_agents = [
            "/.ai/",
            "/.specify/",
            "/specs/",
            "/secrets.md",
            "/explain-AI.md",
            "/reference.md",
            "/CLAUDE.md",
            "/AGENTS.md",
            "/.claude/",
            "/.kiro/",
            "/.codex/",
            "/.cursor/",
            "/.cline/",
            "/graphify-out/",
            "/.codebase-memory/",
            "/plans/",
            ".ignoreme",
            "**/.ignoreme",
            "/.env",
            "/.env.*",
            "!/.env.example",
            "!/.env.sample",
            "!/.env.template",
            "!/.env.dist",
        ]
        .join("\n");

        // 1) Wildcard + negation keeps .gitignore byte-identical and allows tracked marketplace manifest.
        let repo = root_path.join("repo-negation");
        fs::create_dir_all(&repo).unwrap();
        init_repo(&repo);
        let gi_content = format!(
            "{base_without_agents}\n/.agents/*\n!/.agents/plugins/\n/.agents/plugins/*\n!/.agents/plugins/marketplace.json\n"
        );
        fs::write(repo.join(".gitignore"), gi_content.as_bytes()).unwrap();
        let manifest = repo.join(".agents/plugins/marketplace.json");
        fs::create_dir_all(manifest.parent().unwrap()).unwrap();
        fs::write(&manifest, "{\"name\":\"demo\"}\n").unwrap();
        git_ok(
            &repo,
            &["add", ".gitignore", ".agents/plugins/marketplace.json"],
        );
        git_ok(&repo, &["commit", "-m", "track marketplace manifest"]);

        let before_bytes = fs::read(repo.join(".gitignore")).unwrap();
        for (ev, sid) in [("GitPrePush", "ag-push-1"), ("Stop", "ag-stop-1")] {
            let inp = HookInput {
                hook_event_name: Some(ev.to_owned()),
                cwd: Some(repo.to_str().unwrap().to_owned()),
                session_id: Some(sid.to_owned()),
                ..HookInput::default()
            };
            let out = ignore_rules_check::execute(&inp, Some(ClientId::Claude));
            assert_eq!(out.kind, HookResultKind::Silent, "{ev}: {}", out.message);
            assert_eq!(fs::read(repo.join(".gitignore")).unwrap(), before_bytes);
        }

        // 2) Tracked private files under .agents/ without negation still warn; manifest stays allowed.
        fs::write(repo.join(".agents/private-note.txt"), "private\n").unwrap();
        fs::write(repo.join(".agents/plugins/private.json"), "{}\n").unwrap();
        git_ok(
            &repo,
            &[
                "add",
                "-f",
                ".agents/private-note.txt",
                ".agents/plugins/private.json",
            ],
        );
        git_ok(&repo, &["commit", "-m", "track private files"]);
        for (ev, sid, expected) in [
            ("GitPrePush", "ag-push-2", HookResultKind::Context),
            ("Stop", "ag-stop-2", HookResultKind::Block),
        ] {
            let inp = HookInput {
                hook_event_name: Some(ev.to_owned()),
                cwd: Some(repo.to_str().unwrap().to_owned()),
                session_id: Some(sid.to_owned()),
                ..HookInput::default()
            };
            let out = ignore_rules_check::execute(&inp, Some(ClientId::Claude));
            assert_eq!(out.kind, expected, "{ev}: {}", out.message);
            assert!(
                out.message.contains("TRACKED, preserve/untrack:"),
                "{}",
                out.message
            );
            assert!(
                out.message.contains(".agents/private-note.txt"),
                "{}",
                out.message
            );
            assert!(
                out.message.contains(".agents/plugins/private.json"),
                "{}",
                out.message
            );
            assert!(
                !out.message.contains(".agents/plugins/marketplace.json"),
                "{}",
                out.message
            );
            assert_eq!(fs::read(repo.join(".gitignore")).unwrap(), before_bytes);
        }

        // 3) Missing any .agents rule still appends /.agents/.
        let repo_missing = root_path.join("repo-missing");
        fs::create_dir_all(&repo_missing).unwrap();
        init_repo(&repo_missing);
        fs::write(
            repo_missing.join(".gitignore"),
            format!("{base_without_agents}\n"),
        )
        .unwrap();
        let miss_out = ignore_rules_check::execute(
            &HookInput {
                hook_event_name: Some("GitPrePush".to_owned()),
                cwd: Some(repo_missing.to_str().unwrap().to_owned()),
                session_id: Some("ag-miss".to_owned()),
                ..HookInput::default()
            },
            Some(ClientId::Claude),
        );
        assert_eq!(miss_out.kind, HookResultKind::Context);
        assert!(
            miss_out
                .message
                .contains("Added 1 .gitignore patterns: /.agents/"),
            "{}",
            miss_out.message
        );
        assert!(
            fs::read_to_string(repo_missing.join(".gitignore"))
                .unwrap()
                .lines()
                .any(|l| l.trim() == "/.agents/")
        );

        // 4) Wholesale negation !/.agents/* after /.agents/* cancels coverage and re-adds /.agents/.
        let repo_cancel = root_path.join("repo-cancel");
        fs::create_dir_all(&repo_cancel).unwrap();
        init_repo(&repo_cancel);
        fs::write(
            repo_cancel.join(".gitignore"),
            format!("{base_without_agents}\n/.agents/*\n!/.agents/*\n"),
        )
        .unwrap();
        let cancel_out = ignore_rules_check::execute(
            &HookInput {
                hook_event_name: Some("GitPrePush".to_owned()),
                cwd: Some(repo_cancel.to_str().unwrap().to_owned()),
                session_id: Some("ag-cancel".to_owned()),
                ..HookInput::default()
            },
            Some(ClientId::Claude),
        );
        assert_eq!(cancel_out.kind, HookResultKind::Context);
        assert!(
            cancel_out
                .message
                .contains("Added 1 .gitignore patterns: /.agents/"),
            "{}",
            cancel_out.message
        );
        assert!(
            fs::read_to_string(repo_cancel.join(".gitignore"))
                .unwrap()
                .lines()
                .any(|l| l.trim() == "/.agents/")
        );
        return;
    }

    let root = tempdir().unwrap();
    run_isolated(
        "ignore_rules_check_respects_wildcard_and_negation_under_agents",
        CHILD,
        root.path(),
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
