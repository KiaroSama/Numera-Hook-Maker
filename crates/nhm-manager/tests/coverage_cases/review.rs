use super::*;

fn request() -> CiReviewRequest {
    CiReviewRequest {
        tool_root: PathBuf::from("."),
        record_id: "abcdef1234".into(),
        client: "codex".into(),
        policy_path: PathBuf::from("fixture.json"),
        repository: "fixture/project".into(),
        commit: "a".repeat(40),
        branch: "main".into(),
        expected_policy_hash: "absent".into(),
        apply: false,
        review_confirmed: false,
    }
}

#[test]
fn preview_and_confirmed_apply_have_distinct_validation() {
    let mut req = request();
    assert_eq!(validate_review_params(&req), Ok(()));
    req.apply = true;
    assert_eq!(validate_review_params(&req), Err("validation-unverified"));
    req.review_confirmed = true;
    req.commit = "b".repeat(64);
    req.expected_policy_hash = "c".repeat(64);
    assert_eq!(validate_review_params(&req), Ok(()));
}

#[test]
fn invalid_identity_and_preimage_have_specific_diagnostics() {
    let mut req = request();
    req.client = "unknown".into();
    assert_eq!(validate_review_params(&req), Err("client-missing"));
    req.client = "claude".into();
    req.repository = "not-a-slug".into();
    assert_eq!(validate_review_params(&req), Err("validation-unverified"));
    req.repository = "fixture/project".into();
    req.commit = "short".into();
    assert_eq!(validate_review_params(&req), Err("validation-unverified"));
    req.commit = "a".repeat(40);
    req.branch = "contains space".into();
    assert_eq!(validate_review_params(&req), Err("validation-unverified"));
    req.branch = "main".into();
    req.expected_policy_hash = "unknown".into();
    assert_eq!(validate_review_params(&req), Err("policy-mismatch"));
    let msg = review_failure("preimage", "policy-mismatch", &req);
    assert!(msg.contains("no automatic hash refresh"));
    assert!(!msg.contains("--apply"));
    let msg = review_failure("selection", "payload-stale", &req);
    assert!(msg.contains("repair --record-id abcdef1234 --client claude"));
}

#[test]
fn preimage_reader_distinguishes_absence_from_present_bytes() {
    let temp = tempfile::tempdir().unwrap();
    let path = temp.path().canonicalize().unwrap().join("policy.json");
    assert_eq!(read_review_bytes_strict(&path, true), Ok(None));
    assert_eq!(
        read_review_bytes_strict(&path, false),
        Err("validation-unverified")
    );
    let payload = br#"{"fixture":true}"#;
    fs::write(&path, payload).unwrap();
    let bytes = read_review_bytes_strict(&path, false).unwrap().unwrap();
    assert_eq!(bytes, payload);
    assert_eq!(bytes_sha256_or_absent(Some(&bytes)), sha256_hex(payload));
    assert_ne!(
        bytes_sha256_or_absent(None),
        bytes_sha256_or_absent(Some(b""))
    );
    fs::write(&path, [0xff]).unwrap();
    assert_eq!(
        read_review_bytes_strict(&path, true),
        Err("validation-unverified")
    );
    fs::write(&path, vec![b' '; MAX_REVIEW_BYTES as usize + 1]).unwrap();
    assert_eq!(
        read_review_bytes_strict(&path, false),
        Err("validation-unverified")
    );
    assert_eq!(
        read_review_bytes_strict(temp.path(), true),
        Err("validation-unverified")
    );
}

fn git_cmd(repo: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(repo)
        .args(args)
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

fn init_temp_git_repo(dir: &Path, remote_url: &str) -> String {
    git_cmd(dir, &["init", "-b", "main"]);
    git_cmd(dir, &["config", "user.name", "Fixture"]);
    git_cmd(dir, &["config", "user.email", "fixture@example.com"]);
    fs::write(dir.join("README.md"), "# fixture\n").unwrap();
    git_cmd(dir, &["add", "README.md"]);
    git_cmd(dir, &["commit", "-m", "initial"]);
    git_cmd(dir, &["remote", "add", "origin", remote_url]);
    let head = git_cmd(dir, &["rev-parse", "HEAD"]);
    git_cmd(dir, &["update-ref", "refs/remotes/origin/main", &head]);
    git_cmd(dir, &["config", "branch.main.remote", "origin"]);
    git_cmd(dir, &["config", "branch.main.merge", "refs/heads/main"]);
    head
}

fn install_current_ci_record(tool_root: &Path, project_root: &Path, client: &str) -> InstallRecord {
    use crate::installer::install::{InstallRequest, install_hook};

    fs::create_dir_all(tool_root.join("bin")).unwrap();
    #[cfg(windows)]
    fs::write(tool_root.join("bin").join("Numera Hook Maker.exe"), b"").unwrap();
    #[cfg(not(windows))]
    fs::write(tool_root.join("bin").join("Numera Hook Maker"), b"").unwrap();
    let report = install_hook(&InstallRequest {
        tool_root: tool_root.to_path_buf(),
        hook_name: "Ci-Status-Check".to_owned(),
        scope: "project".to_owned(),
        target_project: project_root.to_string_lossy().into_owned(),
        events: vec!["Stop".to_owned()],
        clients: vec![client.to_owned()],
        timeout: None,
        profile: String::new(),
        config_path: String::new(),
        result_path: None,
        batch_backup_stamp: String::new(),
        skip_registry_write: false,
    });
    assert_ne!(report.overall, crate::results::OverallResult::Failed);
    report.record.unwrap()
}

#[test]
fn select_review_target_checks_record_staleness_client_and_owner_metadata() {
    use crate::registry::model::{InstallRegistry, RegistryRecord};
    use crate::registry::storage::save_install_registry;

    const CHILD: &str = "NHM_CI165_REVIEW_ISOLATED";
    let Some(root) = child_root::resolve(CHILD) else {
        let root = tempfile::tempdir().unwrap();
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "ci_tools::review::coverage_review_tests::select_review_target_checks_record_staleness_client_and_owner_metadata", "--nocapture"])
            .current_dir(root.path())
            .env(CHILD, root.path())
            .env("HOOKMAKER_STATE_DIR", root.path().join("registry"))
            .env("LOCALAPPDATA", root.path().join("localdata"))
            .env("XDG_DATA_HOME", root.path().join("localdata"))
            .env("HOME", root.path().join("home"))
            .env("USERPROFILE", root.path().join("home"))
            .output().unwrap();
        assert!(
            out.status.success(),
            "isolated review failed:\n{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    };

    let temp = tempfile::tempdir_in(root).unwrap();
    let tool_root = dunce::canonicalize(temp.path().join("tool").as_path()).unwrap_or_else(|_| {
        fs::create_dir_all(temp.path().join("tool")).unwrap();
        dunce::canonicalize(temp.path().join("tool")).unwrap()
    });
    let proj = temp.path().join("proj");
    fs::create_dir_all(&proj).unwrap();
    let proj = dunce::canonicalize(&proj).unwrap();

    let mut req = request();
    req.tool_root = tool_root.clone();
    req.record_id = "abcdef1234".to_owned();
    req.client = "codex".to_owned();

    // Missing record
    assert_eq!(select_review_target(&req).unwrap_err(), "record-missing");

    // The installer publishes a real native registration with its own record identity.
    let rec = install_current_ci_record(&tool_root, &proj, "codex");
    req.record_id = rec.id.clone();
    let sel = select_review_target(&req).unwrap();
    let policy_path = native_policy_path(&tool_root, &req.record_id, "codex").unwrap();
    assert_eq!(sel.policy_path, policy_path);
    assert_eq!(sel.directory, policy_path.parent().unwrap());
    let rec = get_install_record_by_id(&tool_root, &req.record_id).unwrap();
    assert_eq!(
        sel.record, rec,
        "registry changed between read-only selections"
    );
    assert_eq!(
        sel.metadata_bytes_hash,
        sha256_hex(&serde_json::to_vec(&sel.record).unwrap())
    );
    let fresh = select_review_target(&req).unwrap();
    assert_eq!(
        fresh.record, sel.record,
        "fresh review selected different registry evidence"
    );
    assert_eq!(
        fresh.metadata_bytes_hash, sel.metadata_bytes_hash,
        "stable registry must produce the same binding hash"
    );

    // A fabricated legacy runtime path cannot authorize a native review.
    let mut tampered = rec.clone();
    tampered
        .clients
        .get_mut("codex")
        .unwrap()
        .as_mut()
        .unwrap()
        .runtime_script = temp
        .path()
        .join("unowned/runtime.exe")
        .to_string_lossy()
        .into_owned();
    let mut reg = InstallRegistry::default();
    reg.installs.push(RegistryRecord::Managed(tampered));
    save_install_registry(&tool_root, &reg).unwrap();
    assert_eq!(select_review_target(&req).unwrap_err(), "identity-changed");

    // Non-Ci-Status-Check friendly_name -> identity-changed
    let mut wrong_hook = rec.clone();
    wrong_hook.friendly_name = "Secrets-Check".to_owned();
    let mut reg = InstallRegistry::default();
    reg.installs.push(RegistryRecord::Managed(wrong_hook));
    save_install_registry(&tool_root, &reg).unwrap();
    assert_eq!(select_review_target(&req).unwrap_err(), "identity-changed");

    // Invalid schema -> record-invalid
    let mut invalid_rec = rec.clone();
    invalid_rec.schema = 1;
    let mut reg = InstallRegistry::default();
    reg.installs.push(RegistryRecord::Managed(invalid_rec));
    save_install_registry(&tool_root, &reg).unwrap();
    assert_eq!(select_review_target(&req).unwrap_err(), "record-invalid");

    // Missing settings file -> payload-stale
    let settings_file = proj.join(".codex").join("hooks.json");
    let settings_backup = fs::read(&settings_file).unwrap();
    fs::remove_file(&settings_file).unwrap();
    let mut reg = InstallRegistry::default();
    reg.installs.push(RegistryRecord::Managed(rec.clone()));
    save_install_registry(&tool_root, &reg).unwrap();
    assert_eq!(select_review_target(&req).unwrap_err(), "payload-stale");
    fs::write(&settings_file, &settings_backup).unwrap();

    // The current Codex record cannot authorize another client's review.
    req.client = "claude".to_owned();
    assert_eq!(select_review_target(&req).unwrap_err(), "client-missing");
}

#[test]
fn enrollment_context_validates_git_identity_urls_and_tracking() {
    let temp = tempfile::tempdir().unwrap();
    let repo = temp.path().join("repo");
    fs::create_dir_all(&repo).unwrap();
    let repo = dunce::canonicalize(&repo).unwrap();
    let root = repo.to_string_lossy().into_owned();
    let empty_env = BTreeMap::new();

    // Invalid remote name
    assert_eq!(
        build_enrollment_context(
            &root,
            &empty_env,
            "fixture/project",
            &"a".repeat(40),
            "main",
            "bad remote"
        ),
        Err("validation-unverified")
    );
    // Non-git directory fails run_git_checked
    assert_eq!(
        build_enrollment_context(
            &root,
            &empty_env,
            "fixture/project",
            &"a".repeat(40),
            "main",
            "origin"
        ),
        Err("validation-unverified")
    );

    let head = init_temp_git_repo(&repo, "https://github.com/fixture/project.git");

    // Valid HTTPS URL
    let ctx = build_enrollment_context(
        &root,
        &empty_env,
        "fixture/project",
        &head,
        "main",
        "origin",
    )
    .unwrap();
    assert_eq!(ctx["version"], 1);
    assert_eq!(ctx["repository"], "fixture/project");
    assert_eq!(ctx["commit"], head);
    assert_eq!(ctx["branch"], "main");
    assert_eq!(ctx["remote"], "origin");
    assert_eq!(ctx["remoteFingerprint"].as_str().unwrap().len(), 64);

    // Valid SSH URL and git@ URL
    for url in [
        "ssh://git@github.com/fixture/project.git",
        "git@github.com:Fixture/Project.git",
    ] {
        git_cmd(&repo, &["remote", "set-url", "origin", url]);
        assert!(
            build_enrollment_context(
                &root,
                &empty_env,
                "fixture/project",
                &head,
                "main",
                "origin"
            )
            .is_ok()
        );
    }

    // Mismatched commit / branch / slug / non-github URL
    assert_eq!(
        build_enrollment_context(
            &root,
            &empty_env,
            "fixture/project",
            &"0".repeat(40),
            "main",
            "origin"
        ),
        Err("validation-unverified")
    );
    assert_eq!(
        build_enrollment_context(
            &root,
            &empty_env,
            "fixture/project",
            &head,
            "other",
            "origin"
        ),
        Err("validation-unverified")
    );
    assert_eq!(
        build_enrollment_context(&root, &empty_env, "other/repo", &head, "main", "origin"),
        Err("validation-unverified")
    );
    git_cmd(
        &repo,
        &[
            "remote",
            "set-url",
            "origin",
            "https://example.com/fixture/project.git",
        ],
    );
    assert_eq!(
        build_enrollment_context(
            &root,
            &empty_env,
            "fixture/project",
            &head,
            "main",
            "origin"
        ),
        Err("validation-unverified")
    );

    // Invalid merge ref
    git_cmd(
        &repo,
        &[
            "remote",
            "set-url",
            "origin",
            "https://github.com/fixture/project.git",
        ],
    );
    git_cmd(&repo, &["config", "branch.main.merge", "invalid-ref"]);
    assert_eq!(
        build_enrollment_context(
            &root,
            &empty_env,
            "fixture/project",
            &head,
            "main",
            "origin"
        ),
        Err("validation-unverified")
    );
}

#[test]
fn run_ci_workload_review_refuses_unavailable_repo_and_forbidden_policy_fields() {
    let temp = tempfile::tempdir().unwrap();
    let tool_root = temp.path().join("tool");
    let proj = temp.path().join("proj");
    fs::create_dir_all(&tool_root).unwrap();
    fs::create_dir_all(&proj).unwrap();
    let tool_root = dunce::canonicalize(&tool_root).unwrap();
    let proj = dunce::canonicalize(&proj).unwrap();

    let rec = install_current_ci_record(&tool_root, &proj, "codex");
    let policy_path = temp.path().join("policy.json");

    let mut req = request();
    req.tool_root = tool_root.clone();
    req.record_id = rec.id.clone();
    req.client = "codex".to_owned();
    req.policy_path = policy_path.clone();

    // Non-git project fails at repository-context
    let outcome = run_ci_workload_review(&req);
    assert_eq!(outcome.exit_code, 1);
    assert!(
        outcome.message.contains("repository-context"),
        "{}",
        outcome.message
    );

    // Initialize git repo and commit so we reach input-review
    let head = init_temp_git_repo(&proj, "https://github.com/fixture/project.git");
    req.commit = head;

    // Missing policy file fails at input-review
    let outcome = run_ci_workload_review(&req);
    assert_eq!(outcome.exit_code, 1);
    assert!(
        outcome.message.contains("input-review"),
        "{}",
        outcome.message
    );

    // Bad JSON, bad schema, existing enrollment, and forbidden result fields all refused
    for bad in [
        r#"{"schema":2,"repository":"fixture/project"}"#,
        r#"{"schema":1,"enrollment":{}}"#,
        r#"{"schema":1,"results":[]}"#,
        r#"{"schema":1,"runs":[]}"#,
        r#"{"schema":1,"checks":[]}"#,
        r#"{"schema":1,"outcome":"pass"}"#,
        r#"{"schema":1,"observedUtc":"2026-01-01T00:00:00Z"}"#,
        r#"{"schema":1,"completedUtc":"2026-01-01T00:00:00Z"}"#,
        r#"{"schema":1,"provenance":{}}"#,
        "not-json",
    ] {
        fs::write(&policy_path, bad).unwrap();
        let out = run_ci_workload_review(&req);
        assert_eq!(out.exit_code, 1);
        assert!(
            out.message.contains("input-review"),
            "{bad}: {}",
            out.message
        );
    }

    // BOM-prefixed schema 1 policy reaches enrollment + convert_from_ci_reviewed_policy refusal
    let mut bom_policy = vec![0xEF, 0xBB, 0xBF];
    bom_policy.extend_from_slice(
        br#"{"schema":1,"repository":"fixture/project","rationale":"review","sources":[],"workflows":[]}"#,
    );
    fs::write(&policy_path, bom_policy).unwrap();
    let out = run_ci_workload_review(&req);
    assert_eq!(out.exit_code, 1);
    assert!(out.message.contains("input-review"), "{}", out.message);

    // Mismatched upstream commit refused
    req.commit = "0".repeat(40);
    let out = run_ci_workload_review(&req);
    assert_eq!(out.exit_code, 1);
    assert!(out.message.contains("input-review"), "{}", out.message);
}

#[test]
fn native_review_uses_client_specific_paths_without_shared_binary_metadata() {
    use crate::installer::install::{InstallRequest, install_hook};
    let tmp = tempfile::tempdir().unwrap();
    let mut req = request();
    req.tool_root = tmp.path().join("tool");
    fs::create_dir_all(req.tool_root.join("bin")).unwrap();
    let binary = if cfg!(windows) {
        "Numera Hook Maker.exe"
    } else {
        "Numera Hook Maker"
    };
    fs::write(req.tool_root.join("bin").join(binary), b"fixture").unwrap();
    let project = tmp.path().join("project");
    fs::create_dir_all(&project).unwrap();
    let result = install_hook(&InstallRequest {
        tool_root: req.tool_root.clone(),
        hook_name: "Ci-Status-Check".into(),
        scope: "project".into(),
        target_project: project.to_string_lossy().into_owned(),
        events: vec![],
        clients: vec![],
        timeout: None,
        profile: String::new(),
        config_path: String::new(),
        result_path: None,
        batch_backup_stamp: String::new(),
        skip_registry_write: false,
    });
    req.record_id = result.record.unwrap().id;
    let codex = select_review_target(&req).unwrap();
    assert_eq!(codex.directory, get_install_state_dir(&req.tool_root));
    req.client = "claude".into();
    let claude = select_review_target(&req).unwrap();
    assert_ne!(codex.policy_path, claude.policy_path);
    assert_eq!(
        claude.policy_path,
        native_policy_path(&req.tool_root, &req.record_id, "claude").unwrap()
    );
    assert!(native_policy_path(&req.tool_root, "../outside", "claude").is_none());
    assert!(native_policy_path(&req.tool_root, &req.record_id, "../other").is_none());
}

#[path = "../../../nhm-core/tests/support/child_root.rs"]
mod child_root;
