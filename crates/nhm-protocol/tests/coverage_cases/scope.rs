use super::*;

#[test]
fn bounded_walk_reports_partial_results_instead_of_silent_success() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    fs::create_dir(root.join("src")).unwrap();
    fs::write(root.join("src/module.rs"), "fixture").unwrap();
    fs::write(root.join("README.md"), "# Fixture").unwrap();

    let full = get_advisory_project_files(&root, &[], AdvisoryWalkOptions::default());
    assert!(full.complete);
    assert!(full.reasons.is_empty());
    assert_eq!(full.files.len(), 2);

    for (options, reason) in [
        (
            AdvisoryWalkOptions {
                max_depth: 0,
                ..Default::default()
            },
            "depthLimit",
        ),
        (
            AdvisoryWalkOptions {
                max_directories: 1,
                ..Default::default()
            },
            "directoryLimit",
        ),
        (
            AdvisoryWalkOptions {
                max_entries: 1,
                ..Default::default()
            },
            "entryLimit",
        ),
        (
            AdvisoryWalkOptions {
                timeout_ms: 0,
                ..Default::default()
            },
            "timeLimit",
        ),
    ] {
        let partial = get_advisory_project_files(&root, &[], options);
        assert!(!partial.complete);
        assert_eq!(partial.reasons, [reason]);
        assert!(partial.files.len() < full.files.len());
    }
}

#[cfg(unix)]
#[test]
fn symlink_root_is_refused_and_nested_symlink_is_not_followed() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    let real = root.join("real");
    fs::create_dir(&real).unwrap();
    fs::write(real.join("marker"), "fixture").unwrap();
    let link = root.join("link");
    symlink(&real, &link).unwrap();
    let refused = get_advisory_project_files(&link, &[], AdvisoryWalkOptions::default());
    assert_eq!(refused.reasons, ["reparseRoot"]);
    assert!(refused.files.is_empty());
    let walked = get_advisory_project_files(&root, &[], AdvisoryWalkOptions::default());
    assert!(walked.complete);
    assert_eq!(walked.files, [real.join("marker")]);
}

#[test]
fn excluded_dirs_and_reparse_check_behave_deterministically() {
    let merged = get_hook_excluded_dirs(&["", "   ", ".git", "custom-out", "custom-out"]);
    assert!(merged.iter().any(|d| d == ".git"));
    assert_eq!(
        merged.iter().filter(|d| d.as_str() == "custom-out").count(),
        1
    );
    assert_eq!(merged.iter().filter(|d| d.as_str() == ".git").count(), 1);

    let dir = tempfile::tempdir().unwrap();
    assert!(!is_reparse_or_symlink(&dir.path().join("missing")));
    let file = dir.path().join("plain.txt");
    fs::write(&file, "ok").unwrap();
    assert!(!is_reparse_or_symlink(&file));
}

#[test]
fn prompt_classifiers_cover_bilingual_feature_structure_bug_and_xml_filtering() {
    assert!(!test_feature_request_prompt("   "));
    assert!(test_feature_request_prompt(
        "make it possible to export csv"
    ));
    assert!(test_feature_request_prompt("یک فیچر جدید اضافه کن"));
    assert!(!test_feature_request_prompt("fix crash in login"));
    assert!(!test_feature_request_prompt("tell me the weather"));

    assert!(!test_codebase_structure_prompt(""));
    assert!(test_codebase_structure_prompt(
        "معماری پروژه چطور کار می‌کند"
    ));
    assert!(!test_codebase_structure_prompt("say hello"));

    assert!(!test_project_changing_prompt("   "));
    assert!(test_project_changing_prompt("add a new panel"));
    assert!(test_project_changing_prompt("refactor parser module"));
    assert!(test_project_changing_prompt("خطا در اجرا"));
    assert!(!test_project_changing_prompt("what time is it"));

    // XML blocks stripped; unclosed XML tag returns empty string; oversized returns empty string.
    assert!(get_action_prompt_text("").is_empty());
    assert!(get_action_prompt_text(&"a".repeat(MAX_PROMPT_SCAN_BYTES + 1)).is_empty());
    assert_eq!(
        get_action_prompt_text("<note>secret</note>Run check"),
        "Run check"
    );
    assert!(get_action_prompt_text("<open>no close").is_empty());
    assert_eq!(
        get_action_prompt_text("Check Vec<String> and Result<i32, String>"),
        "Check Vec<String> and Result<i32, String>"
    );
    assert_eq!(
        get_action_prompt_text("before\n~~~\nhidden\n~~~\nafter\n> quoted\n    indented"),
        "before\n \nafter"
    );
    assert_eq!(
        get_action_prompt_text("keep ``inner `tick` code`` end and `unclosed"),
        "keep   end and `unclosed"
    );
    assert_eq!(
        get_action_prompt_text("before\n```\nunclosed fence"),
        "before"
    );

    assert!(!test_explicit_research_prompt(""));
    assert!(!test_explicit_research_prompt(
        &"a".repeat(MAX_PROMPT_SCAN_BYTES + 1)
    ));
    assert!(test_explicit_research_prompt("::deep-research."));
    assert!(!test_explicit_research_prompt("please ::deep-research"));
    assert!(get_research_workflow_reminder(true).contains("RESEARCH:"));
    assert!(get_research_workflow_reminder(false).contains("::deep-research:"));
}

#[test]
fn operation_mcp_reminder_covers_rules_dedupe_and_unverified_state() {
    use crate::client::ClientId;
    use crate::client_override::push_hook_client_override;
    use serde_json::json;

    let _guard = push_hook_client_override(Some(ClientId::OpenCode));
    let sdir = tempfile::tempdir().unwrap();
    let empty_input = json!({"session_id": "s-op", "prompt": "   "});
    assert!(get_operation_mcp_reminder(&empty_input, "opencode", "/proj", sdir.path()).is_empty());

    let benign = json!({"session_id": "s-op", "prompt": "rename variable foo to bar"});
    assert!(get_operation_mcp_reminder(&benign, "opencode", "/proj", sdir.path()).is_empty());

    let multi = json!({
        "session_id": "s-op-1",
        "prompt": "Use scrapling, context-mode, omniroute, telegram-mcp, and REA now"
    });
    let first = get_operation_mcp_reminder(&multi, "", "/proj", sdir.path());
    assert!(first.contains("SCRAPLING:"));
    assert!(first.contains("CONTEXT-MODE:"));
    assert!(first.contains("OMNIROUTE:"));
    assert!(first.contains("TELEGRAM:"));
    assert!(first.contains("REA:"));
    // Second identical call is suppressed by the delivery claim.
    assert!(get_operation_mcp_reminder(&multi, "", "/proj", sdir.path()).is_empty());

    let no_session = json!({"prompt": "Use scrapling"});
    assert_eq!(
        get_operation_mcp_reminder(&no_session, "opencode", "/proj", sdir.path()),
        "Operation reminder unverified; no consent recorded."
    );
}

#[test]
fn advisory_and_env_walks_prune_planning_excluded_and_template_entries() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().canonicalize().unwrap();
    for rel in ["src", "plans", "specs", ".specify", "node_modules"] {
        fs::create_dir(root.join(rel)).unwrap();
        fs::write(root.join(rel).join("f.txt"), "x").unwrap();
    }
    fs::write(root.join(".env.local"), "A=1").unwrap();
    fs::write(root.join(".ENV.PROD"), "B=2").unwrap();
    for skip in [".env.example", ".env.sample", ".env.template", ".env.dist"] {
        fs::write(root.join(skip), "C=").unwrap();
    }

    let walked =
        get_advisory_project_files(&root, &["node_modules"], AdvisoryWalkOptions::default());
    assert!(walked.complete);
    let rels: Vec<String> = walked
        .files
        .iter()
        .map(|p| {
            p.strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/")
        })
        .collect();
    assert!(rels.contains(&"src/f.txt".to_owned()));
    for pruned in [
        "plans/f.txt",
        "specs/f.txt",
        ".specify/f.txt",
        "node_modules/f.txt",
    ] {
        assert!(
            !rels.contains(&pruned.to_owned()),
            "expected {pruned} to be pruned"
        );
    }

    let envs = get_project_env_files(&root, &["node_modules"]);
    let env_names: Vec<&str> = envs.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(env_names, vec![".env.local", ".ENV.PROD"]);
}
