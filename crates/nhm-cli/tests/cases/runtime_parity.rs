use crate::common::IsolatedEnv;
use nhm_manager::registry::storage::read_install_registry;
use serde_json::json;
use std::fs;

const NAME: &str = "Ai-Memory-Load";

fn install(env: &IsolatedEnv, scope: &str) -> String {
    let output = env.run(
        &[
            "install",
            "--tool-root",
            env.tool_root.to_str().unwrap(),
            "--hook",
            NAME,
            "--target-project",
            env.project.to_str().unwrap(),
            "--scope",
            scope,
            "--clients",
            "claude,codex",
        ],
        "",
        None,
    );
    assert_eq!(output.code, 0, "{}", output.stderr);
    read_install_registry(&env.tool_root).installs[0]
        .id()
        .to_owned()
}

fn run(env: &IsolatedEnv, client: &str, id: &str) -> String {
    let input = json!({"cwd":env.project,"session_id":"fixture","hook_event_name":"SessionStart"});
    let out = env.run(
        &["hook", NAME, "--client", client, "--record-id", id],
        &input.to_string(),
        None,
    );
    assert_eq!(out.code, 0, "{}", out.stderr);
    out.stdout_json().expect("memory context")["hookSpecificOutput"]["additionalContext"]
        .as_str()
        .unwrap()
        .to_owned()
}

#[test]
fn migrated_hook_settings_survive_repair_and_do_not_leak_between_clients() {
    let env = IsolatedEnv::new();
    let legacy = env.project.join(".claude/hooks/Hook-Maker").join(NAME);
    let canonical = env
        .project
        .join(".codex/hooks/Numera-Hook-Maker")
        .join(NAME);
    for folder in [&legacy, &canonical, &env.project.join(".ai")] {
        fs::create_dir_all(folder).unwrap();
    }
    fs::write(legacy.join(".env"), "\u{feff}max_chars=5\r\n").unwrap();
    fs::write(
        canonical.join(".env"),
        "MAX_CHARS=2\n# test\n max_Chars = 7",
    )
    .unwrap();
    fs::write(env.project.join(".env"), "MAX_CHARS=1").unwrap();
    let id = install(&env, "project");
    let repaired = env.run(
        &[
            "repair",
            "--tool-root",
            env.tool_root.to_str().unwrap(),
            "--record-id",
            &id,
            "--client",
            "claude",
            "--apply",
        ],
        "",
        None,
    );
    assert_eq!(repaired.code, 0, "{}", repaired.stderr);
    let memory = env.project.join(".ai/memory.md");
    fs::write(&memory, "🌍abcSECRET").unwrap();
    let claude = run(&env, "claude", &id);
    assert!(
        claude.contains("🌍abc") && !claude.contains("SECRET"),
        "{claude}"
    );
    assert!(claude.contains("truncated at 5 chars"));
    fs::write(&memory, "🌍abcdeTAIL").unwrap();
    let codex = run(&env, "codex", &id);
    assert!(
        codex.contains("🌍abcde") && !codex.contains("TAIL"),
        "{codex}"
    );
    fs::write(&memory, "ordinary payload").unwrap();
    assert!(run(&env, "claude", "0000000000").contains("ordinary payload"));
    fs::write(&memory, "plain payload").unwrap();
    assert!(run(&env, "claude", "").contains("plain payload"));
    assert_eq!(
        fs::read_to_string(canonical.join(".env")).unwrap(),
        "MAX_CHARS=2\n# test\n max_Chars = 7"
    );
}

// dirs::home_dir uses the Windows known folder, outside the test home.
#[cfg(unix)]
#[test]
fn global_registration_reads_only_the_global_client_configuration() {
    let env = IsolatedEnv::new();
    let folder = env.home_dir.join(".claude/hooks/Hook-Maker").join(NAME);
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join(".env"), "MAX_CHARS=3").unwrap();
    fs::create_dir_all(env.project.join(".ai")).unwrap();
    fs::write(env.project.join(".ai/memory.md"), "abcDEF").unwrap();
    let id = install(&env, "global");
    let reg = read_install_registry(&env.tool_root);
    let rec = reg.installs[0].as_managed().unwrap();
    assert!(
        rec.clients["claude"]
            .as_ref()
            .unwrap()
            .command
            .contains(&id)
    );
    let out = run(&env, "claude", &id);
    assert!(out.contains("abc") && !out.contains("DEF"), "{out}");
}

fn remove(env: &IsolatedEnv, id: &str, options: &[&str]) -> crate::common::NhlOutput {
    let mut args = vec![
        "uninstall",
        "--tool-root",
        env.tool_root.to_str().unwrap(),
        "--record-id",
        id,
    ];
    args.extend_from_slice(options);
    env.run(&args, "", None)
}

#[test]
fn preview_then_retire_only_the_owned_project_state() {
    let env = IsolatedEnv::new();
    let id = install(&env, "project");
    let settings = env.project.join(".claude/settings.local.json");
    let prior = fs::read(&settings).unwrap();
    let config = env
        .project
        .join(".claude/hooks/Numera-Hook-Maker")
        .join(NAME)
        .join(".env");
    fs::create_dir_all(config.parent().unwrap()).unwrap();
    fs::write(&config, "MAX_CHARS=9").unwrap();
    let state = env.local_app_data.join("HookMaker/state");
    fs::create_dir_all(&state).unwrap();
    let reg = read_install_registry(&env.tool_root);
    let root = &reg.installs[0].as_managed().unwrap().target_project_root;
    let key = nhm_core::hash::short_hash(&nhm_core::paths::normalize_path(root).to_lowercase());
    let marker = state.join(format!("AiMemoryLoad-{key}.txt"));
    let other = state.join("AiMemoryLoad-other.txt");
    for file in [&marker, &other] {
        fs::write(file, "keep").unwrap();
    }
    let result = env.root.join("report.json");
    let out = remove(
        &env,
        &id,
        &[
            "--what-if",
            "--complete",
            "--result-path",
            result.to_str().unwrap(),
        ],
    );
    assert_eq!(out.code, 0, "{}", out.stderr);
    let report: serde_json::Value = serde_json::from_slice(&fs::read(result).unwrap()).unwrap();
    assert_eq!(report["dryRun"], true);
    assert_eq!(report["recordId"], id);
    assert_eq!(report["overall"], "ok");
    assert_eq!(fs::read(&settings).unwrap(), prior);
    assert_eq!(read_install_registry(&env.tool_root).installs.len(), 1);
    assert!(marker.exists());
    assert_ne!(
        remove(&env, &id, &["--complete", "--clients", "claude"]).code,
        0
    );
    assert_eq!(remove(&env, &id, &["--clients", "codex"]).code, 0);
    assert!(marker.exists());
    let out = remove(&env, &id, &["--complete"]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(!marker.exists());
    assert!(other.is_file());
    assert_eq!(fs::read_to_string(config).unwrap(), "MAX_CHARS=9");
    assert!(read_install_registry(&env.tool_root).installs.is_empty());
    assert_eq!(remove(&env, &id, &[]).code, 0);
}

#[test]
fn uninstall_recovers_interrupted_registry_only_after_preview() {
    use nhm_manager::registry::storage::{
        REGISTRY_META_NAME, REGISTRY_TX_NAME, get_install_registry_dir, get_install_state_dir,
    };
    let env = IsolatedEnv::new();
    let id = install(&env, "project");
    let state = get_install_state_dir(&env.tool_root);
    let dir = get_install_registry_dir(&env.tool_root);
    let marker = state.join(REGISTRY_TX_NAME);
    let generation = "a".repeat(32);
    let backup = state.join(format!("install-registry-backup-{generation}.d"));
    fs::create_dir(&backup).unwrap();
    let mut before = Vec::new();
    for name in [REGISTRY_META_NAME.to_owned(), format!("{id}.json")] {
        let bytes = fs::read(dir.join(&name)).unwrap();
        fs::write(backup.join(&name), &bytes).unwrap();
        before.push(json!({"name":name, "sha256":nhm_core::hash::sha256_hex(&bytes)}));
    }
    let tx = json!({
        "schema":1, "generation":generation, "hadDirectory":true,
        "beforeFiles":before, "expectedFiles":[], "expectedRecords":[]
    });
    fs::write(&marker, tx.to_string()).unwrap();
    let preview = remove(&env, &id, &["--what-if"]);
    assert_eq!(preview.code, 0, "{}", preview.stderr);
    assert!(marker.exists());
    let out = remove(&env, &id, &[]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(!marker.exists());
    assert!(read_install_registry(&env.tool_root).installs.is_empty());
}

#[test]
fn forget_requires_unreadable_row_and_never_touches_registrations() {
    let env = IsolatedEnv::new();
    let id = install(&env, "project");
    let flags = ["--forget-unreadable-record"];
    let settings = env.project.join(".claude/settings.local.json");
    let prior = fs::read(&settings).unwrap();
    assert_ne!(remove(&env, &id, &flags).code, 0);
    assert_ne!(remove(&env, &id, &["--forget-alias-record"]).code, 0);
    let path = nhm_manager::registry::storage::record_path(&env.tool_root, &id).unwrap();
    let mut rec: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
    rec["schema"] = json!(99);
    fs::write(&path, rec.to_string()).unwrap();
    assert_ne!(remove(&env, &id, &[]).code, 0);
    let preview = remove(&env, &id, &[flags[0], "--what-if"]);
    assert_eq!(preview.code, 0, "{}", preview.stderr);
    assert!(path.exists());
    assert_eq!(remove(&env, &id, &flags).code, 0);
    assert!(!path.exists());
    assert_eq!(fs::read(settings).unwrap(), prior);
}

#[test]
fn sync_removal_checks_ownership_and_preserves_peer_routes_and_recoverable_state() {
    use nhm_hooks::cross_project_sync::route_state::get_state_paths;
    let env = IsolatedEnv::new();
    let source = env.root.join("source");
    let peer = env.root.join("peer");
    for root in [&source, &peer, &env.project] {
        fs::create_dir_all(root.join(".ai")).unwrap();
    }
    let config = env.tool_root.join("routing.json");
    let selected = json!({"id":"linked","source":{"root":source,"name":"from"},"destination":{"root":env.project,"name":"to"}});
    let keep = json!({"id":"direct","source":{"root":source,"name":"from"},"destination":{"root":peer,"name":"peer"}});
    let cfg = json!({"defaults":{"initialSyncMode":"review"},"profiles":[{"id":"pair","name":"Pair","routes":[selected,keep]},{"id":"other","name":"Other","routes":[]}]});
    fs::write(&config, cfg.to_string()).unwrap();
    let out = env.run(
        &[
            "install",
            "--hook",
            "Cross-Project-.ai-Knowledge-Sync",
            "--target-project",
            env.project.to_str().unwrap(),
            "--tool-root",
            env.tool_root.to_str().unwrap(),
            "--profile",
            "pair",
            "--config-path",
            config.to_str().unwrap(),
            "--clients",
            "claude",
        ],
        "",
        None,
    );
    assert_eq!(out.code, 0, "{}", out.stderr);
    let id = read_install_registry(&env.tool_root).installs[0]
        .id()
        .to_owned();
    let root = env.project.join(".ai");
    let (state, legacy) = get_state_paths(
        root.to_str().unwrap(),
        "pair",
        "linked",
        &nhm_core::paths::normalize_path(source.to_str().unwrap()),
    );
    let scan = std::path::Path::new(&state).with_extension("scan");
    fs::create_dir_all(scan.parent().unwrap()).unwrap();
    fs::write(&legacy, "legacy").unwrap();
    fs::write(&scan, "scan").unwrap();
    fs::write(&state, "{}").unwrap();
    let before = fs::read(env.project.join(".claude/settings.local.json")).unwrap();
    assert_ne!(remove(&env, &id, &["--complete"]).code, 0);
    assert_eq!(
        fs::read(env.project.join(".claude/settings.local.json")).unwrap(),
        before
    );
    fs::write(
        &state,
        json!({"profileId":"pair","routeId":"linked","sourceRoot":source}).to_string(),
    )
    .unwrap();
    let check = remove(&env, &id, &["--what-if", "--complete"]);
    assert_eq!(check.code, 0, "{}", check.stderr);
    assert_eq!(fs::read_to_string(&config).unwrap(), cfg.to_string());
    assert!(scan.is_file());
    let out = remove(&env, &id, &["--complete"]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    let changed: serde_json::Value = serde_json::from_slice(&fs::read(config).unwrap()).unwrap();
    assert_eq!(changed["profiles"][0]["routes"], json!([keep]));
    assert_eq!(changed["profiles"][1], cfg["profiles"][1]);
    assert_eq!(fs::read_to_string(legacy).unwrap(), "legacy");
    assert!(!scan.exists());
    assert_eq!(
        fs::read_dir(root.join(".cross-project-sync/retired").join(id))
            .unwrap()
            .count(),
        2
    );
}

#[cfg(unix)]
#[test]
fn only_a_covered_alias_can_be_forgotten() {
    use nhm_manager::registry::{model::derive_install_record_id, storage::record_path};
    let env = IsolatedEnv::new();
    let id = install(&env, "project");
    let alias = env.root.join("alias");
    std::os::unix::fs::symlink(&env.project, &alias).unwrap();
    let duplicate = derive_install_record_id(NAME, alias.to_str().unwrap(), "");
    let mut row = read_install_registry(&env.tool_root).installs[0]
        .as_managed()
        .unwrap()
        .clone();
    row.id = duplicate.clone();
    row.target_project_root = alias.to_string_lossy().into_owned();
    let file = record_path(&env.tool_root, &duplicate).unwrap();
    fs::write(&file, serde_json::to_string(&row).unwrap()).unwrap();
    let settings = env.project.join(".claude/settings.local.json");
    let before = fs::read(&settings).unwrap();
    assert_ne!(remove(&env, &duplicate, &[]).code, 0);
    let out = remove(&env, &duplicate, &["--forget-alias-record"]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(!file.exists());
    assert_eq!(read_install_registry(&env.tool_root).installs[0].id(), id);
    assert_eq!(fs::read(settings).unwrap(), before);
}

#[test]
fn preview_refuses_registration_drift_and_corrupt_registry() {
    let env = IsolatedEnv::new();
    let id = install(&env, "project");
    let settings = env.project.join(".claude/settings.local.json");
    let changed = fs::read_to_string(&settings)
        .unwrap()
        .replace("--record-id", "--different-id");
    fs::write(&settings, &changed).unwrap();
    assert_ne!(remove(&env, &id, &["--what-if"]).code, 0);
    assert_ne!(remove(&env, &id, &[]).code, 0);
    let dir = nhm_manager::registry::storage::get_install_registry_dir(&env.tool_root);
    fs::write(dir.join("bad.json"), "{").unwrap();
    assert_ne!(remove(&env, &id, &["--forget-unreadable-record"]).code, 0);
    assert_eq!(fs::read_to_string(settings).unwrap(), changed);
    assert_ne!(remove(&env, "../bad", &[]).code, 0);
}

fn project_hook(env: &IsolatedEnv, name: &str) -> String {
    let out = env.run(
        &[
            "install",
            "--tool-root",
            env.tool_root.to_str().unwrap(),
            "--target-project",
            env.project.to_str().unwrap(),
            "--hook",
            name,
            "--clients",
            "claude",
        ],
        "",
        None,
    );
    assert_eq!(out.code, 0, "{}", out.stderr);
    read_install_registry(&env.tool_root)
        .installs
        .iter()
        .find_map(|r| r.as_managed().filter(|m| m.friendly_name == name))
        .unwrap()
        .id
        .clone()
}

#[test]
fn companion_removal_keeps_order_and_user_hook_through_repair_and_reinstall() {
    let env = IsolatedEnv::new();
    crate::common::init_git_repo(&env.project);
    let hooks = env.project.join(".git/hooks");
    fs::create_dir_all(&hooks).unwrap();
    let wrapper = hooks.join("pre-push");
    let previous = b"#!/bin/sh\necho original\n";
    fs::write(&wrapper, previous).unwrap();
    let owner = project_hook(&env, "Ignore-Rules-Check");
    let secrets = project_hook(&env, "Secrets-Check");
    let utf8 = project_hook(&env, "Utf8-Encoding-Check");
    let original = fs::read_to_string(&wrapper).unwrap();
    let dir = hooks.join("Hook-Maker/Secrets-Check");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(".env"), "EXAMPLE=1").unwrap();
    assert_eq!(
        nhm_manager::installer::native_git::native_runtime(&env.project, "secrets-check"),
        Some(dir)
    );
    fs::write(&wrapper, format!("{original}echo user-edit\n")).unwrap();
    assert_ne!(remove(&env, &secrets, &["--complete"]).code, 0);
    assert_ne!(remove(&env, &owner, &[]).code, 0);
    fs::write(&wrapper, &original).unwrap();
    let preview = remove(&env, &secrets, &["--what-if", "--complete"]);
    assert_eq!(preview.code, 0, "{}", preview.stderr);
    assert_eq!(fs::read_to_string(&wrapper).unwrap(), original);
    let out = remove(&env, &secrets, &["--complete"]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    let body = fs::read_to_string(&wrapper).unwrap();
    assert!(!body.contains("Secrets-Check") && body.contains("Utf8-Encoding-Check"));
    assert_eq!(remove(&env, &utf8, &[]).code, 0);
    assert_eq!(project_hook(&env, "Ignore-Rules-Check"), owner);
    let body = fs::read_to_string(&wrapper).unwrap();
    assert!(!body.contains("Secrets-Check") && !body.contains("Utf8-Encoding-Check"));
    project_hook(&env, "Utf8-Encoding-Check");
    project_hook(&env, "Secrets-Check");
    assert_eq!(fs::read_to_string(&wrapper).unwrap(), original);
    assert_eq!(remove(&env, &owner, &[]).code, 0);
    assert_eq!(fs::read(wrapper).unwrap(), previous);
}

#[test]
fn complete_removal_binds_threshold_and_shortlist_to_project() {
    let env = IsolatedEnv::new();
    let state = env.local_app_data.join("HookMaker/state");
    fs::create_dir_all(&state).unwrap();
    let id = project_hook(&env, "Large-File-Check");
    let reg = read_install_registry(&env.tool_root);
    let record = reg.installs[0].as_managed().unwrap();
    let root = nhm_core::paths::normalize_path(&record.target_project_root).to_lowercase();
    let runtime = &record.clients["claude"].as_ref().unwrap().runtime_root;
    let folder = std::path::Path::new(runtime).join("Large-File-Check");
    fs::create_dir_all(&folder).unwrap();
    fs::write(folder.join(".env"), "LINE_THRESHOLD=700").unwrap();
    let key = nhm_core::hash::short_hash(&format!("{root}|700"));
    let file = state.join(format!("LargeFileCheck-{key}.txt"));
    fs::write(&file, "previous").unwrap();
    let out = remove(&env, &id, &["--complete"]);
    assert_eq!(out.code, 0, "{}", out.stderr);
    assert!(!file.exists());
    let id = project_hook(&env, "Skills-Check");
    let key = nhm_core::hash::short_hash(&root);
    let marker = state.join(format!("SkillsCheck-shortlist-{key}-123456789a.txt"));
    let other = state.join(format!("SkillsCheck-shortlist-{key}-other.txt"));
    fs::write(&marker, "marker").unwrap();
    fs::write(&other, "other").unwrap();
    assert_eq!(remove(&env, &id, &["--complete"]).code, 0);
    assert!(!marker.exists() && other.exists());
}

#[test]
fn ordinary_removal_clears_the_cleanup_signal_but_keeps_history_and_foreign_state() {
    let env = IsolatedEnv::new();
    let id = project_hook(&env, "Test-Temp-Cleanup");
    let reg = read_install_registry(&env.tool_root);
    let root = &reg.installs[0].as_managed().unwrap().target_project_root;
    let key = nhm_core::hash::short_hash(&nhm_core::paths::normalize_path(root).to_lowercase());
    let state = env.local_app_data.join("HookMaker/state");
    fs::create_dir_all(&state).unwrap();
    let marker = state.join(format!("TestTempCleanup-result-{key}.json"));
    let history = state.join(format!("StopBlock-TestTempCleanup-{key}.txt"));
    fs::write(&marker, "{}").unwrap();
    fs::write(&history, "keep").unwrap();
    assert_eq!(remove(&env, &id, &["--what-if"]).code, 0);
    assert!(marker.is_file());
    assert_eq!(remove(&env, &id, &[]).code, 0);
    assert!(!marker.exists());
    assert!(history.is_file());
}

#[test]
fn busy_lifecycle_refuses_mutation_but_permits_preview() {
    let env = IsolatedEnv::new();
    let id = install(&env, "project");
    let _guard = nhm_manager::registry::storage::enter_install_lifecycle(&env.tool_root).unwrap();
    let out = remove(&env, &id, &[]);
    assert_ne!(out.code, 0);
    assert!(out.stderr.contains("owns this registry"));
    assert_eq!(remove(&env, &id, &["--what-if"]).code, 0);
    assert_eq!(read_install_registry(&env.tool_root).installs.len(), 1);
}
