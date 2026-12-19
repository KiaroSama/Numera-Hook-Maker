use nhm_core::cbm_transcript::{
    get_cbm_cache_dir, get_cbm_cache_dir_from_client_config,
    get_cbm_server_command_from_client_config, get_cbm_service_config,
};
use serde_json::{Map, Value, json};
use std::fs;
use std::path::PathBuf;
use std::process::Command;

const CHILD_ENV: &str = "NHM_TEST_CBM_CONFIG_CHILD";

fn run_isolated(test_name: &str, envs: &[(&str, &str)]) {
    let exe = std::env::current_exe().expect("current test exe");
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", test_name, "--nocapture"])
        .env(CHILD_ENV, "1")
        .env_remove("HOOKMAKER_CLIENT")
        .env_remove("CLAUDE_PROJECT_DIR")
        .env_remove("CLAUDE_USER_JSON_PATH")
        .env_remove("CLAUDE_SETTINGS_FILES")
        .env_remove("CODEX_HOME")
        .env_remove("CBM_CACHE_DIR")
        .env_remove("CBM_RUNTIME_DIR")
        .env_remove("TEMP")
        .env_remove("TMP");
    for (k, v) in envs {
        cmd.env(k, v);
    }
    let out = cmd.output().expect("spawn isolated child test");
    assert!(
        out.status.success(),
        "isolated test {test_name} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn json_with_project(root: &str, project_val: Value) -> Value {
    let mut projects = Map::new();
    projects.insert(root.to_owned(), project_val);
    let mut doc = Map::new();
    doc.insert("projects".to_owned(), Value::Object(projects));
    Value::Object(doc)
}

#[test]
fn cbm_config_explicit_json_toml_and_validation_branches() {
    if std::env::var(CHILD_ENV).is_err() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().to_str().expect("utf8 home");
        run_isolated(
            "cbm_config_explicit_json_toml_and_validation_branches",
            &[("HOME", home), ("USERPROFILE", home)],
        );
        return;
    }

    let root = PathBuf::from(std::env::var("HOME").expect("HOME set"));
    let project = root.join("proj");
    fs::create_dir_all(&project).expect("proj dir");
    let proj_str = project.to_string_lossy().into_owned();

    // Non-object non-null config with explicit paths returns PowerShell-compatible error.
    let err = get_cbm_cache_dir(
        Some(Value::String("bad".to_owned())),
        Some(vec![proj_str.clone()]),
        proj_str.clone(),
    )
    .expect_err("expected ContainsKey error");
    assert!(err.contains("ContainsKey"), "{err}");

    // Bad candidates skipped: empty, missing, directory, invalid JSON, non-bool enabled,
    // non-array args, >128 args, non-string arg item.
    let bad_json = root.join("bad.json");
    fs::write(&bad_json, "{not-json").expect("write bad json");
    let non_bool = root.join("nonbool.json");
    fs::write(
        &non_bool,
        json!({"mcpServers":{"codebase-memory-mcp":{"command":"x","enabled":"yes"}}}).to_string(),
    )
    .expect("write nonbool");
    let non_arr = root.join("nonarr.json");
    fs::write(
        &non_arr,
        json!({"mcpServers":{"codebase-memory-mcp":{"command":"x","args":"str"}}}).to_string(),
    )
    .expect("write nonarr");
    let too_many_args: Vec<String> = (0..129).map(|i| format!("a{i}")).collect();
    let many = root.join("many.json");
    fs::write(
        &many,
        json!({"mcpServers":{"codebase-memory-mcp":{"command":"x","args":too_many_args}}})
            .to_string(),
    )
    .expect("write many");
    let bad_arg_item = root.join("badarg.json");
    fs::write(
        &bad_arg_item,
        json!({"mcpServers":{"codebase-memory-mcp":{"command":"x","args":["ok", 42]}}}).to_string(),
    )
    .expect("write badarg");
    let valid_json = root.join("valid.json");
    fs::write(
        &valid_json,
        format!(
            "\u{feff}{}",
            json!({
                "mcpServers": {
                    "codebase-memory-mcp": {
                        "command": "cbm-bin",
                        "args": ["--serve"],
                        "enabled": true,
                        "env": {
                            "CBM_CACHE_DIR": "  /srv/cache  ",
                            "CBM_RUNTIME_DIR": "/srv/rt",
                            "IGNORED": "nope"
                        }
                    }
                }
            })
        ),
    )
    .expect("write valid");

    let paths = vec![
        String::new(),
        root.join("missing.json").to_string_lossy().into_owned(),
        root.to_string_lossy().into_owned(),
        bad_json.to_string_lossy().into_owned(),
        non_bool.to_string_lossy().into_owned(),
        non_arr.to_string_lossy().into_owned(),
        many.to_string_lossy().into_owned(),
        bad_arg_item.to_string_lossy().into_owned(),
        valid_json.to_string_lossy().into_owned(),
    ];

    let svc = get_cbm_service_config(None, Some(&paths), &proj_str);
    assert!(!svc.disabled);
    assert_eq!(svc.command, "cbm-bin");
    assert_eq!(svc.arguments, vec!["--serve"]);
    assert_eq!(
        svc.environment.get("CBM_CACHE_DIR").map(String::as_str),
        Some("/srv/cache")
    );
    assert_eq!(
        svc.environment.get("CBM_RUNTIME_DIR").map(String::as_str),
        Some("/srv/rt")
    );
    assert!(!svc.environment.contains_key("IGNORED"));

    // Config overrides server env.
    let override_cfg = json!({"CBM_CACHE_DIR": " /override/cache "});
    let svc_override = get_cbm_service_config(Some(&override_cfg), Some(&paths), &proj_str);
    assert_eq!(
        svc_override
            .environment
            .get("CBM_CACHE_DIR")
            .map(String::as_str),
        Some("/override/cache")
    );
    assert_eq!(
        get_cbm_cache_dir(Some(override_cfg), Some(paths.clone()), proj_str.clone())
            .expect("cache"),
        json!("/override/cache")
    );
    assert_eq!(
        get_cbm_cache_dir_from_client_config(Some(paths.clone())).expect("client cache"),
        json!("/srv/cache")
    );
    assert_eq!(
        get_cbm_server_command_from_client_config(Some(paths)).expect("client cmd"),
        json!("cbm-bin")
    );

    // TOML null, invalid TOML, then valid TOML.
    let null_toml = root.join("null.toml");
    fs::write(&null_toml, "[mcp_servers.other]\ncommand = 'x'\n").expect("write null toml");
    let bad_toml = root.join("bad.toml");
    fs::write(&bad_toml, "[mcp_servers.codebase-memory-mcp]\nbroken\n").expect("write bad toml");
    let ok_toml = root.join("ok.toml");
    fs::write(
        &ok_toml,
        "[mcp_servers.codebase-memory-mcp]\ncommand = 'cbm-toml'\nargs = ['--fast']\nenv = { CBM_CACHE_DIR = '/toml/cache' }\n",
    )
    .expect("write ok toml");
    let toml_paths = vec![
        null_toml.to_string_lossy().into_owned(),
        bad_toml.to_string_lossy().into_owned(),
        ok_toml.to_string_lossy().into_owned(),
    ];
    let toml_svc = get_cbm_service_config(None, Some(&toml_paths), &proj_str);
    assert_eq!(toml_svc.command, "cbm-toml");
    assert_eq!(toml_svc.arguments, vec!["--fast"]);
    assert_eq!(
        toml_svc
            .environment
            .get("CBM_CACHE_DIR")
            .map(String::as_str),
        Some("/toml/cache")
    );

    // Disabled top-level entry in JSON.
    let disabled_json = root.join("disabled.json");
    fs::write(
        &disabled_json,
        json!({"mcpServers":{"codebase-memory-mcp":{"command":"x","enabled":false}}}).to_string(),
    )
    .expect("write disabled");
    let dis_svc = get_cbm_service_config(
        None,
        Some(&[disabled_json.to_string_lossy().into_owned()]),
        &proj_str,
    );
    assert!(dis_svc.disabled);
    assert_eq!(
        dis_svc.environment.get("CBM_CACHE_DIR").map(String::as_str),
        Some("")
    );

    // Fallback default cache dir under HOME when nothing configures CBM_CACHE_DIR.
    let empty_cfg = root.join("empty.json");
    fs::write(&empty_cfg, "{}").expect("write empty");
    let fallback = get_cbm_service_config(
        None,
        Some(&[empty_cfg.to_string_lossy().into_owned()]),
        &proj_str,
    );
    assert!(!fallback.disabled);
    let expected_default = root
        .join(".cache")
        .join("codebase-memory-mcp")
        .to_string_lossy()
        .into_owned();
    assert_eq!(
        fallback
            .environment
            .get("CBM_CACHE_DIR")
            .map(String::as_str),
        Some(expected_default.as_str())
    );
}

#[test]
fn cbm_config_disable_sources_and_default_client_discovery() {
    if std::env::var(CHILD_ENV).is_err() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().to_str().expect("utf8 home");
        let codex_home = dir.path().join("codex-home");
        let codex_str = codex_home.to_str().expect("utf8 codex");
        run_isolated(
            "cbm_config_disable_sources_and_default_client_discovery",
            &[
                ("HOME", home),
                ("USERPROFILE", home),
                ("CODEX_HOME", codex_str),
                ("HOOKMAKER_CLIENT", "codex"),
                ("CBM_CACHE_DIR", "/env/cache"),
                ("TEMP", "/env/temp"),
            ],
        );
        return;
    }

    let root = PathBuf::from(std::env::var("HOME").expect("HOME set"));
    let codex_home = PathBuf::from(std::env::var("CODEX_HOME").expect("CODEX_HOME set"));
    fs::create_dir_all(&codex_home).expect("codex dir");
    fs::write(
        codex_home.join("config.toml"),
        "[mcp_servers.codebase-memory-mcp]\ncommand = 'codex-cbm'\n",
    )
    .expect("write codex config");
    let proj = root.join("project");
    fs::create_dir_all(&proj).expect("project dir");
    let proj_str = proj.to_string_lossy().into_owned();

    let svc = get_cbm_service_config(None, None, &proj_str);
    assert!(!svc.disabled);
    assert_eq!(svc.command, "codex-cbm");
    assert_eq!(
        svc.environment.get("CBM_CACHE_DIR").map(String::as_str),
        Some("/env/cache")
    );
    assert_eq!(
        svc.environment.get("TEMP").map(String::as_str),
        Some("/env/temp")
    );

    // Disable via .claude.json disabledMcpServers override.
    let claude_disabled = root.join("claude_disabled.json");
    fs::write(
        &claude_disabled,
        json_with_project(
            &proj_str,
            json!({"disabledMcpServers": ["Codebase-Memory-mcp"]}),
        )
        .to_string(),
    )
    .expect("write claude disabled");
    let dis = get_cbm_service_config(
        None,
        Some(&[claude_disabled.to_string_lossy().into_owned()]),
        &proj_str,
    );
    assert!(dis.disabled);

    // Disable via project .claude/settings.json deniedMcpServers object entry.
    let claude_dir = proj.join(".claude");
    fs::create_dir_all(&claude_dir).expect("claude dir");
    fs::write(
        claude_dir.join("settings.json"),
        json!({"deniedMcpServers": [{"serverName": "Codebase-Memory-mcp"}]}).to_string(),
    )
    .expect("write settings");
    assert!(get_cbm_service_config(None, None, &proj_str).disabled);

    // Disable via project .claude/settings.local.json permissions.deny rule.
    fs::remove_file(claude_dir.join("settings.json")).expect("rm settings");
    fs::write(
        claude_dir.join("settings.local.json"),
        json!({"permissions": {"deny": ["mcp__Codebase-Memory-mcp__*"]}}).to_string(),
    )
    .expect("write settings.local");
    assert!(get_cbm_service_config(None, None, &proj_str).disabled);
}

#[test]
fn cbm_config_claude_env_overrides_and_client_detection() {
    if std::env::var(CHILD_ENV).is_err() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().to_str().expect("utf8 home");
        let user_json = dir.path().join("custom-claude.json");
        let s1 = dir.path().join("s1.json");
        let s2 = dir.path().join("s2.json");
        let settings_env = format!("{};{}", s1.display(), s2.display());
        run_isolated(
            "cbm_config_claude_env_overrides_and_client_detection",
            &[
                ("HOME", home),
                ("USERPROFILE", home),
                ("CLAUDE_PROJECT_DIR", home),
                (
                    "CLAUDE_USER_JSON_PATH",
                    user_json.to_str().expect("user json"),
                ),
                ("CLAUDE_SETTINGS_FILES", &settings_env),
            ],
        );
        return;
    }

    let root = PathBuf::from(std::env::var("HOME").expect("HOME set"));
    let user_json = PathBuf::from(std::env::var("CLAUDE_USER_JSON_PATH").expect("user json set"));
    let proj = root.join("p");
    fs::create_dir_all(&proj).expect("p dir");
    let proj_str = proj.to_string_lossy().into_owned();

    // CLAUDE_USER_JSON_PATH with project mcpServers.enabled=false disables CBM.
    fs::write(
        &user_json,
        json_with_project(
            &proj_str,
            json!({"mcpServers": {"Codebase-Memory-mcp": {"enabled": false}}}),
        )
        .to_string(),
    )
    .expect("write custom claude");
    assert!(get_cbm_service_config(None, None, &proj_str).disabled);

    // CLAUDE_USER_JSON_PATH valid entry + CLAUDE_SETTINGS_FILES string deniedMcpServers.
    fs::write(
        &user_json,
        json_with_project(
            &proj_str,
            json!({"mcpServers": {"codebase-memory-mcp": {"command": "claude-cbm"}}}),
        )
        .to_string(),
    )
    .expect("rewrite custom claude");
    fs::write(root.join("s1.json"), "{}").expect("write s1");
    fs::write(
        root.join("s2.json"),
        json!({"deniedMcpServers": ["Codebase-Memory-mcp"]}).to_string(),
    )
    .expect("write s2");
    assert!(get_cbm_service_config(None, None, &proj_str).disabled);
}

#[test]
fn cbm_config_claude_client_discovery_without_disable() {
    if std::env::var(CHILD_ENV).is_err() {
        let dir = tempfile::tempdir().expect("tempdir");
        let home = dir.path().to_str().expect("utf8 home");
        run_isolated(
            "cbm_config_claude_client_discovery_without_disable",
            &[
                ("HOME", home),
                ("USERPROFILE", home),
                ("HOOKMAKER_CLIENT", "claude"),
            ],
        );
        return;
    }

    let root = PathBuf::from(std::env::var("HOME").expect("HOME set"));
    let proj = root.join("app");
    fs::create_dir_all(&proj).expect("app dir");
    let proj_str = proj.to_string_lossy().into_owned();
    fs::write(
        proj.join(".mcp.json"),
        json!({"mcpServers": {"codebase-memory-mcp": {"command": "mcp-cbm"}}}).to_string(),
    )
    .expect("write .mcp.json");
    let svc = get_cbm_service_config(None, None, &proj_str);
    assert!(!svc.disabled);
    assert_eq!(svc.command, "mcp-cbm");
}
