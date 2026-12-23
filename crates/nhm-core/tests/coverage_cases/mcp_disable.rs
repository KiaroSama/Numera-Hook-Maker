use super::*;
use uuid::Uuid;

#[test]
fn resolves_disabled_mcps_across_all_five_harnesses() {
    let dir = std::env::temp_dir().join(format!("nhm_mcp_dis_{}", Uuid::new_v4().simple()));
    assert!(fs::create_dir_all(dir.join(".claude")).is_ok());

    let proj = r"G:\Program Files\Demo App";
    let claude_json = dir.join("claude.json");
    let settings = dir.join(".claude").join("settings.local.json");
    let gemini = dir.join("project-policies.json");
    let codex = dir.join("config.toml");
    let hermes = dir.join("hermes.yaml");

    assert!(
        fs::write(
            &claude_json,
            r#"{"projects":{
                    "G:/Program Files/Demo App":{"disabledMcpServers":["REA"]},
                    "G:\\Program Files\\Demo App":{"disabledMcpServers":["blender"]}
                }}"#,
        )
        .is_ok()
    );
    assert!(
            fs::write(
                &settings,
                r#"{"deniedMcpServers":[{"serverName":"SOFA"}],"permissions":{"deny":["mcp__Numera-Telegram-mcp__*"]}}"#,
            )
            .is_ok()
        );
    assert!(
            fs::write(
                &gemini,
                r#"{"projects":[{"matchKey":"g:/program files/demo app","disabledMcpServers":["Graphify-mcp"],"disabledPlugins":["fast-anything"]}]}"#,
            )
            .is_ok()
        );
    assert!(
            fs::write(
                &codex,
                "[projects.'g:\\program files\\demo app']\ndisabled_mcp_servers = [\"Playwright\"]\n[projects.'g:\\program files\\demo app'.mcp_servers.Snyk]\nenabled = false\n",
            )
            .is_ok()
        );
    assert!(fs::write(&hermes, "plugins:\n  disabled:\n    - slint\n").is_ok());

    let settings_list = vec![settings.to_string_lossy().into_owned()];
    let disabled = get_project_disabled_mcp_servers_with_paths(
        proj,
        &HarnessDisablePaths {
            user_claude_json: &claude_json.to_string_lossy(),
            settings_paths: &settings_list,
            gemini_policies_json: &gemini.to_string_lossy(),
            codex_config_toml: &codex.to_string_lossy(),
            hermes_config_yaml: &hermes.to_string_lossy(),
        },
    );

    for expected in [
        "REA",
        "blender",
        "SOFA",
        "Numera-Telegram-mcp",
        "Graphify-mcp",
        "fast-anything",
        "Playwright",
        "Snyk",
        "slint-docs",
        "slint-preview",
    ] {
        assert!(
            test_mcp_server_disabled(&disabled, expected),
            "missing {expected} in {disabled:?}"
        );
    }
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn push_csv_scalars_preserves_quoted_commas() {
    let mut out = Vec::new();
    push_csv_scalars(r#""alpha,beta", 'gamma,delta', plain"#, &mut out);
    assert_eq!(out, vec!["alpha,beta", "gamma,delta", "plain"]);
}
