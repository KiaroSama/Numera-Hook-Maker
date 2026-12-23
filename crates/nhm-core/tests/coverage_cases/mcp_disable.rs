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

fn try_link_dir(target: &Path, link: &Path) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(target, link).is_ok()
    }
    #[cfg(windows)]
    {
        if std::os::windows::fs::symlink_dir(target, link).is_ok() {
            return true;
        }
        std::process::Command::new("cmd")
            .args([
                "/C",
                "mklink",
                "/J",
                &link.to_string_lossy(),
                &target.to_string_lossy(),
            ])
            .output()
            .is_ok_and(|o| o.status.success())
    }
}

#[test]
fn resolves_disabled_mcps_through_directory_symlink_or_junction() {
    let dir = std::env::temp_dir().join(format!("nhm_mcp_sym_{}", Uuid::new_v4().simple()));
    let real_proj = dir.join("real-app");
    let real_sub = real_proj.join("sub");
    let link_proj = dir.join("link-app");
    assert!(fs::create_dir_all(&real_sub).is_ok());
    if !try_link_dir(&real_proj, &link_proj) {
        let _ = fs::remove_dir_all(&dir);
        return;
    }

    let claude_json = dir.join("claude.json");
    let settings = dir.join("settings.local.json");
    let gemini = dir.join("project-policies.json");
    let codex = dir.join("config.toml");
    let hermes = dir.join("hermes.yaml");
    assert!(fs::write(&settings, "{}").is_ok());
    assert!(fs::write(&hermes, "").is_ok());

    let real_norm = real_proj.to_string_lossy().replace('\\', "/");
    let real_sub_norm = real_sub.to_string_lossy().replace('\\', "/");
    let real_key = real_norm.to_ascii_lowercase();
    let real_sub_key = real_sub_norm.to_ascii_lowercase();

    assert!(
        fs::write(
            &claude_json,
            format!(
                r#"{{"projects":{{"{real_norm}":{{"disabledMcpServers":["Omniroute-ccr"]}}}}}}"#
            ),
        )
        .is_ok()
    );
    assert!(
        fs::write(
            &gemini,
            format!(
                r#"{{"projects":[
                    {{"matchKey":"{real_key}","path":"{real_norm}","disabledMcpServers":["blender"]}},
                    {{"matchKey":"{real_sub_key}","path":"{real_sub_norm}","disabledMcpServers":["REA"]}}
                ]}}"#
            ),
        )
        .is_ok()
    );
    assert!(
        fs::write(
            &codex,
            format!("[projects.'{real_key}']\ndisabled_mcp_servers = [\"Playwright\"]\n"),
        )
        .is_ok()
    );

    let settings_list = vec![settings.to_string_lossy().into_owned()];
    let paths = HarnessDisablePaths {
        user_claude_json: &claude_json.to_string_lossy(),
        settings_paths: &settings_list,
        gemini_policies_json: &gemini.to_string_lossy(),
        codex_config_toml: &codex.to_string_lossy(),
        hermes_config_yaml: &hermes.to_string_lossy(),
    };

    let disabled_root =
        get_project_disabled_mcp_servers_with_paths(&link_proj.to_string_lossy(), &paths);
    for expected in ["Omniroute-ccr", "blender", "Playwright"] {
        assert!(
            test_mcp_server_disabled(&disabled_root, expected),
            "missing {expected} via symlink in {disabled_root:?}"
        );
    }
    assert!(
        !test_mcp_server_disabled(&disabled_root, "REA"),
        "parent should not match sub policy: {disabled_root:?}"
    );

    let disabled_sub = get_project_disabled_mcp_servers_with_paths(
        &link_proj.join("sub").to_string_lossy(),
        &paths,
    );
    assert!(
        test_mcp_server_disabled(&disabled_sub, "REA"),
        "subdir via symlink should match longest policy: {disabled_sub:?}"
    );
    assert!(
        !test_mcp_server_disabled(&disabled_sub, "blender"),
        "longest-match subdir policy should win over parent: {disabled_sub:?}"
    );

    let missing = dir.join("does-not-exist");
    let disabled_missing =
        get_project_disabled_mcp_servers_with_paths(&missing.to_string_lossy(), &paths);
    assert!(disabled_missing.is_empty(), "{disabled_missing:?}");

    let _ = fs::remove_dir(&link_proj);
    let _ = fs::remove_dir_all(&dir);
}
