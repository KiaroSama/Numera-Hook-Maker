use std::fs;
use std::process::Command;

use serde_json::json;
use tempfile::tempdir;

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_numera-hook-maker")
}

#[test]
fn cli_covers_help_version_status_validate_cost_bridge_hook_fleet_and_errors() {
    let dir = tempdir().unwrap();
    let root = dir.path();
    let proj = root.join("proj");
    let home = root.join("home");
    let state = root.join("state");
    fs::create_dir_all(proj.join(".claude")).unwrap();
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&state).unwrap();

    let run = |args: &[&str], stdin_data: Option<&str>| {
        use std::io::Write;
        use std::process::Stdio;
        let mut cmd = Command::new(bin_path());
        cmd.args(args)
            .current_dir(&proj)
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env("LOCALAPPDATA", root.join("localdata"))
            .env("APPDATA", root.join("appdata"))
            .env("XDG_DATA_HOME", root.join("xdgdata"))
            .env("HOOKMAKER_STATE_DIR", &state)
            .env("HOOKMAKER_ROOT", root.join("hmroot"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = cmd.spawn().unwrap();
        if let Some(data) = stdin_data
            && let Some(mut si) = child.stdin.take()
        {
            let _ = si.write_all(data.as_bytes());
        }
        child.wait_with_output().unwrap()
    };

    let ver = run(&["--version"], None);
    assert!(ver.status.success());
    let help = run(&["--help"], None);
    assert!(help.status.success());
    assert!(String::from_utf8_lossy(&help.stdout).contains("Numera Hook Maker"));

    let bad_arg = run(&["definitely-not-a-subcommand"], None);
    assert!(!bad_arg.status.success());

    let status_out = run(
        &["status", "--project-root", proj.to_str().unwrap(), "--json"],
        None,
    );
    let _ = (status_out.status.code(), status_out.stdout.len());

    let cfg = root.join("hooks.json");
    fs::write(&cfg, json!({"hooks": {}}).to_string()).unwrap();
    let vc_ok = run(
        &["validate-config", "--config-path", cfg.to_str().unwrap()],
        None,
    );
    let _ = vc_ok.status.code();
    let vc_bad = run(
        &[
            "validate-config",
            "--config-path",
            root.join("missing.json").to_str().unwrap(),
        ],
        None,
    );
    assert!(!vc_bad.status.success());

    let tx = root.join("tx.jsonl");
    fs::write(
        &tx,
        json!({
            "subtype": "stop_hook_summary",
            "hookInfos": [{"command": "\"Numera Hook Maker\" hook Rules-Check", "durationMs": 55.0}]
        })
        .to_string()
            + "\n",
    )
    .unwrap();
    let cr = run(
        &[
            "report-cost",
            "--transcript-path",
            tx.to_str().unwrap(),
            "--json",
        ],
        None,
    );
    assert!(cr.status.success());
    assert!(String::from_utf8_lossy(&cr.stdout).contains("Rules-Check"));

    let br_agy = run(&["bridge", "antigravity"], Some("{}"));
    assert!(br_agy.status.success());
    let br_oc = run(&["bridge", "opencode"], Some("{}"));
    assert!(br_oc.status.success());
    let br_bad = run(&["bridge", "unknown-client"], Some("{}"));
    assert!(br_bad.status.success());
    assert_eq!(String::from_utf8_lossy(&br_bad.stdout).trim(), "{}");

    for args in [&["hook", "Rules-Check"][..], &["bridge", "opencode"]] {
        for invalid in [
            "{private-sentinel",
            "[]",
            r#"{"cwd":"private-sentinel","CWD":2}"#,
        ] {
            let bad = run(args, Some(invalid));
            assert!(!bad.status.success());
            assert!(bad.stdout.is_empty());
            assert!(!String::from_utf8_lossy(&bad.stderr).contains("private-sentinel"));
        }
    }
    let bom = run(&["bridge", "opencode"], Some("\u{feff}{}"));
    assert!(bom.status.success());
    let hook_in = json!({
        "hook_event_name": "SessionStart",
        "cwd": proj.to_string_lossy(),
        "session_id": "cli-w3b"
    })
    .to_string();
    let hk_ok = run(
        &["hook", "Rules-Check", "--client", "claude"],
        Some(&hook_in),
    );
    let _ = hk_ok.status.code();
    let hk_unk = run(&["hook", "No-Such-Hook"], Some(&hook_in));
    assert!(!hk_unk.status.success());

    let fleet = run(&["update-fleet", "--json"], None);
    let _ = fleet.status.code();

    let rel = run(&["relocate", "--dry-run"], None);
    let _ = rel.status.code();

    let gr = run(
        &[
            "run-tests-guarded",
            "--file-path",
            "git",
            "--arguments-json",
            "[\"--version\"]",
            "--timeout-seconds",
            "15",
            "--run-id",
            "cli-w3b-gr",
        ],
        None,
    );
    let _ = gr.status.code();

    let rev = run(
        &[
            "ci-review",
            "--record-id",
            "missing",
            "--client",
            "claude",
            "--policy-path",
            cfg.to_str().unwrap(),
            "--repository",
            "Acme/Demo",
            "--commit",
            &"a".repeat(40),
            "--branch",
            "main",
        ],
        None,
    );
    assert!(!rev.status.success());
}
