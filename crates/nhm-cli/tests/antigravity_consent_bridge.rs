use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::{Value, json};

fn run_bridge(bin: &std::path::Path, payload: &Value, temp_home: &std::path::Path) -> Value {
    let mut child = Command::new(bin)
        .args(["bridge", "antigravity"])
        .env("HOME", temp_home)
        .env("USERPROFILE", temp_home)
        .env("LOCALAPPDATA", temp_home.join("local"))
        .env("APPDATA", temp_home.join("roaming"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bridge");
    child
        .stdin
        .take()
        .expect("stdin")
        .write_all(payload.to_string().as_bytes())
        .expect("write payload");
    let out = child.wait_with_output().expect("wait bridge");
    assert!(
        out.status.success(),
        "bridge failed ({}): stderr={}",
        out.status,
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("bridge stdout json")
}

#[test]
fn antigravity_bridge_persists_consent_before_pre_tool_use() {
    let bin = std::path::Path::new(env!("CARGO_BIN_EXE_numera-hook-maker"));
    let tmp = tempfile::tempdir().expect("tempdir");
    let home = tmp.path().join("home");
    let project = tmp.path().join("Numera Browser");
    let agents_dir = project.join(".agents");
    std::fs::create_dir_all(&home).expect("mkdir home");
    std::fs::create_dir_all(&agents_dir).expect("mkdir .agents");

    let root = project.to_string_lossy().into_owned();
    let sid = format!("bridge-consent-{}", std::process::id());
    let pre_cmd = format!(
        "\"{}\" hook Test-Run-Guard --client antigravity",
        bin.display()
    );
    std::fs::write(
        agents_dir.join("numera-hooks.json"),
        json!({
            "hooks": {
                "PreToolUse": [{
                    "matcher": "Bash",
                    "hooks": [{ "type": "command", "command": pre_cmd, "timeout": 30 }]
                }]
            }
        })
        .to_string(),
    )
    .expect("write numera-hooks.json");

    for scope in ["test", "build"] {
        let ev = json!({
            "hookEventName": "PreInvocation",
            "conversationId": sid,
            "workspacePaths": [root],
            "lastUserInput": format!("<USER_REQUEST>\n::allow-local-ci \"{root}\" {scope}\n</USER_REQUEST>")
        });
        let _ = run_bridge(bin, &ev, &home);
    }

    let pre = json!({
        "hookEventName": "PreToolUse",
        "conversationId": sid,
        "workspacePaths": [root],
        "toolCall": {
            "name": "run_command",
            "id": "tc-1",
            "args": {
                "CommandLine": "cargo run --locked --manifest-path dashboard/Cargo.toml --bin dashboard-build"
            }
        }
    });
    let res = run_bridge(bin, &pre, &home);
    assert_eq!(res["decision"], "allow", "unexpected bridge result: {res}");
}
