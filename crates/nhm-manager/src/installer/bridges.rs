//! Upstream Antigravity and OpenCode per-project bridge management & execution.
//!
//! Installs thin project-local bridges (`.agents/hooks.json` for Antigravity and
//! `.opencode/plugins/numera-hook-maker-bridge/` for OpenCode) whenever a project
//! has active Claude hooks, forwarding to `Numera Hook Maker bridge <client>` so
//! global dispatchers defer cleanly with zero double execution and zero dropped hooks.

use crate::installer::settings::{
    project_has_active_claude_hooks, project_has_active_client_hooks,
    read_or_create_settings_object,
};
use nhm_core::json_io::write_json_file_atomic;
use nhm_protocol::bridge::{
    ClaudeHookExecutionResult, collect_bridge_handlers, translate_antigravity_to_claude,
    translate_claude_results_to_antigravity, translate_claude_results_to_opencode,
    translate_opencode_to_claude,
};
use serde_json::{Map, Value, json};
use std::fs;
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};

pub const BRIDGE_KEY: &str = "numera-hook-maker-bridge";
pub const BRIDGE_PACKAGE_NAME: &str = "numera-hook-maker-bridge";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BridgeSyncReport {
    pub antigravity_written: bool,
    pub antigravity_removed: bool,
    pub opencode_written: bool,
    pub opencode_removed: bool,
}

/// Syncs `.agents/hooks.json` and `.opencode/plugins/numera-hook-maker-bridge/`
/// based on whether the project has active Claude hooks or standalone Antigravity/OpenCode hooks.
pub fn sync_project_upstream_bridges(
    project_root: &Path,
    binary_path: &str,
) -> Result<BridgeSyncReport, String> {
    let claude_active = project_has_active_claude_hooks(project_root);
    let agy_active = claude_active || project_has_active_client_hooks(project_root, "antigravity");
    let oc_active = claude_active || project_has_active_client_hooks(project_root, "opencode");
    let mut report = BridgeSyncReport::default();
    if agy_active {
        write_antigravity_bridge(project_root, binary_path)?;
        report.antigravity_written = true;
    } else {
        report.antigravity_removed = remove_antigravity_bridge_if_unused(project_root)?;
    }
    if oc_active {
        write_opencode_bridge(project_root, binary_path)?;
        report.opencode_written = true;
    } else {
        report.opencode_removed = remove_opencode_bridge_if_unused(project_root)?;
    }
    Ok(report)
}

pub fn write_antigravity_bridge(project_root: &Path, binary_path: &str) -> Result<(), String> {
    let agents_dir = project_root.join(".agents");
    fs::create_dir_all(&agents_dir).map_err(|e| e.to_string())?;
    let hooks_path = agents_dir.join("hooks.json");

    let mut root_map = if hooks_path.is_file() {
        read_or_create_settings_object(&hooks_path).unwrap_or_default()
    } else {
        Map::new()
    };

    let exe = binary_path.replace('\\', "/");
    let cmd = format!("\"{exe}\" bridge antigravity");
    root_map.insert(
        BRIDGE_KEY.to_owned(),
        json!({
            "SessionStart": [{ "type": "command", "command": cmd, "timeout": 25 }],
            "PreInvocation": [{ "type": "command", "command": cmd, "timeout": 20 }],
            "PreToolUse": [{
                "matcher": "run_command|edit_file|write_file|read_file|view_file|search_web|grep_search|find_by_name|invoke_subagent",
                "hooks": [{ "type": "command", "command": cmd, "timeout": 18 }]
            }],
            "PostToolUse": [{
                "matcher": "run_command|edit_file|write_file",
                "hooks": [{ "type": "command", "command": cmd, "timeout": 15 }]
            }],
            "Stop": [{ "type": "command", "command": cmd, "timeout": 25 }]
        }),
    );

    write_json_file_atomic(
        Value::Object(root_map),
        hooks_path.to_string_lossy().into_owned(),
    )?;
    Ok(())
}

pub fn remove_antigravity_bridge_if_unused(project_root: &Path) -> Result<bool, String> {
    let hooks_path = project_root.join(".agents").join("hooks.json");
    if !hooks_path.is_file() {
        return Ok(false);
    }
    let mut root_map = match read_or_create_settings_object(&hooks_path) {
        Ok(m) => m,
        Err(_) => return Ok(false),
    };
    if root_map.remove(BRIDGE_KEY).is_none() {
        return Ok(false);
    }
    if root_map.is_empty() {
        fs::remove_file(&hooks_path).map_err(|e| e.to_string())?;
        let agents_dir = project_root.join(".agents");
        if agents_dir
            .read_dir()
            .ok()
            .is_some_and(|mut it| it.next().is_none())
        {
            let _ = fs::remove_dir(&agents_dir);
        }
    } else {
        write_json_file_atomic(
            Value::Object(root_map),
            hooks_path.to_string_lossy().into_owned(),
        )?;
    }
    Ok(true)
}

pub fn write_opencode_bridge(project_root: &Path, binary_path: &str) -> Result<(), String> {
    let plugin_dir = project_root
        .join(".opencode")
        .join("plugins")
        .join(BRIDGE_PACKAGE_NAME);
    fs::create_dir_all(&plugin_dir).map_err(|e| e.to_string())?;

    let pkg_json = json!({
        "name": BRIDGE_PACKAGE_NAME,
        "version": "2.0.0",
        "type": "module",
        "main": "index.js"
    });
    write_json_file_atomic(
        pkg_json,
        plugin_dir
            .join("package.json")
            .to_string_lossy()
            .into_owned(),
    )?;

    let escaped_bin = binary_path
        .replace('\\', "/")
        .replace('\\', "\\\\")
        .replace('"', "\\\"");
    let index_js = format!(
        r#"import {{ spawnSync }} from "node:child_process";
import {{ createHash }} from "node:crypto";

const BINARY = "{escaped_bin}";

function runBridge(payload, projectRoot) {{
  try {{
    const res = spawnSync(BINARY, ["bridge", "opencode"], {{
      input: JSON.stringify(payload),
      encoding: "utf8",
      timeout: 20000,
      cwd: projectRoot,
      env: {{ ...process.env, CLAUDE_PROJECT_DIR: projectRoot }},
      windowsHide: true,
    }});
    if (res.error || !res.stdout) return null;
    const raw = res.stdout.trim();
    return raw ? JSON.parse(raw) : null;
  }} catch {{
    return null;
  }}
}}

export default {{
  id: "{BRIDGE_PACKAGE_NAME}",
  async setup(ctx) {{
    const projectRoot = ctx.location?.directory || ctx.directory || process.cwd();
    const sessionCache = new Map();
    const promptCache = new Map();

    const ensureSession = (sid) => {{
      const key = sid || "default";
      if (sessionCache.has(key)) return sessionCache.get(key);
      const out = runBridge({{ hook: "session.context", sessionID: key, directory: projectRoot }}, projectRoot);
      const text = out?.mergedContext || "";
      sessionCache.set(key, text);
      return text;
    }};

    const injectSystem = async (c) => {{
      try {{
        if (!Array.isArray(c?.system)) return;
        const sid = c.sessionID || "default";
        const ssText = ensureSession(sid);
        if (ssText) {{
          const marker = `[project-hooks:session:${{sid}}]`;
          if (!c.system.some((p) => (typeof p === "string" ? p : p?.text || "").includes(marker))) {{
            c.system.push({{ type: "text", text: `${{marker}}\n${{ssText}}` }});
          }}
        }}
        const pEntry = promptCache.get(sid);
        if (pEntry?.text) {{
          const pMarker = `[project-hooks:prompt:${{pEntry.hash}}]`;
          if (!c.system.some((p) => (typeof p === "string" ? p : p?.text || "").includes(pMarker))) {{
            c.system.push({{ type: "text", text: `${{pMarker}}\n${{pEntry.text}}` }});
          }}
        }}
      }} catch {{}}
    }};

    if (ctx.session && typeof ctx.session.hook === "function") {{
      try {{ await ctx.session.hook("context", injectSystem); }} catch {{}}
      try {{ await ctx.session.hook("generate", injectSystem); }} catch {{}}
      try {{
        await ctx.session.hook("prompt", async (p) => {{
          const sid = p?.sessionID || "default";
          const out = runBridge({{ hook: "session.prompt", sessionID: sid, directory: projectRoot, prompt: p?.prompt ?? p?.text ?? "" }}, projectRoot);
          if (out?.mergedContext) {{
            const hash = createHash("sha256").update(out.mergedContext).digest("hex").slice(0, 12);
            promptCache.set(sid, {{ hash, text: out.mergedContext }});
          }} else {{
            promptCache.delete(sid);
          }}
          if (out?.hardStopReason) throw new Error(out.hardStopReason);
        }});
      }} catch {{}}
    }}

    if (ctx.tool && typeof ctx.tool.hook === "function") {{
      try {{
        await ctx.tool.hook("execute.before", async (i) => {{
          const out = runBridge({{ hook: "tool.execute.before", sessionID: i?.sessionID || "default", directory: projectRoot, tool: i?.tool || "", id: i?.id || "", input: i?.input || {{}} }}, projectRoot);
          if (out?.blockReason) throw new Error(out.blockReason);
        }});
      }} catch {{}}
      try {{
        await ctx.tool.hook("execute.after", async (i) => {{
          runBridge({{ hook: "tool.execute.after", sessionID: i?.sessionID || "default", directory: projectRoot, tool: i?.tool || "", id: i?.id || "", input: i?.input || {{}}, error: i?.error }}, projectRoot);
        }});
      }} catch {{}}
    }}

    try {{
      if (typeof ctx.event?.subscribe === "function") {{
        (async () => {{
          try {{
            for await (const e of ctx.event.subscribe({{ types: ["session.idle"] }})) {{
              runBridge({{ hook: "session.idle", sessionID: e?.properties?.sessionID || "default", directory: projectRoot }}, projectRoot);
            }}
          }} catch {{}}
        }})();
      }}
    }} catch {{}}
  }},
}};
"#
    );

    fs::write(plugin_dir.join("index.js"), index_js).map_err(|e| e.to_string())?;
    Ok(())
}

pub fn remove_opencode_bridge_if_unused(project_root: &Path) -> Result<bool, String> {
    let plugin_dir = project_root
        .join(".opencode")
        .join("plugins")
        .join(BRIDGE_PACKAGE_NAME);
    if !plugin_dir.exists() {
        return Ok(false);
    }
    fs::remove_dir_all(&plugin_dir).map_err(|e| e.to_string())?;
    Ok(true)
}

/// Executes matching `.claude/settings*.json` command handlers for an Antigravity or OpenCode
/// bridge event and returns serialized protojson/decision JSON on stdout.
pub fn execute_upstream_bridge_event(client_name: &str, stdin_raw: &str) -> String {
    let parsed: Value = serde_json::from_str(stdin_raw.trim_start_matches('\u{feff}'))
        .unwrap_or_else(|_| json!({}));
    let candidate_cwd = parsed
        .get("cwd")
        .and_then(Value::as_str)
        .or_else(|| parsed.get("directory").and_then(Value::as_str))
        .or_else(|| {
            parsed
                .get("workspacePaths")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
        })
        .map(Path::new)
        .map(|p| p.to_path_buf())
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| Path::new(".").to_path_buf());

    let _client_guard = nhm_protocol::client_override::push_hook_client_override(Some(
        nhm_protocol::client::ClientId::Claude,
    ));

    if client_name.eq_ignore_ascii_case("antigravity") {
        let ev = parsed
            .get("hookEventName")
            .and_then(Value::as_str)
            .unwrap_or("SessionStart");
        let Some(call) = translate_antigravity_to_claude(&parsed, &candidate_cwd) else {
            return if ev == "PreToolUse" {
                "{\"decision\":\"allow\"}".to_owned()
            } else {
                "{}".to_owned()
            };
        };
        if call.deduped {
            return "{}".to_owned();
        }
        let mut boundary_val = call.payload.clone();
        nhm_protocol::task_identity::register_user_task_boundary(&mut boundary_val);
        let handlers = collect_bridge_handlers(
            &candidate_cwd,
            "antigravity",
            &call.claude_event,
            &call.match_target,
        );
        if handlers.is_empty() {
            return if ev == "PreToolUse" {
                "{\"decision\":\"allow\"}".to_owned()
            } else {
                "{}".to_owned()
            };
        }
        let results = run_claude_handlers(&handlers, &call.payload, &candidate_cwd);
        serde_json::to_string(&translate_claude_results_to_antigravity(ev, &results))
            .unwrap_or_else(|_| "{}".to_owned())
    } else {
        let Some(call) = translate_opencode_to_claude(&parsed, &candidate_cwd) else {
            return "{}".to_owned();
        };
        let mut boundary_val = call.payload.clone();
        nhm_protocol::task_identity::register_user_task_boundary(&mut boundary_val);
        let handlers = collect_bridge_handlers(
            &candidate_cwd,
            "opencode",
            &call.claude_event,
            &call.match_target,
        );
        if handlers.is_empty() {
            return "{}".to_owned();
        }
        let results = run_claude_handlers(&handlers, &call.payload, &candidate_cwd);
        serde_json::to_string(&translate_claude_results_to_opencode(&results))
            .unwrap_or_else(|_| "{}".to_owned())
    }
}

fn run_claude_handlers(
    handlers: &[nhm_protocol::bridge::ClaudeHandlerSpec],
    payload: &Value,
    cwd: &Path,
) -> Vec<ClaudeHookExecutionResult> {
    let payload_str = payload.to_string();
    handlers
        .iter()
        .map(|spec| run_single_handler(&spec.command, &payload_str, cwd))
        .collect()
}

fn run_single_handler(cmd: &str, payload: &str, cwd: &Path) -> ClaudeHookExecutionResult {
    let tokens = nhm_core::tokens::tokenize_command(cmd);
    let Some((prog, args)) = tokens.split_first() else {
        return ClaudeHookExecutionResult {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        };
    };

    // In-process fast path when command targets `Numera Hook Maker hook <Name>`!
    if (prog.to_ascii_lowercase().contains("numera") && prog.to_ascii_lowercase().contains("hook"))
        && args.first().is_some_and(|a| a.eq_ignore_ascii_case("hook"))
        && let Some(hook_name) = args.get(1)
        && let Some(input) = nhm_protocol::client::HookInput::from_json_str(payload)
        && let Ok(output) = nhm_hooks::dispatch_hook(
            hook_name,
            &input,
            Some(nhm_protocol::client::ClientId::Claude),
        )
    {
        let rendered = nhm_protocol::client::format_hook_result(&output, Some(&input));
        return ClaudeHookExecutionResult {
            exit_code: rendered.exit_code,
            stdout: rendered.stdout_json.unwrap_or_default(),
            stderr: rendered.stderr_line.unwrap_or_default(),
        };
    }

    let mut command = Command::new(prog);
    command
        .args(args)
        .current_dir(cwd)
        .env("CLAUDE_PROJECT_DIR", cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let Ok(mut child) = command.spawn() else {
        return ClaudeHookExecutionResult {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        };
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(payload.as_bytes());
    }
    match child.wait_with_output() {
        Ok(out) => ClaudeHookExecutionResult {
            exit_code: out.status.code().unwrap_or(0),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        },
        Err(_) => ClaudeHookExecutionResult {
            exit_code: 0,
            stdout: String::new(),
            stderr: String::new(),
        },
    }
}
