//! Upstream Antigravity and OpenCode per-project bridge management & execution.
//!
//! Installs thin project-local bridges (`.agents/hooks.json` for Antigravity and
//! `.opencode/plugins/numera-hook-maker-bridge/` for OpenCode) whenever a project
//! has active Claude hooks, forwarding to `Numera Hook Maker bridge <client>` so
//! global dispatchers defer cleanly with zero double execution and zero dropped hooks.

use crate::installer::settings::{
    checked_claude_hooks, checked_client_hooks, read_or_create_settings_object,
};
use nhm_core::json_io::acquire_file_lock;
use nhm_protocol::bridge::{
    ClaudeHookExecutionResult, collect_bridge_handlers, translate_antigravity_to_claude,
    translate_claude_results_to_antigravity, translate_claude_results_to_opencode,
    translate_opencode_to_claude,
};
use serde_json::{Value, json};
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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
    let claude_active = checked_claude_hooks(project_root)?;
    let agy_active = claude_active || checked_client_hooks(project_root, "antigravity")?;
    let oc_active = claude_active || checked_client_hooks(project_root, "opencode")?;
    let mut report = BridgeSyncReport::default();
    if agy_active {
        report.antigravity_written = write_antigravity_bridge(project_root, binary_path)?;
    } else {
        report.antigravity_removed = remove_antigravity_bridge_if_unused(project_root)?;
    }
    if oc_active {
        report.opencode_written = write_opencode_bridge(project_root, binary_path)?;
    } else {
        report.opencode_removed = remove_opencode_bridge_if_unused(project_root)?;
    }
    Ok(report)
}

pub fn write_antigravity_bridge(project_root: &Path, binary_path: &str) -> Result<bool, String> {
    let agents_dir = project_root.join(".agents");
    let hooks_path = agents_dir.join("hooks.json");

    if nhm_core::paths::check_state_file(&hooks_path).is_err() {
        return Err("Linked Antigravity bridge".into());
    }
    let lock = nhm_core::json_io::acquire_file_lock(&hooks_path, 2000)?;
    let mut root_map = read_or_create_settings_object(&hooks_path)?;
    let document = antigravity_document(binary_path);
    if root_map.get(BRIDGE_KEY) == Some(&document) {
        return Ok(false);
    }
    verify_antigravity_entry(root_map.get(BRIDGE_KEY))?;
    root_map.insert(BRIDGE_KEY.to_owned(), document);
    lock.write_json_atomic(Value::Object(root_map))?;
    Ok(true)
}

fn verify_antigravity_entry(existing: Option<&Value>) -> Result<(), String> {
    if let Some(value) = existing {
        let owned = value["SessionStart"][0]["command"]
            .as_str()
            .and_then(|cmd| cmd.strip_prefix('"'))
            .and_then(|cmd| cmd.strip_suffix("\" bridge antigravity"))
            .is_some_and(|binary| *value == antigravity_document(binary));
        if !owned {
            return Err("Antigravity bridge has changed; manual review required".into());
        }
    }
    Ok(())
}

fn antigravity_document(binary_path: &str) -> Value {
    let exe = binary_path.replace('\\', "/");
    let cmd = format!("\"{exe}\" bridge antigravity");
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
    })
}

pub fn remove_antigravity_bridge_if_unused(project_root: &Path) -> Result<bool, String> {
    if checked_claude_hooks(project_root)? || checked_client_hooks(project_root, "antigravity")? {
        return Ok(false);
    }
    let hooks_path = project_root.join(".agents").join("hooks.json");
    if !hooks_path.is_file() {
        return Ok(false);
    }
    if nhm_core::paths::check_state_file(&hooks_path).is_err() {
        return Err("Linked Antigravity bridge".into());
    }
    let lock = nhm_core::json_io::acquire_file_lock(&hooks_path, 2000)?;
    if checked_claude_hooks(project_root)? || checked_client_hooks(project_root, "antigravity")? {
        return Ok(false);
    }
    let mut root_map = read_or_create_settings_object(&hooks_path)?;
    verify_antigravity_entry(root_map.get(BRIDGE_KEY))?;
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
        lock.write_json_atomic(Value::Object(root_map))?;
    }
    Ok(true)
}

pub fn write_opencode_bridge(project_root: &Path, binary_path: &str) -> Result<bool, String> {
    let plugin_dir = project_root
        .join(".opencode")
        .join("plugins")
        .join(BRIDGE_PACKAGE_NAME);
    if nhm_core::paths::check_state_file(&plugin_dir.join("index.js")).is_err() {
        return Err("Linked OpenCode bridge".into());
    }
    // Keep the stable lock outside the plugin so removal can retire the directory.
    let _guard = acquire_file_lock(&plugin_dir, 2000)?;
    fs::create_dir_all(&plugin_dir).map_err(|e| e.to_string())?;
    verify_opencode_files(&plugin_dir)?;
    let package = serde_json::to_string_pretty(&opencode_package()).map_err(|e| e.to_string())?;
    let mut wrote = false;
    for (name, contents) in [
        ("package.json", package),
        ("index.js", opencode_index(binary_path)),
    ] {
        let path = plugin_dir.join(name);
        if crate::path_canonical::path_has_reparse_component(&path) {
            return Err("Linked OpenCode bridge file".into());
        }
        if fs::read(&path).is_ok_and(|v| v == contents.as_bytes()) {
            continue;
        }
        let mut temp = tempfile::NamedTempFile::new_in(&plugin_dir).map_err(|e| e.to_string())?;
        temp.write_all(contents.as_bytes())
            .map_err(|e| e.to_string())?;
        temp.as_file().sync_all().map_err(|e| e.to_string())?;
        temp.persist(&path).map_err(|e| e.to_string())?;
        wrote = true;
    }
    Ok(wrote)
}

fn opencode_package() -> Value {
    json!({
        "name": BRIDGE_PACKAGE_NAME,
        "version": "2.0.0",
        "type": "module",
        "main": "index.js"
    })
}

fn opencode_index(binary_path: &str) -> String {
    let normalized = binary_path.replace('\\', "/");
    let escaped_bin = serde_json::to_string(&normalized).unwrap_or_else(|_| "\"\"".to_owned());
    let escaped_inner = escaped_bin
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(&normalized);
    format!(
        r#"import {{ spawnSync }} from "node:child_process";
import {{ createHash }} from "node:crypto";

const BINARY = "{escaped_inner}";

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
    )
}

fn verify_opencode_files(plugin_dir: &Path) -> Result<(), String> {
    let pkg = plugin_dir.join("package.json");
    let idx = plugin_dir.join("index.js");
    for path in [&pkg, &idx] {
        if nhm_core::paths::check_state_file(path).is_err() {
            return Err("Linked OpenCode bridge".into());
        }
    }
    if pkg.exists() && Value::Object(read_or_create_settings_object(&pkg)?) != opencode_package() {
        return Err("OpenCode bridge package has changed; manual review required".into());
    }
    if idx.exists() {
        let content = fs::read_to_string(&idx).map_err(|e| e.to_string())?;
        let owned = content
            .lines()
            .find_map(|line| line.strip_prefix("const BINARY = "))
            .and_then(|line| line.strip_suffix(';'))
            .and_then(|binary| serde_json::from_str::<String>(binary).ok())
            .is_some_and(|binary| content == opencode_index(&binary));
        if !owned {
            return Err("OpenCode bridge index has changed; manual review required".into());
        }
    }
    Ok(())
}

pub fn remove_opencode_bridge_if_unused(project_root: &Path) -> Result<bool, String> {
    if checked_claude_hooks(project_root)? || checked_client_hooks(project_root, "opencode")? {
        return Ok(false);
    }
    let plugin_dir = project_root
        .join(".opencode")
        .join("plugins")
        .join(BRIDGE_PACKAGE_NAME);
    if !plugin_dir.exists() {
        return Ok(false);
    }
    if nhm_core::paths::check_state_file(&plugin_dir.join("index.js")).is_err() {
        return Err("Linked OpenCode bridge".into());
    }
    let _guard = acquire_file_lock(&plugin_dir, 2000)?;
    if checked_claude_hooks(project_root)?
        || checked_client_hooks(project_root, "opencode")?
        || !plugin_dir.exists()
    {
        return Ok(false);
    }
    verify_opencode_files(&plugin_dir)?;
    let pkg = plugin_dir.join("package.json");
    let idx = plugin_dir.join("index.js");
    for path in [&pkg, &idx] {
        if path.is_file() {
            fs::remove_file(path).map_err(|e| e.to_string())?;
        }
    }
    if plugin_dir
        .read_dir()
        .map_err(|e| e.to_string())?
        .next()
        .is_none()
    {
        fs::remove_dir(&plugin_dir).map_err(|e| e.to_string())?;
    }
    Ok(true)
}

pub(crate) fn bridges_current(
    project_root: &Path,
    binary_path: &str,
    needs_agy: bool,
    needs_oc: bool,
) -> bool {
    let agy = project_root.join(".agents/hooks.json");
    let plugin = project_root
        .join(".opencode/plugins")
        .join(BRIDGE_PACKAGE_NAME);
    if (needs_agy || needs_oc) && !Path::new(binary_path).is_file() {
        return false;
    }
    (!needs_agy
        || read_or_create_settings_object(&agy)
            .ok()
            .is_some_and(|doc| doc.get(BRIDGE_KEY) == Some(&antigravity_document(binary_path))))
        && (!needs_oc
            || (read_or_create_settings_object(&plugin.join("package.json"))
                .ok()
                .is_some_and(|doc| Value::Object(doc) == opencode_package())
                && fs::read_to_string(plugin.join("index.js"))
                    .ok()
                    .is_some_and(|text| text == opencode_index(binary_path))))
}

/// Executes matching `.claude/settings*.json` command handlers for an Antigravity or OpenCode
/// bridge event and returns serialized protojson/decision JSON on stdout.
pub fn execute_upstream_bridge_event(client_name: &str, stdin_raw: &str) -> String {
    try_execute_upstream_bridge_event(client_name, stdin_raw).unwrap_or_else(|_| "{}".into())
}

pub fn try_execute_upstream_bridge_event(
    client_name: &str,
    stdin_raw: &str,
) -> Result<String, &'static str> {
    let raw = stdin_raw.trim_start_matches('\u{feff}').trim();
    if raw.is_empty() {
        return Ok("{}".into());
    }
    let parsed: Value = serde_json::from_str(raw).map_err(|_| "Invalid bridge event payload.")?;
    if !parsed.is_object() || nhm_core::json_io::has_case_insensitive_duplicate_keys(&parsed) {
        return Err("Invalid bridge event shape.");
    }
    Ok(execute_bridge_payload(client_name, parsed))
}

fn execute_bridge_payload(client_name: &str, parsed: Value) -> String {
    let candidate_cwd = parsed
        .get("cwd")
        .and_then(Value::as_str)
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            parsed
                .get("directory")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
        })
        .or_else(|| {
            parsed
                .get("workspacePaths")
                .and_then(Value::as_array)
                .and_then(|a| a.first())
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
        })
        .map(Path::new)
        .map(|p| p.to_path_buf())
        .or_else(|| std::env::current_dir().ok())
        .unwrap_or_else(|| Path::new(".").to_path_buf());

    let _client_guard = nhm_protocol::client_override::push_hook_client_override(Some(
        if client_name.eq_ignore_ascii_case("antigravity") {
            nhm_protocol::client::ClientId::Antigravity
        } else {
            nhm_protocol::client::ClientId::OpenCode
        },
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
        if call.claude_event == "UserPromptSubmit" {
            let _ = nhm_hooks::test_run_guard::record_local_ci_consent_from_value(
                &call.payload,
                Some(nhm_protocol::client::ClientId::Antigravity),
            );
        }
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
        let results = run_claude_handlers(&handlers, &boundary_val, &candidate_cwd);
        serde_json::to_string(&translate_claude_results_to_antigravity(ev, &results))
            .unwrap_or_else(|_| "{}".to_owned())
    } else {
        let Some(call) = translate_opencode_to_claude(&parsed, &candidate_cwd) else {
            return "{}".to_owned();
        };
        if call.claude_event == "UserPromptSubmit" {
            let _ = nhm_hooks::test_run_guard::record_local_ci_consent_from_value(
                &call.payload,
                Some(nhm_protocol::client::ClientId::OpenCode),
            );
        }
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
        let results = run_claude_handlers(&handlers, &boundary_val, &candidate_cwd);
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
    let mut ordered: Vec<_> = handlers.iter().collect();
    ordered.sort_by_key(|spec| {
        nhm_protocol::receipts::parse_native_hook_command(&spec.command)
            .ok()
            .flatten()
            .is_some_and(|binding| binding.hook.eq_ignore_ascii_case("Session-Summary-Check"))
    });
    ordered
        .into_iter()
        .map(|spec| run_single_handler(&spec.command, &payload_str, cwd, spec.timeout_sec))
        .collect()
}

fn failure(message: String) -> ClaudeHookExecutionResult {
    eprintln!("Bridge handler: {message}");
    ClaudeHookExecutionResult {
        exit_code: 2,
        stdout: String::new(),
        stderr: message,
    }
}

fn drain<R: Read>(mut reader: R) -> Vec<u8> {
    let mut output = Vec::new();
    let mut chunk = [0u8; 4096];
    while let Ok(count) = reader.read(&mut chunk) {
        if count == 0 {
            break;
        }
        let kept = count.min((1024usize * 1024).saturating_sub(output.len()));
        output.extend_from_slice(&chunk[..kept]);
    }
    output
}

fn run_single_handler(
    cmd: &str,
    payload: &str,
    cwd: &Path,
    timeout_sec: u64,
) -> ClaudeHookExecutionResult {
    let native = match nhm_protocol::receipts::parse_native_hook_command(cmd) {
        Ok(binding) => binding,
        Err(error) => return failure(format!("Invalid native registration: {error}")),
    };
    let tokens = nhm_core::tokens::tokenize_command(cmd);
    let Some((prog, args)) = tokens.split_first() else {
        return failure("Empty handler command".into());
    };

    let mut command = Command::new(prog);
    command.args(args);
    if native.is_some()
        && let Some(source) = nhm_protocol::client_override::current_hook_client_override()
    {
        command.args(["--bridge-client", source.as_str()]);
    }
    command
        .current_dir(cwd)
        .env("CLAUDE_PROJECT_DIR", cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(windows_sys::Win32::System::Threading::CREATE_SUSPENDED);
    }
    let mut child = match command.spawn() {
        Ok(child) => child,
        Err(error) => return failure(format!("Could not start handler: {error}")),
    };
    #[cfg(windows)]
    let job =
        match nhm_core::windows_job::WindowsJobGuard::attach_checked(&child, None).and_then(|job| {
            job.resume(&child)?;
            Ok(job)
        }) {
            Ok(job) => job,
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return failure("Could not contain handler process".into());
            }
        };
    let mut stdin = child.stdin.take().expect("piped stdin");
    let payload = payload.to_owned();
    let input = std::thread::spawn(move || stdin.write_all(payload.as_bytes()));
    let stdout = child.stdout.take().expect("piped stdout");
    let stderr = child.stderr.take().expect("piped stderr");
    let out = std::thread::spawn(move || drain(stdout));
    let err = std::thread::spawn(move || drain(stderr));
    let start = Instant::now();
    let deadline = Duration::from_secs(timeout_sec.max(1));
    let result = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Ok(status),
            Ok(None) if start.elapsed() < deadline => std::thread::sleep(Duration::from_millis(20)),
            Ok(None) => break Err(format!("Handler exceeded {timeout_sec}s timeout")),
            Err(error) => break Err(format!("Could not wait for handler: {error}")),
        }
    };
    #[cfg(unix)]
    {
        if result.is_err()
            && let Ok(pid) = i32::try_from(child.id())
        {
            unsafe extern "C" {
                fn kill(pid: i32, signal: i32) -> i32;
            }
            // SAFETY: the timed-out handler was started in its own process group and has not yet been reaped.
            unsafe {
                kill(-pid, 9);
            }
        }
    }
    #[cfg(windows)]
    drop(job);
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    let drain_deadline = Instant::now() + Duration::from_secs(1);
    while !(input.is_finished() && out.is_finished() && err.is_finished()) {
        if Instant::now() >= drain_deadline {
            return failure("Handler pipes did not close within the drain deadline".into());
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let input_result = input.join();
    let stdout = String::from_utf8_lossy(&out.join().unwrap_or_default()).into_owned();
    let stderr = String::from_utf8_lossy(&err.join().unwrap_or_default()).into_owned();
    match result {
        Ok(status) => {
            let exit_code = status.code().unwrap_or(2);
            if exit_code != 0 && exit_code != 2 {
                eprintln!("Bridge handler exited {exit_code}: {stderr}");
            }
            if exit_code == 0 && !matches!(input_result, Ok(Ok(()))) {
                return failure("Could not deliver handler input".into());
            }
            ClaudeHookExecutionResult {
                exit_code,
                stdout,
                stderr,
            }
        }
        Err(message) => failure(message),
    }
}

#[cfg(test)]
mod deadline_tests {
    use super::*;

    #[test]
    fn regression_bridge_deadlines() {
        let tmp = tempfile::Builder::new()
            .prefix("bridge-deadline-")
            .tempdir_in(env!("CARGO_MANIFEST_DIR"))
            .unwrap();
        let missing =
            run_single_handler("nhm-definitely-missing-deadline-fixture", "", tmp.path(), 1);
        assert_ne!(missing.exit_code, 0);
        assert!(missing.stderr.contains("Could not start"));
        let (clean, failing, slow) = if cfg!(windows) {
            (
                "cmd.exe /d /c exit 0",
                "cmd.exe /d /c exit 7",
                "powershell.exe -NoProfile -Command \"Start-Sleep -Seconds 10\"",
            )
        } else {
            (
                "/bin/sh -c 'exit 0'",
                "/bin/sh -c 'exit 7'",
                "/bin/sh -c 'sleep 10'",
            )
        };
        assert_eq!(run_single_handler(clean, "", tmp.path(), 5).exit_code, 0);
        assert_eq!(run_single_handler(failing, "", tmp.path(), 5).exit_code, 7);
        let start = Instant::now();
        let timed = run_single_handler(slow, "", tmp.path(), 1);
        assert_eq!(timed.exit_code, 2);
        assert!(timed.stderr.contains("timeout"));
        assert!(start.elapsed() < Duration::from_secs(4));
    }

    #[test]
    fn bridge_rejects_invalid_commands_and_bounds_duplex_output() {
        let tmp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let invalid = run_single_handler(
            "\"/bin/Numera Hook Maker\" hook Secrets-Check --client claude --unexpected value",
            "",
            tmp.path(),
            1,
        );
        assert_eq!(invalid.exit_code, 2);
        assert!(invalid.stderr.contains("Invalid native registration"));
        assert!(
            run_single_handler("   ", "", tmp.path(), 1)
                .stderr
                .contains("Empty handler")
        );
        let (clean, large) = if cfg!(windows) {
            (
                "cmd.exe /d /c exit 0",
                "powershell.exe -NoProfile -Command \"[Console]::Out.Write(('x'*1200000));[Console]::Error.Write(('y'*1200000))\"",
            )
        } else {
            (
                "/bin/sh -c 'exit 0'",
                "/bin/sh -c 'head -c 1200000 /dev/zero; head -c 1200000 /dev/zero >&2'",
            )
        };
        let output = run_single_handler(large, "", tmp.path(), 30);
        assert_eq!(output.exit_code, 0, "{}", output.stderr);
        assert_eq!(output.stdout.len(), 1024 * 1024);
        assert_eq!(output.stderr.len(), 1024 * 1024);
        let rejected = run_single_handler(clean, &"x".repeat(1024 * 1024), tmp.path(), 5);
        assert_eq!(rejected.exit_code, 2);
        assert!(rejected.stderr.contains("deliver handler input"));
    }

    #[test]
    fn bridge_preserves_unrelated_generated_document_keys_and_rejects_missing_binary() {
        let tmp = tempfile::tempdir_in(env!("CARGO_MANIFEST_DIR")).unwrap();
        let root = tmp.path();
        let binary = root.join(if cfg!(windows) {
            "Numera Hook Maker.exe"
        } else {
            "Numera Hook Maker"
        });
        fs::write(&binary, "synthetic path").unwrap();
        let binary = binary.to_string_lossy();
        write_antigravity_bridge(root, &binary).unwrap();
        let path = root.join(".agents/hooks.json");
        let mut doc: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        doc["user-hook"] = json!({"user":true});
        fs::write(&path, doc.to_string()).unwrap();
        assert!(bridges_current(root, &binary, true, false));
        fs::remove_file(Path::new(binary.as_ref())).unwrap();
        assert!(!bridges_current(root, &binary, true, false));
        assert!(remove_antigravity_bridge_if_unused(root).unwrap());
        assert_eq!(
            serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap(),
            json!({"user-hook":{"user":true}})
        );
        assert!(!remove_antigravity_bridge_if_unused(root).unwrap());
        assert_eq!(
            try_execute_upstream_bridge_event("antigravity", "  ").unwrap(),
            "{}"
        );
        assert!(try_execute_upstream_bridge_event("antigravity", "[]").is_err());
        assert!(
            try_execute_upstream_bridge_event("antigravity", r#"{"cwd":"a","CWD":"b"}"#).is_err()
        );
    }
}
