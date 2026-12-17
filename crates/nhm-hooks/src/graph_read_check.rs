//! Port of `hooks/Graph-Read-Check/Graph-Read-Check.ps1`.

use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;

use nhm_core::hash::short_hash;
use nhm_core::mcp_disable::{get_project_disabled_mcp_servers, test_mcp_server_disabled};
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use nhm_protocol::delivery::{get_delivery_identity, invoke_delivery_claim};
use nhm_protocol::scope::test_codebase_structure_prompt;
use regex::Regex;
use serde_json::Value;
use walkdir::WalkDir;

use crate::common::{hookmaker_state_dir, message_output, read_transcript_tail, silent_output};

const HOOK_NAME: &str = "Graph-Read-Check";
const MARKDOWN_SETUP_LINE: &str = "- Missing ignored Markdown: graphify-markdown.md FULL -> graphify extract . --no-gitignore --code-only -> graphify update .";

fn test_graph_misses_markdown(root: &Path) -> bool {
    let mut has_markdown = false;
    for folder in [".ai", "specs", ".specify", "plans"] {
        let dir = root.join(folder);
        if !dir.is_dir() {
            continue;
        }
        let found = WalkDir::new(&dir)
            .max_depth(4)
            .into_iter()
            .flatten()
            .any(|e| {
                e.file_type().is_file()
                    && e.path().extension().and_then(|s| s.to_str()) == Some("md")
            });
        if found {
            has_markdown = true;
            break;
        }
    }
    if !has_markdown {
        return false;
    }
    let build_path = root.join("graphify-out").join(".graphify_build.json");
    if let Ok(raw) = fs::read_to_string(&build_path)
        && let Ok(val) = serde_json::from_str::<Value>(&raw)
        && val.get("gitignore").and_then(Value::as_bool) == Some(false)
    {
        return false;
    }
    true
}

fn test_graphify_read_satisfied(transcript_path: &str) -> bool {
    if transcript_path.trim().is_empty() {
        return false;
    }
    let Some(raw) = read_transcript_tail(Path::new(transcript_path), 524_288) else {
        return false;
    };
    let mcp_re = Regex::new(
        r#"(?i)"(?:name|tool_name)"[ \t]*:[ \t]*"mcp__Graphify[-_]?mcp__(?:query_graph|get_node|get_neighbors|get_community|god_nodes|graph_stats|shortest_path|get_section|list_prs|get_pr_impact|triage_prs)""#,
    )
    .ok();
    let cli_re = Regex::new(
        r#"(?i)"command"[ \t]*:[ \t]*"(?:\\.|[^"\\])*\bgraphify(?:\.exe)?[ \t]+(?:query|explain|path)\b(?:\\.|[^"\\])*""#,
    )
    .ok();
    mcp_re.is_some_and(|re| re.is_match(&raw)) || cli_re.is_some_and(|re| re.is_match(&raw))
}

fn graphify_on_path() -> bool {
    let exe_name = if cfg!(windows) {
        "graphify.exe"
    } else {
        "graphify"
    };
    let Some(path_var) = std::env::var_os("PATH") else {
        return false;
    };
    std::env::split_paths(&path_var).any(|dir| {
        dir.join(exe_name).is_file() || (cfg!(windows) && dir.join("graphify.cmd").is_file())
    })
}

/// Executes `Graph-Read-Check` for the supplied hook input and resolved client.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let raw_event = input.hook_event_name.as_deref().unwrap_or("").trim();
    let event_name = if raw_event.is_empty() {
        "SessionStart"
    } else {
        raw_event
    };
    if !matches!(event_name, "SessionStart" | "UserPromptSubmit") {
        return silent_output(event_name, client);
    }
    let cwd = input.cwd_str();
    let root = Path::new(cwd);
    if cwd.trim().is_empty() || !root.is_dir() {
        return silent_output(event_name, client);
    }

    let graph_path = root.join("graphify-out").join("graph.json");
    let graph_exists = graph_path.is_file();
    let misses_markdown = test_graph_misses_markdown(root);

    let disabled = get_project_disabled_mcp_servers(cwd, "", &[]);
    let mcp_disabled = test_mcp_server_disabled(&disabled, "Graphify-mcp");
    let query_line = if mcp_disabled {
        "- graphify query \"<question>\" | graphify path \"<A>\" \"<B>\" | graphify explain \"<concept>\""
    } else {
        "- Graphify-mcp (query_graph/get_section/shortest_path/get_node/get_pr_impact) first, or CLI: graphify query \"<question>\" | graphify path \"<A>\" \"<B>\" | graphify explain \"<concept>\""
    };

    let mut have_graph_note = [
        "Graph-Read-Check: advisory graphify-out/graph.json; broad architecture/call/impact/refactor: scoped graph first.",
        query_line,
        "- Source-confirm; small/docs/config/secrets exempt.",
        "Both: CMM code/Graphify docs-media-cross-cut; covered changes: graphify update .",
    ]
    .join("\n");
    if graph_exists && misses_markdown {
        have_graph_note.push('\n');
        have_graph_note.push_str(MARKDOWN_SETUP_LINE);
    }

    if event_name == "SessionStart" {
        if !graph_exists {
            return silent_output(event_name, client);
        }
        return message_output(
            event_name,
            HookResultKind::Context,
            HOOK_NAME,
            have_graph_note,
            client,
        );
    }

    let prompt = input.prompt.as_deref().unwrap_or("");
    if !test_codebase_structure_prompt(prompt) {
        return silent_output(event_name, client);
    }

    let (note, graph_token) = if graph_exists {
        if test_graphify_read_satisfied(input.transcript_path.as_deref().unwrap_or("")) {
            return silent_output(event_name, client);
        }
        let ticks = fs::metadata(&graph_path)
            .ok()
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or(0u128, |d| d.as_nanos() / 100 + 621_355_968_000_000_000);
        (have_graph_note, format!("g:{ticks}|md:{misses_markdown}"))
    } else {
        let mut msg = if graphify_on_path() {
            "GRAPH: structural task; graphify-out/graph.json absent (CLI on PATH).\nBEFORE build: graphify.md/graphify-markdown.md FULL; graphify --help. Small/docs/config/secrets exempt; source-confirm; no execution.".to_owned()
        } else {
            "GRAPH: structural task; graphify-out/graph.json absent (no CLI).\nUse bounded scoped source search/reads, not whole-repo scan.".to_owned()
        };
        msg.push_str("\n- BEFORE build: graphify-markdown.md FULL.");
        (msg, "nograph".to_owned())
    };

    let session_id = input.session_id.as_deref().unwrap_or("");
    let fp = short_hash(&format!("{session_id}|graphread|{graph_token}"));
    if let Some(dir) = hookmaker_state_dir() {
        let sp = dir.join(format!(
            "GraphReadCheck-prompt-{}.txt",
            short_hash(&cwd.to_ascii_lowercase())
        ));
        if let Ok(prev) = fs::read_to_string(&sp)
            && prev.trim() == fp
        {
            return silent_output(event_name, client);
        }
        let _ = fs::create_dir_all(&dir);
        let _ = fs::write(&sp, &fp);

        let mut claim_path = sp.as_os_str().to_os_string();
        claim_path.push(".claims.json");
        let val = input.to_value();
        if let Ok(c) = invoke_delivery_claim(
            Path::new(&claim_path),
            &get_delivery_identity(&val),
            &fp,
            -1,
            false,
        ) && (!c.ok || !c.admitted)
        {
            return silent_output(event_name, client);
        }
    }

    message_output(event_name, HookResultKind::Context, HOOK_NAME, note, client)
}
