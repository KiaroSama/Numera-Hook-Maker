//! V110 linter policy reminders: mandatory JS/TS Oxlint + Oxfmt (ESLint/Prettier ban)
//! and mandatory Python Ruff.

use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use nhm_core::paths::normalize_path;
use nhm_protocol::client::HookInput;
use nhm_protocol::delivery::invoke_delivery_claim;
use nhm_protocol::evidence::{TranscriptEventKind, get_transcript_tool_evidence};
use nhm_protocol::stop_ledger_closing::get_evidence_transcript_path;
use regex::Regex;
use serde_json::Value;

const JS_LINTER_BAN_ADVICE: &str = "JS/TS Linter Policy (languages/typescript.md): ESLint and Prettier are STRICTLY BANNED. Migrate JS/TS/JSX/TSX repos to Oxlint (type-aware) + @cloudflare/oxlint-config + oxlint-config:migrate-oxlint-config + Oxfmt.";
const PY_RUFF_ADVICE: &str = "Python Linter Policy (languages/python.md): Ruff is mandatory for both linting (ruff check) and formatting (ruff format / ruff format --check in CI); avoid flake8/black/isort/pylint/autopep8/yapf.";

static RE_BANNED_JS_CFG: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)(?:^|[\\/])(?:\.eslintrc(?:\.[a-z0-9]+)?|eslint\.config\.[cm]?[jt]s|\.prettierrc(?:\.[a-z0-9]+)?|prettier\.config\.[cm]?[jt]s|\.eslintignore|\.prettierignore)$",
    )
    .ok()
});
static RE_NODE_MODULES: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)(?:^|[\\/])node_modules[\\/]").ok());
static RE_JS_LINTER_MENTION: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(
        r"(?i)\b(?:eslint|prettier|eslintrc|prettierrc)\b|\.(?:eslintrc|prettierrc)(?:\.[a-z0-9]+)?\b|(?:eslint|prettier)\.config\.[cm]?[jt]s\b",
    )
    .ok()
});
static RE_PY_ALT_LINTER: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)\b(?:flake8|black|isort|pylint|autopep8|yapf)\b").ok());

const BANNED_FILES: &[&str] = &[
    ".eslintrc",
    ".eslintrc.js",
    ".eslintrc.cjs",
    ".eslintrc.mjs",
    ".eslintrc.json",
    ".eslintrc.yml",
    ".eslintrc.yaml",
    "eslint.config.js",
    "eslint.config.cjs",
    "eslint.config.mjs",
    "eslint.config.ts",
    ".prettierrc",
    ".prettierrc.js",
    ".prettierrc.cjs",
    ".prettierrc.mjs",
    ".prettierrc.json",
    ".prettierrc.yml",
    ".prettierrc.yaml",
    "prettier.config.js",
    "prettier.config.cjs",
    "prettier.config.mjs",
    "prettier.config.ts",
    ".eslintignore",
    ".prettierignore",
];

pub(super) fn is_banned_js_linter_config(path: &str) -> bool {
    !RE_NODE_MODULES.as_ref().is_some_and(|re| re.is_match(path))
        && RE_BANNED_JS_CFG
            .as_ref()
            .is_some_and(|re| re.is_match(path))
}

pub(super) fn repo_has_banned_js_linter(root: &Path) -> bool {
    if BANNED_FILES.iter().any(|name| root.join(name).is_file()) {
        return true;
    }
    let pkg = root.join("package.json");
    if !pkg.is_file() {
        return false;
    }
    let Ok(raw) = fs::read_to_string(&pkg) else {
        return false;
    };
    let Ok(json) = serde_json::from_str::<Value>(&raw) else {
        return false;
    };
    ["dependencies", "devDependencies", "peerDependencies"]
        .iter()
        .filter_map(|section| json.get(*section).and_then(Value::as_object))
        .flat_map(|map| map.keys())
        .any(|k| {
            let kl = k.to_ascii_lowercase();
            kl == "eslint"
                || kl == "prettier"
                || kl.starts_with("eslint-")
                || kl.starts_with("prettier-")
                || kl.starts_with("@eslint/")
                || kl.starts_with("@typescript-eslint/")
        })
}

fn claim_policy_once(
    state_dir: Option<&Path>,
    file_prefix: &str,
    root_path: &str,
    client_str: &str,
    session: &str,
    version: &str,
    advice: &str,
) -> Option<String> {
    let dir = state_dir?;
    let seen = dir.join(format!(
        "{file_prefix}-{}.json",
        nhm_protocol::stop_ledger::get_ascii_folded_local_project_key(root_path)
    ));
    let identity = format!("{client_str}|{session}");
    match invoke_delivery_claim(&seen, &identity, version, -1, false) {
        Ok(c) if c.ok && c.admitted => Some(advice.to_owned()),
        _ => None,
    }
}

pub(super) fn get_linter_policy_advice(
    input: &HookInput,
    root: &str,
    event_name: &str,
    state_dir: Option<&Path>,
    client_str: &str,
) -> String {
    let session = input.session_id.as_deref().unwrap_or("");
    if session.trim().is_empty() {
        return String::new();
    }
    let root_p = Path::new(root);
    let root_path = normalize_path(root);
    let is_js = [
        "package.json",
        "tsconfig.json",
        "jsconfig.json",
        "deno.json",
        "bun.lockb",
    ]
    .iter()
    .any(|f| root_p.join(f).is_file());
    let is_py = [
        "pyproject.toml",
        "requirements.txt",
        "setup.py",
        "setup.cfg",
    ]
    .iter()
    .any(|f| root_p.join(f).is_file());

    let mut js_hit = false;
    let mut py_hit = false;
    if event_name == "PreToolUse" {
        let tool = input.tool_name.as_deref().unwrap_or("");
        if matches!(tool, "Write" | "Edit" | "MultiEdit")
            && let Some(ti) = input.tool_input.as_ref()
        {
            let fp = ti.get("file_path").and_then(Value::as_str).unwrap_or("");
            if is_banned_js_linter_config(fp) {
                js_hit = true;
            } else if Path::new(fp)
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.eq_ignore_ascii_case("package.json"))
            {
                let body = ti
                    .get("content")
                    .or_else(|| ti.get("new_string"))
                    .and_then(Value::as_str)
                    .unwrap_or("");
                js_hit = RE_JS_LINTER_MENTION
                    .as_ref()
                    .is_some_and(|re| re.is_match(body));
            }
        } else if matches!(tool, "Bash" | "PowerShell" | "run_command") {
            let cmd = input
                .tool_input
                .as_ref()
                .and_then(|ti| ti.get("command").or_else(|| ti.get("CommandLine")))
                .and_then(Value::as_str)
                .unwrap_or("");
            js_hit = is_js
                && RE_JS_LINTER_MENTION
                    .as_ref()
                    .is_some_and(|re| re.is_match(cmd));
            py_hit = is_py && RE_PY_ALT_LINTER.as_ref().is_some_and(|re| re.is_match(cmd));
        }
    } else if matches!(event_name, "Stop" | "SubagentStop") {
        let transcript = get_evidence_transcript_path(&input.to_value());
        let ev = get_transcript_tool_evidence(Path::new(&transcript), 20_000_000);
        if ev.ok && !ev.partial {
            js_hit = ev.events.iter().any(|e| {
                e.kind == TranscriptEventKind::Write && is_banned_js_linter_config(&e.value)
            });
        }
    } else {
        let prompt = input.prompt.as_deref().unwrap_or("");
        let prompt_js = RE_JS_LINTER_MENTION
            .as_ref()
            .is_some_and(|re| re.is_match(prompt));
        js_hit = prompt_js || (is_js && repo_has_banned_js_linter(root_p));
        py_hit = is_py
            && RE_PY_ALT_LINTER
                .as_ref()
                .is_some_and(|re| re.is_match(prompt));
    }

    let mut out = Vec::new();
    if js_hit
        && let Some(msg) = claim_policy_once(
            state_dir,
            "RulesCheck-js-linter-ban",
            &root_path,
            client_str,
            session,
            "js-linter-ban-v110",
            JS_LINTER_BAN_ADVICE,
        )
    {
        out.push(msg);
    }
    if py_hit
        && let Some(msg) = claim_policy_once(
            state_dir,
            "RulesCheck-py-ruff",
            &root_path,
            client_str,
            session,
            "py-ruff-v110",
            PY_RUFF_ADVICE,
        )
    {
        out.push(msg);
    }
    out.join("\n")
}
