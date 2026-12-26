//! Port of `hooks/Ignore-Rules-Check/` (`Ignore-Rules-Check.ps1` + `_ecosystemignore.ps1`).

pub mod ecosystem;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::Path;

use nhm_core::hash::short_hash;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use nhm_protocol::receipts::{complete_stop_gate_receipt, start_stop_gate_receipt};
use nhm_protocol::reply_lang::get_reply_language_line;
use nhm_protocol::stop_ledger::{
    invoke_stop_admission, register_stop_block_ledger, test_stop_stand_down_ledger,
};
use nhm_protocol::stop_ledger_closing::get_stop_finalization_clause;
use regex::{Regex, RegexBuilder};
use walkdir::WalkDir;

use ecosystem::{
    TRACKED_LOCKFILES, compute_ecosystem_ignore_finding, dotnet_to_lower_invariant,
    format_ecosystem_ignore_line,
};

use crate::common::hookmaker_state_dir;
const HOOK_NAME: &str = "Ignore-Rules-Check";

const BASE_PATTERNS: &[&str] = &[
    "/.ai/",
    "/.specify/",
    "/specs/",
    "/secrets.md",
    "/explain-AI.md",
    "/reference.md",
    "/CLAUDE.md",
    "/AGENTS.md",
    "/.agents/",
    "/.claude/",
    "/.kiro/",
    "/.codex/",
    "/.cursor/",
    "/.cline/",
    "/graphify-out/",
    "/.codebase-memory/",
    "/plans/",
    ".ignoreme",
    "**/.ignoreme",
    "/.env",
    "/.env.*",
    "!/.env.example",
    "!/.env.sample",
    "!/.env.template",
    "!/.env.dist",
];

fn read_hook_env() -> HashMap<String, String> {
    crate::common::read_hook_env_for(HOOK_NAME)
}

fn run_git(cwd: &Path, args: &[&str]) -> Option<(i32, Vec<u8>)> {
    crate::common::run_git_bytes_bounded(cwd, args, 15)
}

fn resolve_git_root(cwd: &str) -> Option<String> {
    let path = Path::new(cwd);
    if cwd.trim().is_empty() || !path.is_dir() {
        return None;
    }
    let (code, stdout) = run_git(path, &["rev-parse", "--show-toplevel"])?;
    if code != 0 {
        return None;
    }
    let text = String::from_utf8_lossy(&stdout);
    let trimmed = text.trim_end_matches(['\r', '\n']);
    let lines: Vec<&str> = trimmed
        .split('\n')
        .map(|l| l.trim_end_matches('\r'))
        .collect();
    if lines.len() != 1 || lines[0].trim().is_empty() {
        return None;
    }
    let root = if cfg!(windows) {
        lines[0].trim().replace('/', "\\")
    } else {
        lines[0].trim().to_owned()
    };
    if Path::new(&root).is_dir() {
        Some(root)
    } else {
        None
    }
}

fn harvest_rule_patterns(cwd: &Path) -> Vec<String> {
    let mut rule_files = Vec::new();
    for name in ["AGENTS.md", "CLAUDE.md"] {
        let p = cwd.join(name);
        if p.is_file() {
            rule_files.push(p);
        }
    }
    for rel in [
        ".agents/rules",
        ".claude/rules",
        ".codex/rules",
        ".cursor/rules",
        ".cline/rules",
    ] {
        let dir = cwd.join(rel);
        if dir.is_dir() {
            for entry in WalkDir::new(dir).follow_links(false).into_iter().flatten() {
                if entry.file_type().is_file() {
                    rule_files.push(entry.into_path());
                }
            }
        }
    }
    static RE_LINE: std::sync::LazyLock<Option<Regex>> = std::sync::LazyLock::new(|| {
        RegexBuilder::new(
            r"(git.?ignore|local-only|never\s+(?:be\s+)?commit|do\s+not\s+commit|must\s+not.*commit)",
        )
        .case_insensitive(true)
        .build()
        .ok()
    });
    static RE_TOK: std::sync::LazyLock<Option<Regex>> =
        std::sync::LazyLock::new(|| Regex::new(r"`([^`]+)`").ok());
    static RE_PREFIX: std::sync::LazyLock<Option<Regex>> = std::sync::LazyLock::new(|| {
        RegexBuilder::new(r"^<(?:project|repo)(?:Root)?>/")
            .case_insensitive(true)
            .build()
            .ok()
    });
    static RE_BAD: std::sync::LazyLock<Option<Regex>> =
        std::sync::LazyLock::new(|| Regex::new(r"[\s:|<>]").ok());
    static RE_PATH: std::sync::LazyLock<Option<Regex>> = std::sync::LazyLock::new(|| {
        Regex::new(r"^/?[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.*-]+)*/?$").ok()
    });
    let (Some(line_re), Some(tok_re), Some(prefix_re), Some(bad_re), Some(path_re)) = (
        RE_LINE.as_ref(),
        RE_TOK.as_ref(),
        RE_PREFIX.as_ref(),
        RE_BAD.as_ref(),
        RE_PATH.as_ref(),
    ) else {
        return Vec::new();
    };

    let mut harvested = Vec::new();
    for file in rule_files {
        let Ok(content) = fs::read_to_string(file) else {
            continue;
        };
        for line in content.lines() {
            if !line_re.is_match(line) {
                continue;
            }
            for caps in tok_re.captures_iter(line) {
                let raw = caps[1].trim().replace('\\', "/");
                let cleaned = prefix_re.replace(&raw, "").into_owned();
                if cleaned.is_empty()
                    || bad_re.is_match(&cleaned)
                    || matches!(cleaned.as_str(), ".git" | ".git/" | ".gitignore")
                {
                    continue;
                }
                let mut item = cleaned.strip_prefix("./").unwrap_or(&cleaned).to_owned();
                if !item.starts_with('/') && !item.starts_with("**/") {
                    item = format!("/{item}");
                }
                if path_re.is_match(&item) || item.starts_with("**/") {
                    harvested.push(item);
                }
            }
        }
    }
    harvested
}

fn push_unique(target: &mut Vec<String>, seen: &mut HashSet<String>, value: String) {
    if seen.insert(value.clone()) {
        target.push(value);
    }
}

fn test_negation_live(
    negation: &str,
    existing_lines: &[String],
    ordered: &[String],
    negation_probe_ok: bool,
    ignored_negation_paths: &HashSet<String>,
) -> bool {
    if !existing_lines.iter().any(|l| l == negation) {
        return false;
    }
    let path = negation.trim_start_matches('!').trim_start_matches('/');
    if path.is_empty() {
        return false;
    }
    if let Some(neg_at) = ordered.iter().position(|p| p == negation) {
        let override_pat = format!("/{path}");
        if let Some(override_at) = ordered.iter().rposition(|p| p == &override_pat)
            && override_at > neg_at
        {
            return true;
        }
    }
    if !negation_probe_ok {
        return true;
    }
    !ignored_negation_paths.contains(path)
}

fn pattern_satisfied(pattern: &str, existing_lines: &[String]) -> bool {
    if existing_lines.iter().any(|l| l == pattern) {
        return true;
    }
    if pattern.starts_with('/') && pattern.ends_with('/') && pattern.len() > 2 {
        let star = format!("{pattern}*");
        let dstar = format!("{pattern}**");
        let neg_bare = format!("!{pattern}");
        let neg_star = format!("!{star}");
        let neg_dstar = format!("!{dstar}");
        if let Some(ign_idx) = existing_lines
            .iter()
            .rposition(|l| l == &star || l == &dstar)
        {
            let last_wholesale_neg = existing_lines
                .iter()
                .rposition(|l| l == &neg_bare || l == &neg_star || l == &neg_dstar);
            return last_wholesale_neg.is_none_or(|neg_idx| neg_idx < ign_idx);
        }
    }
    false
}

fn is_protected_match(
    matched_pattern: &str,
    file: &str,
    protected_patterns: &HashSet<String>,
) -> bool {
    if protected_patterns.contains(matched_pattern) {
        return true;
    }
    let file_norm = file.trim_start_matches('/');
    protected_patterns.iter().any(|p| {
        p.starts_with('/') && p.ends_with('/') && p.len() > 2 && {
            let prefix = &p[1..];
            file_norm.starts_with(prefix)
                && (matched_pattern.starts_with(p.as_str()) || matched_pattern.starts_with(prefix))
        }
    })
}

fn evaluate_ignore(cwd: &str, git_pre_push: bool) -> Result<Option<(String, bool)>, String> {
    let cwd_path = Path::new(cwd);
    let config = read_hook_env();

    let mut patterns = Vec::new();
    let mut seen = HashSet::new();
    for p in BASE_PATTERNS {
        push_unique(&mut patterns, &mut seen, (*p).to_owned());
    }
    if let Some(extra) = config.get("EXTRA_PATTERNS") {
        for item in extra.split(';') {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                push_unique(&mut patterns, &mut seen, trimmed.to_owned());
            }
        }
    }

    let rule_file_mode = config
        .get("RULE_FILE_PATTERNS")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| matches!(s.as_str(), "advisory" | "write" | "write-and-protect"))
        .unwrap_or_else(|| "advisory".to_owned());

    let mut harvested_only = Vec::new();
    let mut harvested_seen = HashSet::new();
    for h in harvest_rule_patterns(cwd_path) {
        if !seen.contains(&h) && harvested_seen.insert(h.clone()) {
            harvested_only.push(h);
        }
    }
    if rule_file_mode != "advisory" {
        for h in &harvested_only {
            push_unique(&mut patterns, &mut seen, h.clone());
        }
    }
    let harvested_set: HashSet<&str> = harvested_only.iter().map(String::as_str).collect();
    let protected_patterns: HashSet<String> = patterns
        .iter()
        .filter(|p| {
            !p.starts_with('!')
                && !(rule_file_mode == "write" && harvested_set.contains(p.as_str()))
        })
        .cloned()
        .collect();

    let ignore_path = cwd_path.join(".gitignore");
    let existing = fs::read_to_string(&ignore_path).unwrap_or_default();
    let existing_lines: Vec<String> = existing.lines().map(|l| l.trim().to_owned()).collect();

    let negation_paths: Vec<String> = patterns
        .iter()
        .filter(|p| p.starts_with('!'))
        .map(|p| p.trim_start_matches('!').trim_start_matches('/').to_owned())
        .filter(|p| !p.is_empty())
        .collect();
    let mut ignored_negation_paths = HashSet::new();
    let mut negation_probe_ok = false;
    if !negation_paths.is_empty() {
        let mut args = vec![
            "-c",
            "core.quotePath=false",
            "check-ignore",
            "--no-index",
            "-v",
            "--",
        ];
        for p in &negation_paths {
            args.push(p.as_str());
        }
        if let Some((code, stdout)) = run_git(cwd_path, &args)
            && code <= 1
        {
            negation_probe_ok = true;
            for line in String::from_utf8_lossy(&stdout).lines() {
                if let Some((source, path)) = line.split_once('\t')
                    && let Some((_, pat)) = source.rsplit_once(':')
                    && !pat.starts_with('!')
                {
                    ignored_negation_paths.insert(path.to_owned());
                }
            }
        }
    }

    let missing: Vec<String> = patterns
        .iter()
        .filter(|p| {
            if p.starts_with('!') {
                !test_negation_live(
                    p,
                    &existing_lines,
                    &patterns,
                    negation_probe_ok,
                    &ignored_negation_paths,
                )
            } else {
                !pattern_satisfied(p, &existing_lines)
            }
        })
        .cloned()
        .collect();

    if !missing.is_empty() {
        let eol = if existing.contains("\r\n") {
            "\r\n"
        } else {
            "\n"
        };
        let mut out = String::new();
        let trimmed = existing.trim_end();
        if !trimmed.is_empty() {
            out.push_str(trimmed);
            out.push_str(eol);
            out.push_str(eol);
        }
        let header = "# Hook Maker: local/private files (auto-managed)";
        if !existing_lines.iter().any(|l| l == header) {
            out.push_str(header);
            out.push_str(eol);
        }
        out.push_str(&missing.join(eol));
        out.push_str(eol);
        fs::write(&ignore_path, out.as_bytes()).map_err(|e| e.to_string())?;
    }

    let Some((idx_code, idx_out)) = run_git(cwd_path, &["ls-files", "-z"]) else {
        return Err("Ignore index inventory unavailable.".to_owned());
    };
    if idx_code != 0 {
        return Err("Ignore index inventory unavailable.".to_owned());
    }
    let tracked_files: Vec<String> = idx_out
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    let tracked_set: HashSet<&str> = tracked_files.iter().map(String::as_str).collect();
    let unique_sorted: BTreeSet<&str> = tracked_files.iter().map(String::as_str).collect();

    let mut batches: Vec<Vec<&str>> = Vec::new();
    let mut cur: Vec<&str> = Vec::new();
    let mut cur_chars = 0usize;
    for file in unique_sorted {
        if !cur.is_empty() && cur_chars + file.len() + 3 > 8000 {
            batches.push(std::mem::take(&mut cur));
            cur_chars = 0;
        }
        cur.push(file);
        cur_chars += file.len() + 3;
    }
    if !cur.is_empty() {
        batches.push(cur);
    }

    let classify_batch = |batch: &[&str]| -> Result<Vec<String>, String> {
        let mut args = vec![
            "-c",
            "core.quotePath=false",
            "check-ignore",
            "--no-index",
            "-v",
            "--",
        ];
        args.extend(batch.iter().copied());
        let Some((code, stdout)) = run_git(cwd_path, &args) else {
            return Err("Ignore path classification unavailable.".to_owned());
        };
        if code != 0 && code != 1 {
            return Err("Ignore path classification unavailable.".to_owned());
        }
        let mut hits = Vec::new();
        for line in String::from_utf8_lossy(&stdout).lines() {
            if line.is_empty() {
                continue;
            }
            let Some((source, file)) = line.split_once('\t') else {
                return Err("Ignore path classification is malformed.".to_owned());
            };
            let Some((_, matched_pattern)) = source.rsplit_once(':') else {
                return Err("Ignore path classification is malformed.".to_owned());
            };
            if matched_pattern.starts_with('!')
                || !is_protected_match(matched_pattern, file, &protected_patterns)
            {
                continue;
            }
            if tracked_set.contains(file) {
                hits.push(file.to_owned());
            }
        }
        Ok(hits)
    };

    let mut tracked_violations: BTreeSet<String> = BTreeSet::new();
    if batches.len() <= 1 {
        if let Some(batch) = batches.first() {
            for hit in classify_batch(batch)? {
                tracked_violations.insert(hit);
            }
        }
    } else {
        let results: Vec<Result<Vec<String>, String>> = std::thread::scope(|s| {
            let handles: Vec<_> = batches
                .iter()
                .map(|batch| s.spawn(|| classify_batch(batch)))
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| {
                        Err("Ignore path classification unavailable.".to_owned())
                    })
                })
                .collect()
        });
        for res in results {
            for hit in res? {
                tracked_violations.insert(hit);
            }
        }
    }

    let mut staged_violations: BTreeSet<String> = BTreeSet::new();
    if !tracked_violations.is_empty() {
        let Some((st_code, st_out)) = run_git(cwd_path, &["diff", "--cached", "--name-only", "-z"])
        else {
            return Err("Ignore staged-path diagnostic unavailable.".to_owned());
        };
        if st_code != 0 {
            return Err("Ignore staged-path diagnostic unavailable.".to_owned());
        }
        let staged_set: HashSet<String> = st_out
            .split(|&b| b == 0)
            .filter(|s| !s.is_empty())
            .map(|s| String::from_utf8_lossy(s).into_owned())
            .collect();
        for file in &tracked_violations {
            if staged_set.contains(file) {
                staged_violations.insert(file.clone());
            }
        }
    }

    let state_dir = hookmaker_state_dir();
    let mut eco_line = String::new();
    if !git_pre_push {
        let eco_write = config
            .get("ECOSYSTEM_PATTERNS")
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("write"));
        let eco_lines: Vec<String> = fs::read_to_string(&ignore_path)
            .map(|s| s.lines().map(str::to_owned).collect())
            .unwrap_or_default();
        let present_locks: Vec<&str> = TRACKED_LOCKFILES
            .iter()
            .copied()
            .filter(|l| cwd_path.join(l).is_file())
            .collect();
        let mut ignored_locks = Vec::new();
        if !present_locks.is_empty() {
            let mut args = vec!["check-ignore", "--no-index", "--"];
            args.extend(present_locks);
            if let Some((code, stdout)) = run_git(cwd_path, &args)
                && (code == 0 || code == 1)
            {
                ignored_locks = String::from_utf8_lossy(&stdout)
                    .lines()
                    .map(|l| l.trim().to_owned())
                    .filter(|l| !l.is_empty())
                    .collect();
            }
        }
        let finding = compute_ecosystem_ignore_finding(
            cwd_path,
            &eco_lines,
            &tracked_files,
            &ignored_locks,
            eco_write,
        );
        eco_line = format_ecosystem_ignore_line(&finding, cwd, state_dir.as_deref());
    }

    let mut advice_line = String::new();
    if !git_pre_push && rule_file_mode == "advisory" {
        let rule_advice: Vec<String> = harvested_only
            .iter()
            .filter(|h| !pattern_satisfied(h, &existing_lines))
            .cloned()
            .collect();
        if !rule_advice.is_empty() {
            let mut sorted = rule_advice.clone();
            sorted.sort();
            let fp = short_hash(&sorted.join("|"));
            let mut emit = true;
            if let Some(ref dir) = state_dir {
                let path = dir.join(format!(
                    "IgnoreRulesCheck-rules-{}.txt",
                    short_hash(&dotnet_to_lower_invariant(cwd))
                ));
                if let Ok(prev) = fs::read_to_string(&path)
                    && prev.trim() == fp
                {
                    emit = false;
                } else {
                    let _ = fs::create_dir_all(dir);
                    let _ = fs::write(&path, fp.as_bytes());
                }
            }
            if emit {
                advice_line = format!(
                    "Unprotected: .env EXTRA_PATTERNS/.gitignore review: {}",
                    rule_advice.join(", ")
                );
            }
        }
    }
    if !eco_line.is_empty() {
        if advice_line.is_empty() {
            advice_line = eco_line;
        } else {
            advice_line.push('\n');
            advice_line.push_str(&eco_line);
        }
    }

    if missing.is_empty() && tracked_violations.is_empty() && staged_violations.is_empty() {
        if advice_line.is_empty() {
            return Ok(None);
        }
        return Ok(Some((format!("Ignore ({cwd}):\n{advice_line}"), false)));
    }

    let mut lines = vec![format!("Ignore ({cwd}):")];
    if !advice_line.is_empty() {
        lines.push(advice_line);
    }
    if !missing.is_empty() {
        lines.push(format!(
            "Added {} .gitignore patterns: {}",
            missing.len(),
            missing.join(", ")
        ));
    }
    if !tracked_violations.is_empty() {
        let items: Vec<&str> = tracked_violations.iter().map(String::as_str).collect();
        lines.push(format!("TRACKED, preserve/untrack: {}", items.join(", ")));
    }
    if !staged_violations.is_empty() {
        let items: Vec<&str> = staged_violations.iter().map(String::as_str).collect();
        lines.push(format!("STAGED, index only: {}", items.join(", ")));
    }
    lines.push("Review ignores, preserve files.".to_owned());
    Ok(Some((lines.join("\n"), true)))
}

use crate::common::silent_output as silent_out;

/// Executes `Ignore-Rules-Check` for the given `HookInput`.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let event_name = input.event_name_str();
    if !matches!(
        event_name,
        "SessionStart" | "Stop" | "SubagentStop" | "GitPrePush"
    ) {
        return silent_out(event_name, client);
    }
    let val = input.to_value();
    let receipt = start_stop_gate_receipt(&val, HOOK_NAME);
    let is_stop = matches!(event_name, "Stop" | "SubagentStop");
    let finish = |out: HookOutput| -> HookOutput {
        complete_stop_gate_receipt(receipt.as_ref(), out.kind == HookResultKind::Block);
        out
    };

    if is_stop
        && test_stop_stand_down_ledger(&val, HOOK_NAME, input.stop_hook_active.unwrap_or(false))
    {
        return finish(silent_out(event_name, client));
    }
    let Some(cwd) = resolve_git_root(input.cwd_str()) else {
        return finish(silent_out(event_name, client));
    };

    let outcome = match evaluate_ignore(&cwd, event_name == "GitPrePush") {
        Ok(None) => return finish(silent_out(event_name, client)),
        Ok(Some((msg, is_finding))) => {
            if is_stop && is_finding {
                let fp = short_hash(&format!("{HOOK_NAME}|{msg}"));
                let is_cont = input.stop_hook_active.unwrap_or(false);
                let admit = if is_cont {
                    invoke_stop_admission(&val, HOOK_NAME, true, &fp)
                } else {
                    register_stop_block_ledger(&val, HOOK_NAME, false, &fp)
                };
                if !admit.admitted {
                    return finish(silent_out(event_name, client));
                }
                let mut text = msg;
                let clause = get_stop_finalization_clause(&val);
                if !clause.trim().is_empty() {
                    text.push('\n');
                    text.push_str(&clause);
                }
                text.push_str(&get_reply_language_line(Some(&val), "\n"));
                let mut out = HookOutput::new(event_name, HookResultKind::Block)
                    .with_hook_name(HOOK_NAME)
                    .with_reason(text.clone())
                    .with_message(text);
                if let Some(c) = client {
                    out = out.with_client(c);
                }
                out
            } else {
                let kind = if is_stop {
                    HookResultKind::Advisory
                } else {
                    HookResultKind::Context
                };
                let mut out = HookOutput::new(event_name, kind)
                    .with_hook_name(HOOK_NAME)
                    .with_message(msg);
                if let Some(c) = client {
                    out = out.with_client(c);
                }
                out
            }
        }
        Err(_) => {
            let mut out = HookOutput::new(event_name, HookResultKind::Advisory)
                .with_hook_name(HOOK_NAME)
                .with_message(
                    "Ignore coverage UNKNOWN; Git inventory/classification unavailable. Retry Git access; no all-clear.",
                );
            if let Some(c) = client {
                out = out.with_client(c);
            }
            out
        }
    };
    finish(outcome)
}
