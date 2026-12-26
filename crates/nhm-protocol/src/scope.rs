use std::cell::RefCell;
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::time::Instant;

use nhm_core::hash::short_hash;
use nhm_core::paths::test_is_marker_pruned_directory;
use regex::{Regex, RegexBuilder};
use serde_json::Value;
use walkdir::{DirEntry, WalkDir};

use crate::client::{client_label, get_hook_client_id};
use crate::delivery::{get_delivery_identity, invoke_delivery_claim, ps_field_str};

/// Directories that are never treated as the scanned project's own source.
pub const HOOK_MAKER_EXCLUDED_DIRS: &[&str] = &[
    ".git",
    "node_modules",
    "vendor",
    "dist",
    "build",
    "out",
    "target",
    "__pycache__",
    ".venv",
    "venv",
    ".ai",
    "graphify-out",
    ".codebase-memory",
    ".claude",
    ".codex",
    "bin",
    "obj",
    ".ci-runner",
    ".ci-runner-win",
    ".ci-work",
    ".ci-cache",
];

const MAX_PROMPT_SCAN_BYTES: usize = 32_768;

/// False-positive-safe bilingual (EN + FA) matcher for Android APK reverse-engineering prompts.
pub const ANDROID_APK_RE_PATTERN: &str = concat!(
    r"(?i)(?:",
    r"\.(?:apk|aab|dex)\b",
    r"|\b(?:apk-reverse|apktool|jadx|smali|baksmali|apksigner|zipalign|dexlib2|lsposed|il2cpp|libil2cpp|libapp\.so|androidmanifest\.xml|classes\d*\.dex)\b",
    r"|\b(?:reverse|decompile|repack|re-sign|debloat|de-ad|unpack|patch|frida|objection|hook|dump)\b[^\r\n]{0,60}\b(?:apk|android)\b",
    r"|\b(?:apk|android)\b[^\r\n]{0,60}\b(?:reverse|decompile|repack|re-sign|debloat|de-ad|unpack|patch|frida|objection|hook|dump)\b",
    r"|\blib[a-z0-9_.-]+\.so\b[^\r\n]{0,60}\b(?:apk|android)\b",
    r"|\b(?:apk|android)\b[^\r\n]{0,60}\blib[a-z0-9_.-]+\.so\b",
    r"|(?:ریورس|مهندسی[ \t]+معکوس|دیکامپایل|آنپک|ریپک|پچ|فریدا)[^\r\n]{0,60}(?:apk|اپ|برنامه[ \t]+اندروید|اندروید)",
    r"|(?:apk|اپ|برنامه[ \t]+اندروید|اندروید)[^\r\n]{0,60}(?:ریورس|مهندسی[ \t]+معکوس|دیکامپایل|آنپک|ریپک|پچ|فریدا)",
    r"|ای[ \t]+پی[ \t]+کی",
    r")",
);

/// Returns `true` when `prompt` references Android APK reverse engineering without matching normal Android app development.
pub fn test_android_apk_re_prompt(prompt: &str) -> bool {
    if prompt.trim().is_empty() {
        return false;
    }
    Regex::new(ANDROID_APK_RE_PATTERN).is_ok_and(|re| re.is_match(prompt))
}

/// Bounded traversal options for advisory manifest scanning.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AdvisoryWalkOptions {
    pub max_directories: usize,
    pub max_entries: usize,
    pub max_depth: usize,
    pub timeout_ms: u64,
}

impl Default for AdvisoryWalkOptions {
    fn default() -> Self {
        Self {
            max_directories: 4_000,
            max_entries: 50_000,
            max_depth: 32,
            timeout_ms: 5_000,
        }
    }
}

/// Result of a bounded advisory file walk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoryWalkResult {
    pub files: Vec<PathBuf>,
    pub complete: bool,
    pub reasons: Vec<String>,
}

/// Discovered project `.env*` file excluding `.example`/`.sample`/`.template`/`.dist`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectEnvFile {
    pub full_name: PathBuf,
    pub name: String,
}

/// Returns `HOOK_MAKER_EXCLUDED_DIRS` combined with `extra`, deduplicated preserving order.
pub fn get_hook_excluded_dirs(extra: &[&str]) -> Vec<String> {
    let mut out = Vec::new();
    for name in HOOK_MAKER_EXCLUDED_DIRS
        .iter()
        .copied()
        .chain(extra.iter().copied())
    {
        if !name.trim().is_empty() && !out.iter().any(|existing: &String| existing == name) {
            out.push(name.to_owned());
        }
    }
    out
}

/// Checks metadata attributes for reparse points (Windows) or symlinks.
pub fn is_reparse_metadata(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if (meta.file_attributes() & 0x400) != 0 {
            return true;
        }
    }
    meta.file_type().is_symlink()
}

/// Checks whether `path` is a reparse point (Windows) or symlink without following it.
/// Fails closed (`true`) on access or I/O errors other than `NotFound`.
pub fn is_reparse_or_symlink(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(meta) => is_reparse_metadata(&meta),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => true,
    }
}

fn matches_feature_bug_pattern(prompt: &str) -> bool {
    let pattern = [
        r"(?i)\b(fix|bug|error|crash|typo|broken|fails|failing|regression|stack ?trace)\b",
        "\u{0628}\u{0627}\u{06af}",
        "\u{062e}\u{0637}\u{0627}",
        "\u{0627}\u{0631}\u{0648}\u{0631}",
        "\u{06a9}\u{0631}\u{0634}",
        "\u{062e}\u{0631}\u{0627}\u{0628}",
    ]
    .join("|");
    Regex::new(&pattern).is_ok_and(|re| re.is_match(prompt))
}

/// Returns `true` if `prompt` expresses a feature request (explicit or verb+object, non-bug).
pub fn test_feature_request_prompt(prompt: &str) -> bool {
    if prompt.trim().is_empty() {
        return false;
    }
    let explicit_pattern = [
        r"(?i)\bfeature\b",
        r"(?i)\bfeature request\b",
        r"(?i)\bnew capability\b",
        r"(?i)\bas a user\b",
        r"(?i)\bshould be able to\b",
        r"(?i)\bmake it possible\b",
        "\u{0641}\u{06cc}\u{0686}\u{0631}",
        "\u{0642}\u{0627}\u{0628}\u{0644}\u{06cc}\u{062a}",
        "\u{067e}\u{06cc}\u{0627}\u{062f}\u{0647}\u{200c}?\\s?\u{0633}\u{0627}\u{0632}\u{06cc}",
    ]
    .join("|");
    if Regex::new(&explicit_pattern).is_ok_and(|re| re.is_match(prompt)) {
        return true;
    }
    if matches_feature_bug_pattern(prompt) {
        return false;
    }
    let verb_pattern = [
        r"(?is)\b(add|implement|build|create|introduce|support)\b.{0,60}\b(feature|capability|command|button|page|screen|endpoint|api|option|setting|flag|mode|panel|menu|dialog|report|export|import|filter|search|login|auth|dashboard|hook|integration)\b",
        "\u{0627}\u{0636}\u{0627}\u{0641}\u{0647}\\s+\u{06a9}\u{0646}",
        "\u{0627}\u{0636}\u{0627}\u{0641}\u{0647}\\s+\u{06a9}\u{0646}\u{06cc}\u{0645}",
        "\u{0628}\u{0633}\u{0627}\u{0632}",
        "\u{0627}\u{06cc}\u{062c}\u{0627}\u{062f}\\s+\u{06a9}\u{0646}",
        "\u{062f}\u{0631}\u{0633}\u{062a}\\s+\u{06a9}\u{0646}",
    ]
    .join("|");
    Regex::new(&verb_pattern).is_ok_and(|re| re.is_match(prompt))
}

/// Returns `true` if `prompt` asks about architecture, structure, dependencies, or refactoring.
pub fn test_codebase_structure_prompt(prompt: &str) -> bool {
    if prompt.trim().is_empty() {
        return false;
    }
    let en = r"(?i)\b(architecture|refactor|cross-file|cross file|call path|call graph|dependenc|where is|used by|impact|structure|entry point|module|integrat|codebase|call site|caller|callers|inherit)";
    if Regex::new(en).is_ok_and(|re| re.is_match(prompt)) {
        return true;
    }
    let fa = [
        "\u{0645}\u{0639}\u{0645}\u{0627}\u{0631}\u{06cc}",
        "\u{0633}\u{0627}\u{062e}\u{062a}\u{0627}\u{0631}",
        "\u{0648}\u{0627}\u{0628}\u{0633}\u{062a}\u{06af}\u{06cc}",
        "\u{0641}\u{0631}\u{0627}\u{062e}\u{0648}\u{0627}\u{0646}\u{06cc}",
        "\u{0635}\u{062f}\u{0627}\\s+\u{0632}\u{062f}\u{0646}",
        "\u{06a9}\u{062c}\u{0627}\\s+\u{0627}\u{0633}\u{062a}\u{0641}\u{0627}\u{062f}\u{0647}",
        "\u{062a}\u{0623}\u{062b}\u{06cc}\u{0631}",
        "\u{062a}\u{0627}\u{062b}\u{06cc}\u{0631}",
        "\u{0645}\u{0627}\u{0698}\u{0648}\u{0644}",
        "\u{0627}\u{0631}\u{062a}\u{0628}\u{0627}\u{0637}",
        "\u{0646}\u{0642}\u{0637}\u{0647}\\s+\u{0648}\u{0631}\u{0648}\u{062f}",
        "\u{0628}\u{0627}\u{0632}\u{0646}\u{0648}\u{06cc}\u{0633}\u{06cc}",
        "\u{0631}\u{06cc}\u{0641}\u{06a9}\u{062a}\u{0648}\u{0631}",
        "\u{06a9}\u{062f}\u{0628}\u{06cc}\u{0633}",
        "\u{06a9}\u{0644}\\s+\u{067e}\u{0631}\u{0648}\u{0698}\u{0647}",
        "\u{06a9}\u{0644}\\s+\u{0645}\u{062e}\u{0632}\u{0646}",
    ]
    .join("|");
    Regex::new(&fa).is_ok_and(|re| re.is_match(prompt))
}

/// Composed check for prompts that modify the project (feature, structure, or bug).
pub fn test_project_changing_prompt(prompt: &str) -> bool {
    !prompt.trim().is_empty()
        && (test_feature_request_prompt(prompt)
            || test_codebase_structure_prompt(prompt)
            || matches_feature_bug_pattern(prompt))
}

fn strip_matched_xml_blocks(input: &str) -> String {
    let Ok(open_re) = Regex::new(r"<([A-Za-z][A-Za-z0-9_-]*)\b[^>]*>") else {
        return input.to_owned();
    };
    let mut out = String::with_capacity(input.len());
    let mut pos = 0usize;
    while pos < input.len() {
        let Some(m) = open_re.find(&input[pos..]) else {
            out.push_str(&input[pos..]);
            break;
        };
        let abs_start = pos + m.start();
        let abs_after_open = pos + m.end();
        let Some(caps) = open_re.captures(&input[abs_start..abs_after_open]) else {
            out.push_str(&input[pos..abs_after_open]);
            pos = abs_after_open;
            continue;
        };
        let tag_name = caps.get(1).map_or("", |c| c.as_str());
        let close_pat = format!(r"</{}\s*>", regex::escape(tag_name));
        if let Ok(close_re) = Regex::new(&close_pat)
            && let Some(cm) = close_re.find(&input[abs_after_open..])
        {
            out.push_str(&input[pos..abs_start]);
            out.push(' ');
            pos = abs_after_open + cm.end();
        } else {
            out.push_str(&input[pos..abs_after_open]);
            pos = abs_after_open;
        }
    }
    out
}

fn strip_fenced_code_blocks(input: &str) -> String {
    let Ok(fence_open_re) = Regex::new(r"^[ \t]*(`{3,}|~{3,})[^\r\n]*$") else {
        return input.to_owned();
    };
    let lines: Vec<&str> = input.split_inclusive('\n').collect();
    let mut out = String::with_capacity(input.len());
    let mut idx = 0usize;
    while idx < lines.len() {
        let raw_line = lines[idx];
        let trimmed_eol = raw_line.trim_end_matches(['\r', '\n']);
        if raw_line.len() > trimmed_eol.len()
            && let Some(caps) = fence_open_re.captures(trimmed_eol)
        {
            let marker = caps.get(1).map_or("", |m| m.as_str());
            let mut j = idx + 1;
            let mut closed = false;
            while j < lines.len() {
                if lines[j].trim_end_matches(['\r', '\n']).trim() == marker {
                    closed = true;
                    break;
                }
                j += 1;
            }
            out.push(' ');
            if closed {
                if lines[j].ends_with('\n') {
                    out.push('\n');
                }
                idx = j + 1;
            } else {
                idx = lines.len();
            }
            continue;
        }
        out.push_str(raw_line);
        idx += 1;
    }
    out
}

fn strip_inline_backtick_spans(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'`' {
            let mut k = 0usize;
            while i + k < bytes.len() && bytes[i + k] == b'`' {
                k += 1;
            }
            let mut j = i + k;
            let mut found_end = None;
            while j < bytes.len() {
                if bytes[j] == b'`' {
                    let mut m = 0usize;
                    while j + m < bytes.len() && bytes[j + m] == b'`' {
                        m += 1;
                    }
                    if m == k {
                        found_end = Some(j + m);
                        break;
                    }
                    j += m;
                } else {
                    j += 1;
                }
            }
            if let Some(end_idx) = found_end {
                out.push(' ');
                i = end_idx;
            } else {
                out.push_str(&input[i..i + k]);
                i += k;
            }
        } else if let Some(c) = input[i..].chars().next() {
            out.push(c);
            i += c.len_utf8();
        } else {
            break;
        }
    }
    out
}

static RE_UNCLOSED_TAG: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"(?:^|[^A-Za-z0-9_:])</?[A-Za-z][A-Za-z0-9_-]*(?:\s+[A-Za-z_:][^>\r\n]*|/)?>").ok()
});
static RE_QUOTE_LINE: LazyLock<Option<Regex>> = LazyLock::new(|| {
    RegexBuilder::new(r"^(?:[ \t]*>| {0,3}\t| {4})[^\r\n]*$")
        .multi_line(true)
        .build()
        .ok()
});
static RE_LITERAL_SPAN: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#""[^"\r\n]*"|'[^'\r\n]*'"#).ok());

/// Strips XML-like tags, fenced blocks, quoted/indented lines, backtick spans, and string literals.
pub fn get_action_prompt_text(prompt: &str) -> String {
    if prompt.trim().is_empty() || prompt.len() > MAX_PROMPT_SCAN_BYTES {
        return String::new();
    }
    let after_xml = strip_matched_xml_blocks(prompt);
    if RE_UNCLOSED_TAG
        .as_ref()
        .is_some_and(|re| re.is_match(&after_xml))
    {
        return String::new();
    }
    let after_fences = strip_fenced_code_blocks(&after_xml);
    let after_quotes = match RE_QUOTE_LINE.as_ref() {
        Some(re) => re.replace_all(&after_fences, " "),
        None => return String::new(),
    };
    let after_ticks = strip_inline_backtick_spans(&after_quotes);
    match RE_LITERAL_SPAN.as_ref() {
        Some(re) => re.replace_all(&after_ticks, " ").trim().to_owned(),
        None => String::new(),
    }
}

/// Returns `true` when `prompt` starts with `::deep-research` in both raw and unquoted action text.
pub fn test_explicit_research_prompt(prompt: &str) -> bool {
    if prompt.trim().is_empty() || prompt.len() > MAX_PROMPT_SCAN_BYTES {
        return false;
    }
    let Ok(re) = Regex::new(r"^::deep-research(?:\s|[.,;!?]|$)") else {
        return false;
    };
    re.is_match(prompt.trim_start()) && re.is_match(&get_action_prompt_text(prompt))
}

/// Returns the research-workflow or skills-selection reminder text.
pub fn get_research_workflow_reminder(skills: bool) -> &'static str {
    if skills {
        "RESEARCH: BEFORE selection global-research-workflows.md/global-connected-skill-contracts.md/exact catalogue job FULL. Native /deep-research distinct; partial UNKNOWN, no simulation/action/spend."
    } else {
        "::deep-research: BEFORE work read CODEWORDS.md/global-research-workflows.md FULL (scope/budgets/stop/evidence/citations/claims). Routing only, no action/spend consent; reply user-language."
    }
}

/// Emits operation-specific MCP reminders once per `(client, session, project, prompt)`.
pub fn get_operation_mcp_reminder(
    hook_input: &Value,
    client: &str,
    project_root: &str,
    state_dir: &Path,
) -> String {
    let text = get_action_prompt_text(&ps_field_str(Some(hook_input), "prompt"));
    if text.is_empty() {
        return String::new();
    }
    let rules = [
        (
            r"(?i)\b(scrapling|scraplingserver|scrap[eiy]\w*|crawl\w*)\b",
            "SCRAPLING: BEFORE use global-research-workflows.md Scrapling FULL + skill/schema.",
        ),
        (
            r"(?i)\bcontext-mode\b",
            "CONTEXT-MODE: BEFORE use global-mcp-server-contracts.md FULL/schema. Not a sandbox.",
        ),
        (
            r"(?i)\bomniroute(?:-ccr)?\b",
            "OMNIROUTE: global-mcp-server-contracts.md FULL; exposed!=authorized. Missing scope/401/403: blocked, not broken; report; no retry/grant/token/endpoint/config/install/restart/probe/provider repair.",
        ),
        (
            ANDROID_APK_RE_PATTERN,
            "ANDROID APK RE: BEFORE work read global-apk-reverse-rules.md + global-rea-summary.md -> global-rea-rules.md FULL. Pair apk-reverse:apk-reverse (R1-R4, G1-G4, surgical scripts) + REA (289 tools: static/JNI/ELF/Flutter/IL2CPP/ADB/Frida). Authorized targets only; originals read-only (SHA-256); keep unpacked files inside an ignored project subfolder (never tmp/Program/outside-project); explicit consent before patch/repack/ADB/Frida.",
        ),
        (
            r"(?i)\bREA\b|mcp__REA__",
            "REA: BEFORE use global-rea-summary.md -> global-rea-rules.md FULL (Android APK -> global-apk-reverse-rules.md + apk-reverse:apk-reverse). Missing controls BLOCK; reconcile timeout.",
        ),
        (
            r"(?i)\b(?:numera-)?telegram(?:-mcp|-operator)?\b",
            "TELEGRAM: BEFORE use global-connected-skill-contracts.md Telegram Operator FULL/job/schema. No deletion.",
        ),
    ];
    let mut notes = Vec::new();
    let mut apk_re_matched = false;
    for (pat, msg) in rules {
        if Regex::new(pat).is_ok_and(|re| re.is_match(&text)) {
            if msg.starts_with("ANDROID APK RE:") {
                apk_re_matched = true;
            } else if apk_re_matched && msg.starts_with("REA:") {
                continue;
            }
            notes.push(msg);
        }
    }
    if notes.is_empty() {
        return String::new();
    }
    notes.push("No actions/spend granted; UNKNOWN: reconcile. Availability!=proof.");
    let note = notes.join("\n");

    let active_client = if client.trim().is_empty() {
        client_label(get_hook_client_id())
    } else {
        client
    };
    let identity = get_delivery_identity(hook_input);
    let claim_path = state_dir.join(format!(
        "McpUsageCheck-operation-{}-{}.claims.json",
        active_client,
        crate::stop_ledger::get_local_project_key(project_root)
    ));
    let fp = short_hash(&format!("{text}|{note}"));
    match invoke_delivery_claim(&claim_path, &identity, &fp, -1, false) {
        Ok(outcome) if !outcome.ok => {
            "Operation reminder unverified; no consent recorded.".to_owned()
        }
        Ok(outcome) if !outcome.admitted => String::new(),
        Ok(_) => note,
        Err(_) => "Operation reminder unverified; no consent recorded.".to_owned(),
    }
}

fn push_unique_reason(reasons: &mut Vec<String>, reason: &str) {
    if !reasons.iter().any(|r| r == reason) {
        reasons.push(reason.to_owned());
    }
}

/// Bounded tree walk for advisory manifest scanners, pruning reparse points, excluded dirs,
/// depth-0 planning dirs (`plans`, `specs`, `.specify`), and marker-pruned dirs.
pub fn get_advisory_project_files(
    project_root: &Path,
    excluded_dirs: &[&str],
    options: AdvisoryWalkOptions,
) -> AdvisoryWalkResult {
    let max_directories = options.max_directories.clamp(1, 4_000);
    let max_entries = options.max_entries.clamp(1, 50_000);
    let max_depth = options.max_depth.min(32);
    let timeout_ms = options.timeout_ms.min(5_000);

    if is_reparse_or_symlink(project_root) {
        return AdvisoryWalkResult {
            files: Vec::new(),
            complete: false,
            reasons: vec!["reparseRoot".to_owned()],
        };
    }

    let excl_set: HashSet<String> = excluded_dirs
        .iter()
        .filter(|d| !d.trim().is_empty())
        .map(|d| d.to_ascii_lowercase())
        .collect();

    let clock = Instant::now();
    let reasons = RefCell::new(Vec::<String>::new());
    let directories = RefCell::new(0usize);
    let entries = RefCell::new(0usize);
    let mut files = Vec::new();

    let iter = WalkDir::new(project_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|entry: &DirEntry| {
            if clock.elapsed().as_millis() as u64 >= timeout_ms {
                push_unique_reason(&mut reasons.borrow_mut(), "timeLimit");
                return false;
            }
            if entry.depth() == 0 {
                *directories.borrow_mut() += 1;
                return true;
            }
            {
                let mut e = entries.borrow_mut();
                if *e >= max_entries {
                    push_unique_reason(&mut reasons.borrow_mut(), "entryLimit");
                    return false;
                }
                *e += 1;
            }
            if entry.file_type().is_symlink() {
                return false;
            }
            if cfg!(windows) && is_reparse_or_symlink(entry.path()) {
                return false;
            }
            if entry.file_type().is_dir() {
                let name = entry.file_name().to_string_lossy();
                if excl_set.contains(&name.to_ascii_lowercase())
                    || (entry.depth() == 1
                        && matches!(name.as_ref(), "plans" | "specs" | ".specify"))
                    || test_is_marker_pruned_directory(&entry.path().to_string_lossy())
                {
                    return false;
                }
                if entry.depth() > max_depth {
                    push_unique_reason(&mut reasons.borrow_mut(), "depthLimit");
                    return false;
                }
                let mut d = directories.borrow_mut();
                if *d >= max_directories {
                    push_unique_reason(&mut reasons.borrow_mut(), "directoryLimit");
                    return false;
                }
                *d += 1;
            }
            true
        });

    for item in iter {
        if clock.elapsed().as_millis() as u64 >= timeout_ms {
            push_unique_reason(&mut reasons.borrow_mut(), "timeLimit");
            break;
        }
        match item {
            Ok(entry) if entry.depth() > 0 && !entry.file_type().is_dir() => {
                files.push(entry.into_path());
            }
            Ok(_) => {}
            Err(_) => push_unique_reason(&mut reasons.borrow_mut(), "readError"),
        }
    }

    let final_reasons = reasons.into_inner();
    let complete = final_reasons.is_empty();
    AdvisoryWalkResult {
        files,
        complete,
        reasons: final_reasons,
    }
}

/// Discovers project `.env*` files via `walkdir`, pruning reparse points, `excluded_dirs`,
/// marker-pruned directories, and non-secret template suffixes (`.example`/`.sample`/`.template`/`.dist`).
pub fn get_project_env_files(project_root: &Path, excluded_dirs: &[&str]) -> Vec<ProjectEnvFile> {
    if is_reparse_or_symlink(project_root) {
        return Vec::new();
    }
    let root_full = fs::canonicalize(project_root).unwrap_or_else(|_| project_root.to_path_buf());
    let root_raw = root_full.to_string_lossy();
    let root_no_verbatim = if let Some(rest) = root_raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else {
        root_raw
            .strip_prefix(r"\\?\")
            .unwrap_or(&root_raw)
            .to_owned()
    };
    let root_clean = PathBuf::from(root_no_verbatim.trim_end_matches(['\\', '/']));
    if is_reparse_or_symlink(&root_clean) {
        return Vec::new();
    }

    let excl_set: HashSet<String> = excluded_dirs
        .iter()
        .filter(|d| !d.trim().is_empty())
        .map(|d| d.to_ascii_lowercase())
        .collect();
    static TEMPLATE_RE: std::sync::LazyLock<Option<Regex>> = std::sync::LazyLock::new(|| {
        RegexBuilder::new(r"\.(example|sample|template|dist)$")
            .case_insensitive(true)
            .build()
            .ok()
    });
    let Some(template_re) = TEMPLATE_RE.as_ref() else {
        return Vec::new();
    };

    let mut out = Vec::new();
    let mut stack: Vec<(PathBuf, usize)> = vec![(root_clean.clone(), 0)];
    let started = std::time::Instant::now();
    let mut visited = 0usize;
    'walk: while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = fs::read_dir(&dir) else {
            continue;
        };
        for entry in entries.flatten() {
            visited += 1;
            if visited > 50_000 || started.elapsed() > std::time::Duration::from_secs(10) {
                break 'walk;
            }
            #[cfg(windows)]
            let is_dir = {
                let Ok(meta) = entry.metadata() else {
                    continue;
                };
                if is_reparse_metadata(&meta) {
                    continue;
                }
                meta.is_dir()
            };
            #[cfg(not(windows))]
            let is_dir = {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                ft.is_dir()
            };
            let path = entry.path();
            let leaf = entry.file_name().to_string_lossy().into_owned();
            if is_dir {
                if depth + 1 >= 32 {
                    continue;
                }
                let lower = leaf.to_ascii_lowercase();
                if excl_set.contains(&lower)
                    || test_is_marker_pruned_directory(&path.to_string_lossy())
                {
                    continue;
                }
                stack.push((path, depth + 1));
                continue;
            }
            if !leaf.to_ascii_lowercase().starts_with(".env") || template_re.is_match(&leaf) {
                continue;
            }
            let rel = path
                .strip_prefix(&root_clean)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .unwrap_or(leaf);
            out.push(ProjectEnvFile {
                full_name: path,
                name: rel,
            });
        }
    }

    out.sort_by(|a, b| {
        a.name
            .to_ascii_lowercase()
            .cmp(&b.name.to_ascii_lowercase())
            .then_with(|| a.name.cmp(&b.name))
    });
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use uuid::Uuid;

    #[test]
    fn feature_request_and_action_prompt_filtering_match_spec() {
        assert!(test_feature_request_prompt("add a new dashboard screen"));
        assert!(!test_feature_request_prompt("fix crash when adding button"));
        assert!(test_feature_request_prompt("the feature request is broken"));
        assert!(test_codebase_structure_prompt(
            "show the call path for main"
        ));
        assert!(test_project_changing_prompt("fix crash in parser"));

        let stripped = get_action_prompt_text(
            "Check `::deep-research` and \"quoted\"\n```sh\n::deep-research\n```\nplease",
        );
        assert_eq!(stripped, "Check   and  \n \nplease");
        assert!(!test_explicit_research_prompt(
            "`::deep-research` check this"
        ));
        assert!(test_explicit_research_prompt(
            "::deep-research inspect crates"
        ));
    }

    #[test]
    fn env_walk_prunes_marker_dirs_and_templates() {
        let base = std::env::temp_dir().join(format!("nhm_scope_{}", Uuid::new_v4().simple()));
        let venv = base.join("custom-venv");
        assert!(fs::create_dir_all(&venv).is_ok());
        assert!(fs::write(base.join(".env"), "KEY=1").is_ok());
        assert!(fs::write(base.join(".env.example"), "KEY=").is_ok());
        assert!(fs::write(venv.join("pyvenv.cfg"), "home = /usr").is_ok());
        assert!(fs::write(venv.join(".env"), "SECRET=2").is_ok());

        let found = get_project_env_files(&base, HOOK_MAKER_EXCLUDED_DIRS);
        let names: Vec<&str> = found.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, vec![".env"]);
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn android_apk_re_matcher_and_reminder_collapse_duplicates() {
        for pos in [
            "reverse engineer app.apk",
            "debloat and repack split APK with Frida",
            "inspect DEX/JNI in sample.aab",
            "این فایل apk رو ریورس کن",
            "دیکامپایل و پچ برنامه اندرویدی apk",
        ] {
            assert!(test_android_apk_re_prompt(pos), "expected match: {pos}");
        }
        for neg in [
            "create a new Android Kotlin app",
            "fix Android Gradle build failure",
            "write a Jetpack Compose screen",
        ] {
            assert!(!test_android_apk_re_prompt(neg), "false positive: {neg}");
        }
        let sdir = std::env::temp_dir().join(format!("nhm_op_{}", Uuid::new_v4().simple()));
        let input = serde_json::json!({
            "session_id": "s-apk",
            "prompt": "Use REA to inspect app.apk",
        });
        let note = get_operation_mcp_reminder(&input, "claude", "/proj", &sdir);
        assert!(note.contains("ANDROID APK RE:"), "{note}");
        assert!(!note.contains("\nREA: BEFORE use"), "{note}");
        let _ = fs::remove_dir_all(&sdir);
    }
}

#[cfg(test)]
#[path = "../tests/coverage_cases/scope.rs"]
mod coverage_walk_tests;
