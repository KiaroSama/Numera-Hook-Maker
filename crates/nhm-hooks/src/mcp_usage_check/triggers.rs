//! Connector trigger table and prompt/tool matching helpers for `Mcp-Usage-Check`.

use std::path::Path;

use nhm_core::mcp_disable::test_mcp_server_disabled;
use regex::Regex;
use serde_json::Value;

const DESKTOP_HEADLESS_RULE: &str = "Cross-platform Headless (semantic_api) first. Never pass --headed unasked or retry headed after POLICY_DENIED or ACTION_NOT_SUPPORTED.";
const DESKTOP_ROUTE_MESSAGE: &str = "DESKTOP ROUTE: agent-desktop MCP + skill FIRST. Browser tools for web; explain computer-use fallback. Cross-platform Headless (semantic_api) first. Never pass --headed unasked or retry headed after POLICY_DENIED or ACTION_NOT_SUPPORTED.";

pub(super) struct ConnectorTrigger {
    pub key: &'static str,
    pub connector: &'static str,
    route: &'static str,
    pattern: &'static str,
    requires_file: Option<&'static str>,
}

pub(super) const TRIGGERS: &[ConnectorTrigger] = &[
    ConnectorTrigger {
        key: "web",
        connector: "Scrapling-Server",
        route: "web search/fetch/crawl/community/Reddit -> Scrapling-Server + skill anthropic-skills:scrapling-official",
        pattern: r"(?i)(https?://|\bwww\.|\b(web ?page|website|scrape|scraping|crawl\w*|reddit|subreddit|forum)\b|\bweb[ \t]+(?:search|fetch|crawl|scrape|extract)\w*|\bcommunity[ \t]+(?:lookup|discussion|thread|search)\b)",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "fast-anything",
        connector: "fast-anything",
        route: "Hot pure functions (>2% runtime) in non-Rust apps -> fast-anything MCP (8 tools) + fast-anything:fast-anything",
        pattern: r"(?i)\bfast-anything\b|\b(?:profil\w*|accelerat\w*|optimi[sz]\w*|speed[ \t]+up|port\w*)\b[^.\r\n]{0,100}\b(?:hot[- ]?path|hot(?:test)?[ \t]+(?:pure[ \t]+)?functions?|hotspots?|pure[ \t]+functions?)\b",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "rust-anything",
        connector: "rust-anything",
        route: "Rust port/rewrite -> rust-anything MCP + skill rust-anything:rust-anything (24 tools; whole-app.md for full apps)",
        pattern: r"(?i)(\brust-anything\b|\b(?:port\w*|rewrit\w*|migrat\w*|convert\w*|translat\w*|accelerat\w*|speed[ \t]+up)\b[^\r\n]{0,80}\b(?:to|in|into)[ \t]+rust\b|\brust[ \t]+(?:port|rewrite|migration)\b|(?:بازنویسی|پورت|تبدیل|مهاجرت|شتاب)[^\r\n]{0,80}به[ \t]+(?:راست|rust\b))",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "video",
        connector: "",
        route: "video file -> rea-video:rea-video skill, then rea-video decompose (not ffmpeg first)",
        pattern: r"(?i)(\.(mp4|mkv|mov|avi|webm|m4v)\b|\bvideos?\b|\bclip\b|\u{0648}\u{06cc}\u{062f}\u{06cc}\u{0648}|\u{0648}\u{06cc}\u{062f}\u{0626}\u{0648}|\u{0641}\u{06cc}\u{0644}\u{0645})",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "cloudflare",
        connector: "cloudflare",
        route: "Cloudflare platform/Workers -> cloudflare MCP + matching cloudflare:* skill (cloudflare:turnstile-spin for Turnstile)",
        pattern: r"(?i)\b(cloudflare(?:\s+(?:workers?|dns|pages|api|zero\s+trust|d1|kv|r2))?|wrangler|durable\s+objects?|turnstile|zero\s+trust|d1\s+(?:db|database|migration|query|binding)|kv\s+(?:namespace|store|binding)|r2\s+(?:bucket|object|binding))\b",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "slint",
        connector: "slint-docs",
        route: ".slint UI -> slint:slint + slint-docs (search/fetch) + slint-preview (check_slint)",
        pattern: r"(?i)(\.slint(?![\w-]|\.[\w.-])|\bslint[ \t]+(?:ui|gui|layout|widgets?|components?)\b)",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "page",
        connector: "chrome-devtools",
        route: "page debugging/perf/a11y -> chrome-devtools before Playwright",
        pattern: r"(?i)\b(console errors?|devtools|lighthouse|core web vitals|a11y|accessibility audit|page (?:perf|performance|load|debug\w*)|network tab)\b",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "dep",
        connector: "Snyk",
        route: "dependency/package change -> Snyk (snyk_package_health_check, SCA)",
        pattern: r"(?i)\b(add|install|upgrade|bump|update|remove|pin)\b[^.\n]{0,40}\b(dependenc\w*|package|crate|npm|pip|nuget|library)\b",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "security",
        connector: "Semgrep",
        route: "security code -> Semgrep",
        pattern: r"(?i)\b(vulnerab\w*|security|injection|xss|csrf|ssrf|authentication|authorization|sanitiz\w*)\b",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "library",
        connector: "Context7",
        route: "library/API docs -> Context7",
        pattern: r"(?i)\b(library|framework|sdk|api)\b",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "memory",
        connector: "Synapse",
        route: "what you prefer / did we -> Synapse memory_retrieve",
        pattern: r"(?i)(\bdo (?:i|we) prefer\b|\bdid we\b|\bwhat do i (?:like|prefer|use)\b|\blast time\b|\bremember\b)",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "desktop",
        connector: "Vercel-Labs-Agent-Desktop",
        route: "Desktop app control -> Vercel-Labs-Agent-Desktop (semantic_api)",
        pattern: r"(?i)\b(desktop app|windows app|click (?:the|on) (?:button|menu)|open (?:the )?(?:app|window)|take screenshot of (?:the )?desktop)\b",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "code",
        connector: "Codebase-Memory-mcp",
        route: "code question -> Codebase-Memory-mcp",
        pattern: r"(?i)\b(where is \w+ (?:defined|used|called)|who calls|call(?:er|ee)s of|call graph|codebase|how does (?:the )?\w+ (?:function|class|module|method) work)\b",
        requires_file: None,
    },
];

fn trigger_applicable(t: &ConnectorTrigger, disabled: &[String], project_root: &str) -> bool {
    if !t.connector.is_empty() && test_mcp_server_disabled(disabled, t.connector) {
        return false;
    }
    if let Some(req) = t.requires_file
        && (project_root.trim().is_empty() || !Path::new(project_root).join(req).is_file())
    {
        return false;
    }
    true
}

fn connector_prompt_match(t: &ConnectorTrigger, prompt: &str) -> bool {
    if t.key == "rust-anything" {
        let fa_fast = Regex::new(TRIGGERS[1].pattern)
            .ok()
            .is_some_and(|r| r.is_match(prompt));
        let ra_explicit = Regex::new(
            r"(?i)\brust-anything\b|\b(?:rewrite|port)\b[^.\r\n]{0,60}\b(?:entire|whole|full)\s+(?:app|module|project|service)\b",
        )
        .ok()
        .is_some_and(|r| r.is_match(prompt));
        if fa_fast && !ra_explicit {
            return false;
        }
    }
    Regex::new(t.pattern)
        .ok()
        .is_some_and(|re| re.is_match(prompt))
}

pub(super) fn get_connector_trigger_line(prompt: &str, disabled: &[String], root: &str) -> String {
    if prompt.trim().is_empty() {
        return String::new();
    }
    let mut routes = Vec::new();
    for t in TRIGGERS {
        if trigger_applicable(t, disabled, root) && connector_prompt_match(t, prompt) {
            routes.push(t.route);
            if routes.len() >= 2 {
                break;
            }
        }
    }
    if routes.is_empty() {
        String::new()
    } else {
        format!("CONNECTORS first: {}.", routes.join("; "))
    }
}

pub(super) fn get_connector_trigger_keys(prompt: &str, disabled: &[String], root: &str) -> String {
    if prompt.trim().is_empty() {
        return String::new();
    }
    TRIGGERS
        .iter()
        .filter(|t| trigger_applicable(t, disabled, root) && connector_prompt_match(t, prompt))
        .map(|t| t.key)
        .collect::<Vec<_>>()
        .join(",")
}

pub(super) fn get_disabled_connector_prompt_advisory(prompt: &str, disabled: &[String]) -> String {
    if prompt.trim().is_empty() || disabled.is_empty() {
        return String::new();
    }
    let mut named = Vec::new();
    for srv in disabled {
        let name = srv.trim();
        if name.is_empty() {
            continue;
        }
        let pat = format!(
            r"(?i)(?<![A-Za-z0-9_-]){}(?![A-Za-z0-9_-])",
            regex::escape(name)
        );
        if Regex::new(&pat).ok().is_some_and(|re| re.is_match(prompt))
            && !named.iter().any(|x| x == name)
        {
            named.push(name.to_owned());
        }
    }
    if named.is_empty() {
        return String::new();
    }
    named.sort();
    format!(
        "Standing Order 8: connector disabled locally ({}); ask the user before re-enabling.",
        named.join(", ")
    )
}

pub(super) fn desktop_pretool_note(tool_name: &str, tool_input: Option<&Value>) -> String {
    let mut headed = tool_input
        .and_then(|v| v.get("headed"))
        .and_then(Value::as_bool)
        == Some(true);
    let head_re = Regex::new(r#"(?:^|[\s"'])--headed(?:$|[\s="'])"#).ok();
    for key in ["args", "arguments", "command"] {
        if let Some(v) = tool_input.and_then(|o| o.get(key)) {
            let joined = match v {
                Value::Array(arr) => arr
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" "),
                Value::String(s) => s.clone(),
                _ => String::new(),
            };
            if head_re.as_ref().is_some_and(|re| re.is_match(&joined)) {
                headed = true;
                break;
            }
        }
    }
    if headed {
        format!(
            "DESKTOP HEADED: Remove headed:true/--headed unless the user explicitly requested it. {DESKTOP_HEADLESS_RULE}"
        )
    } else {
        let _ = tool_name;
        format!("DESKTOP HEADLESS: {DESKTOP_HEADLESS_RULE}")
    }
}

pub(super) fn connector_pretool_notes(
    tool_name: &str,
    tool_input: Option<&Value>,
    raw_text: &str,
    disabled: &[String],
) -> Vec<String> {
    let mut notes = Vec::new();
    if tool_name.trim().is_empty() {
        return notes;
    }
    let matches_ci = |pat: &str| Regex::new(pat).ok().is_some_and(|r| r.is_match(tool_name));
    let raw_has = |pat: &str| Regex::new(pat).ok().is_some_and(|r| r.is_match(raw_text));

    let scrap_skill = r#"(?i)("skill"[ \t]*:[ \t]*"[A-Za-z0-9_.\-]*:?scrapling-official"|"file_path"[ \t]*:[ \t]*"[^"]*scrapling-official[^"]*SKILL\.md")"#;
    let devtools = r#"(?i)"(?:name|tool_name)"[ \t]*:[ \t]*"mcp__[A-Za-z0-9_.\-]*chrome[-_]?devtools[A-Za-z0-9_.\-]*__"#;
    let fa_skill = r#"(?i)"skill"\s*:\s*"(?:fast-anything:)?fast-anything"|"file_path"\s*:\s*"(?:\\.|[^"\\])*fast-anything(?:\\.|[^"\\])*SKILL\.md""#;
    let ra_skill = r#"(?i)("skill"[ \t]*:[ \t]*"[A-Za-z0-9_.\-]*:?rust-anything"|"file_path"[ \t]*:[ \t]*"(?:\\.|[^"\\])*rust-anything(?:\\.|[^"\\])*(?:SKILL|whole-app)\.md")"#;
    let cf_skill = r#"(?i)("skill"[ \t]*:[ \t]*"cloudflare:[A-Za-z0-9_.\-]+"|"file_path"[ \t]*:[ \t]*"(?:\\.|[^"\\])*cloudflare(?:\\.|[^"\\])*SKILL\.md")"#;
    let ad_pat = r#"(?i)("(?:name|tool_name)"[ \t]*:[ \t]*"mcp__[A-Za-z0-9_.\-]*agent[-_]?desktop[A-Za-z0-9_.\-]*__|"skill"[ \t]*:[ \t]*"[A-Za-z0-9_.\-]*:?agent[-_]?desktop)"#;

    if matches_ci(r"(?i)^mcp__Scrapling[-_]?Server__") && !raw_has(scrap_skill) {
        notes.push(
            "SCRAPLING: called before skill anthropic-skills:scrapling-official; load it first."
                .to_owned(),
        );
    } else if matches_ci(r"(?i)^mcp__(?:plugin_[A-Za-z0-9_.\-]*_)?playwright__")
        && !raw_has(devtools)
    {
        notes.push(
            "PLAYWRIGHT: no chrome-devtools call; devtools first, else state why.".to_owned(),
        );
    } else if matches_ci(r"(?i)^mcp__(?:plugin_[A-Za-z0-9_.\-]*_)?fast[-_]?anything__")
        && !raw_has(fa_skill)
    {
        notes.push(
            "FAST-ANYTHING: load fast-anything:fast-anything before the MCP call.".to_owned(),
        );
    } else if matches_ci(r"(?i)^mcp__(?:plugin_[A-Za-z0-9_.\-]*_)?rust[-_]?anything__")
        && !raw_has(ra_skill)
    {
        notes.push("RUST-ANYTHING: hard-stop gate (24 tools); load /rust-anything:rust-anything (whole-app.md for full apps) + MCP + companion Rust skills first. Repair or stop if unavailable.".to_owned());
    } else if matches_ci(r"(?i)^mcp__(?:plugin_cloudflare_cloudflare|cloudflare)__")
        && !raw_has(cf_skill)
    {
        notes.push("CLOUDFLARE: called before matching cloudflare:* skill; load it first (cloudflare:turnstile-spin for Turnstile).".to_owned());
    } else if matches_ci(r"(?i)^mcp__[A-Za-z0-9_.\-]*agent[-_]?desktop[A-Za-z0-9_.\-]*__") {
        notes.push(desktop_pretool_note(tool_name, tool_input));
    } else if matches_ci(
        r"(?i)^(?:mcp__[A-Za-z0-9_.\-]*computer[-_]?use[A-Za-z0-9_.\-]*__[A-Za-z0-9_.\-]+|computer)$",
    ) && !raw_has(ad_pat)
    {
        notes.push(DESKTOP_ROUTE_MESSAGE.to_owned());
    } else if matches_ci(r"^(?:Edit|Write|MultiEdit)$") {
        let fp = tool_input
            .and_then(|v| v.get("file_path"))
            .and_then(Value::as_str)
            .unwrap_or("");
        let skip = Regex::new(
            r"(?i)(?:^|[\\/])(?:\.ai|specs|\.specify|\.claude|\.codex|plans|\.ignoreme)(?:[\\/]|$)",
        )
        .ok()
        .is_some_and(|r| r.is_match(fp));
        let doc_ext = Regex::new(r"(?i)\.(md|mdx|txt|rst|html)$")
            .ok()
            .is_some_and(|r| r.is_match(fp));
        let voice_skill =
            r#"(?i)"skill"[ \t]*:[ \t]*"[A-Za-z0-9_.\-]*:?(?:humanizer|persian|great-russian)""#;
        if !fp.is_empty() && !skip && doc_ext && !raw_has(voice_skill) {
            notes.push("VOICE: humanizer:humanizer; Persian: anthropic-skills:persian + persian-writing:persian-writing; Russian: anthropic-skills:great-russian.".to_owned());
        }
    }

    for (conn, server, skill_first, skill_full, msg) in [
        (
            "slint-docs",
            "plugin_slint_slint-docs",
            "slint",
            "slint:slint",
            "SLINT: load slint:slint before slint-docs/slint-preview.",
        ),
        (
            "slint-preview",
            "plugin_slint_slint-preview",
            "slint",
            "slint:slint",
            "SLINT: load slint:slint before slint-docs/slint-preview.",
        ),
        (
            "Numera-Gen-mcp",
            "Numera-Gen-mcp",
            "numera-gen",
            "numera-gen:numera-gen",
            "NUMERA GEN: load numera-gen:numera-gen before Numera-Gen-mcp.",
        ),
    ] {
        if test_mcp_server_disabled(disabled, conn) {
            continue;
        }
        let prefix = format!("mcp__{server}__");
        if tool_name
            .to_ascii_lowercase()
            .starts_with(&prefix.to_ascii_lowercase())
            && !raw_text.contains(skill_full)
            && !raw_text.contains(&format!("{skill_first}/SKILL.md"))
            && !notes.iter().any(|x| x == msg)
        {
            notes.push(msg.to_owned());
        }
    }

    notes
}
