//! Connector trigger table and prompt/tool matching helpers for `Mcp-Usage-Check`.

use std::path::Path;

use nhm_core::mcp_disable::test_mcp_server_disabled;
use nhm_protocol::scope::ANDROID_APK_RE_PATTERN;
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
        key: "sofa",
        connector: "SOFA",
        route: "stuck/bug/error/uncertainty -> SOFA MCP (29 tools) + skill sofa:sofa FIRST (sofa_search / sofa_list_related_playbooks)",
        pattern: r"(?i)(?:\bsofa\b|\bstack[ \t]?overflow\b|\b(?:stuck|blocked)[ \t]+on\b|\bweird[ \t]+(?:bug|error|issue|behavio(?:u)?r)\b|\b(?:mystery|unknown|cryptic)[ \t]+error\b|\bwhy[ \t]+(?:is|does|won't|isn't)\b[^\r\n]{0,60}\b(?:fail\w*|crash\w*|error\w*|broken|hang\w*|panic\w*|deadlock\w*)\b|\b(?:troubleshoot|diagnos\w*)\b[^\r\n]{0,60}\b(?:error|bug|issue|quirk|failure|crash)\b|گیر[ \t]+کرد|خطای[ \t]+عجیب|چرا[ \t]+کار[ \t]+نمی)",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "android-apk",
        connector: "REA",
        route: "Android APK RE -> global-apk-reverse-rules.md FULL: pair apk-reverse:apk-reverse + REA (rea:reverse-engineer-anything + REA MCP, 289 tools) alongside reverse-skill:* (43 RE/security skills)",
        pattern: ANDROID_APK_RE_PATTERN,
        requires_file: None,
    },
    ConnectorTrigger {
        key: "rea",
        connector: "REA",
        route: "binary/firmware/WASM/Electron RE -> global-rea-summary.md -> global-rea-rules.md FULL + rea:reverse-engineer-anything + REA MCP (289 tools) alongside reverse-skill:* (43 RE/security skills)",
        pattern: r"(?i)(?:\bREA\b|\breverse[- ]?engineer\w*\b|\b(?:decompile|disassembl\w*|firmware|uefi|wasm|elf|mach-?o|pe32|il2cpp|ghidra|ida|radare2|rizin|frida|binary[ \t]+analysis)\b|\.(?:wasm|elf|dylib|bin|rom)\b)",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "fast-anything",
        connector: "fast-anything",
        route: "profiling/in-language perf/hot pure functions -> fast-anything V3 MCP (15 tools) + fast-anything:* (4 skills)",
        pattern: r"(?i)\bfast-anything\b|\b(?:profil\w*|accelerat\w*|optimi[sz]\w*|speed[ \t]+up|port\w*)\b[^.\r\n]{0,100}\b(?:hot[- ]?path|hot(?:test)?[ \t]+(?:pure[ \t]+)?functions?|hotspots?|pure[ \t]+functions?)\b",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "rust-anything",
        connector: "rust-anything",
        route: "Rust port/rewrite -> rust-anything MCP (38 tools) + skill rust-anything:rust-anything (whole-app.md for full apps)",
        pattern: r"(?i)(\brust-anything\b|\b(?:port\w*|rewrit\w*|migrat\w*|convert\w*|translat\w*|accelerat\w*|speed[ \t]+up)\b[^\r\n]{0,80}\b(?:to|in|into)[ \t]+rust\b|\brust[ \t]+(?:port|rewrite|migration)\b|(?:بازنویسی|پورت|تبدیل|مهاجرت|شتاب)[^\r\n]{0,80}به[ \t]+(?:راست|rust\b))",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "web",
        connector: "Scrapling-Server",
        route: "web search/fetch/crawl/community/Reddit -> Scrapling-Server (17 tools) + skill anthropic-skills:scrapling-official",
        pattern: r"(?i)(https?://|\bwww\.|\b(web ?page|website|scrape|scraping|crawl\w*|reddit|subreddit|forum)\b|\bweb[ \t]+(?:search|fetch|crawl|scrape|extract)\w*|\bcommunity[ \t]+(?:lookup|discussion|thread|search)\b)",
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
        key: "blender",
        connector: "blender",
        route: "live Blender/3D scenes -> blender MCP (13 tools: get_addon_status -> get_scene_info -> execute_blender_code/look)",
        pattern: r"(?i)(?:\bblender\b|\b\.blend\b|\bgeometry[ \t]+nodes?\b|\bshader[ \t]+nodes?\b|\bcycles[ \t]+render\b|\bbpy\b)",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "telegram",
        connector: "Numera-Telegram-mcp",
        route: "Telegram account/chats -> Numera-Telegram-mcp (406 tools) + numera-telegram-operator:* (explicit approval for writes; never delete)",
        pattern: r"(?i)\b(?:numera-)?telegram(?:-mcp|-operator)?\b",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "graphify",
        connector: "Graphify-mcp",
        route: "docs/specs/Markdown/PR graph -> Graphify-mcp (13 tools: query_graph, get_section, affected, import_cycles, get_pr_impact)",
        pattern: r"(?i)(?:\bgraphify(?:-mcp)?\b|\bimport_cycles\b|\bgod_nodes\b|\bgraph_stats\b|\bget_pr_impact\b|\btriage_prs\b|\b(?:docs?|specs?|markdown|knowledge)[ \t]+graph\b)",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "cloudflare",
        connector: "cloudflare",
        route: "Cloudflare platform/Workers -> cloudflare MCP (8 tools) + matching cloudflare:* skill (cloudflare:turnstile-spin for Turnstile)",
        pattern: r"(?i)\b(cloudflare(?:\s+(?:workers?|dns|pages|api|zero\s+trust|d1|kv|r2))?|wrangler|durable\s+objects?|turnstile|zero\s+trust|d1\s+(?:db|database|migration|query|binding)|kv\s+(?:namespace|store|binding)|r2\s+(?:bucket|object|binding))\b",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "slint",
        connector: "slint-docs",
        route: ".slint UI -> slint:slint + slint-docs (search/fetch) + slint-preview (check_slint)",
        pattern: r"(?i)(\.slint(?:$|[^\w.-])|\bslint[ \t]+(?:ui|gui|layout|widgets?|components?)\b)",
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
        key: "playwright",
        connector: "Playwright",
        route: "multi-step browser automation -> Playwright MCP (25 tools; use chrome-devtools first when sufficient)",
        pattern: r"(?i)\bplaywright\b",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "dep",
        connector: "Snyk",
        route: "dependency/package change -> Snyk (14 tools: snyk_package_health_check, SCA) + Semgrep (7 tools); fix EVERY valid finding before push",
        pattern: r"(?i)\b(add|install|upgrade|bump|update|remove|pin)\b[^.\n]{0,40}\b(dependenc\w*|package|crate|npm|pip|nuget|library)\b",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "hackerone",
        connector: "hackerone",
        route: "authorized bug-bounty scope/reports -> hackerone MCP (4 tools) + global-security-hunt-routing.md + .ai/SCOPE.md",
        pattern: r"(?i)\b(?:hackerone|bug[ \t]+bounty[ \t]+(?:program|scope|report))\b",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "security",
        connector: "Semgrep",
        route: "security/code-review/pre-push -> run BOTH Snyk (snyk_code_scan/snyk_sca_scan/snyk_secret_scan) AND Semgrep (semgrep_scan); fix EVERY valid finding before push",
        pattern: r"(?i)\b(vulnerab\w*|security|injection|xss|csrf|ssrf|authentication|authorization|sanitiz\w*|code[- ]review|git[ \t]+push|pre[- ]push)\b",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "media-gen",
        connector: "Numera-Gen-mcp",
        route: "image/GIF/video/audio/3D generation -> Numera-Gen-mcp (13 tools) + numera-gen:numera-gen",
        pattern: r"(?i)(?:\bnumera-gen(?:-mcp)?\b|\b(?:generate|create|edit)[ \t]+(?:an?[ \t]+)?(?:image|gif|soundtrack|audio|glb|3d[ \t]+model)\b)",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "omniroute",
        connector: "Omniroute-ccr",
        route: "gateway health/routing/pricing -> Omniroute-ccr (115 tools; omniroute_tool_search first)",
        pattern: r"(?i)\bomniroute(?:-ccr)?\b",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "context-mode",
        connector: "context-mode",
        route: "large output/files/logs -> context-mode MCP (9 tools: ctx_execute / ctx_index / ctx_search)",
        pattern: r"(?i)(?:\bcontext-mode\b|\bctx_(?:execute|batch|index|search|resume|stats|doctor)\b)",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "library",
        connector: "Context7",
        route: "library/API docs -> Context7 (2 tools)",
        pattern: r"(?i)\b(library|framework|sdk|api)\b",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "memory",
        connector: "Synapse",
        route: "what you prefer / did we -> Synapse (4 tools: memory_retrieve)",
        pattern: r"(?i)(\bdo (?:i|we) prefer\b|\bdid we\b|\bwhat do i (?:like|prefer|use)\b|\blast time\b|\bremember\b)",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "desktop",
        connector: "Vercel-Labs-Agent-Desktop",
        route: "Desktop app control -> Vercel-Labs-Agent-Desktop (75 tools, semantic_api)",
        pattern: r"(?i)\b(desktop app|windows app|click (?:the|on) (?:button|menu)|open (?:the )?(?:app|window)|take screenshot of (?:the )?desktop)\b",
        requires_file: None,
    },
    ConnectorTrigger {
        key: "code",
        connector: "Codebase-Memory-mcp",
        route: "code question -> Codebase-Memory-mcp (17 tools)",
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
    if t.key == "rea" {
        let apk_matched = TRIGGERS
            .iter()
            .find(|x| x.key == "android-apk")
            .and_then(|x| Regex::new(x.pattern).ok())
            .is_some_and(|r| r.is_match(prompt));
        if apk_matched {
            return false;
        }
    }
    if t.key == "rust-anything" {
        let fa_fast = TRIGGERS
            .iter()
            .find(|x| x.key == "fast-anything")
            .and_then(|x| Regex::new(x.pattern).ok())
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
            r"(?i)(?:^|[^A-Za-z0-9_-]){}(?:$|[^A-Za-z0-9_-])",
            regex::escape(name)
        );
        if Regex::new(&pat).ok().is_some_and(|re| re.is_match(prompt))
            && !named.iter().any(|x| x == name)
        {
            named.push(name.to_owned());
        }
    }
    let apk_rea_disabled = test_mcp_server_disabled(disabled, "REA")
        && Regex::new(ANDROID_APK_RE_PATTERN)
            .ok()
            .is_some_and(|re| re.is_match(prompt));
    if named.is_empty() && !apk_rea_disabled {
        return String::new();
    }
    let mut parts = Vec::new();
    if !named.is_empty() {
        named.sort();
        parts.push(format!(
            "Standing Order 8: connector disabled locally ({}); ask the user before re-enabling.",
            named.join(", ")
        ));
    }
    if apk_rea_disabled {
        parts.push(
            "Android APK RE: REA is locally disabled in this project; do not bypass — ask the user before re-enabling (pair with apk-reverse:apk-reverse once enabled)."
                .to_owned(),
        );
    }
    parts.join("\n")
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
    let fa_skill = r#"(?i)"skill"\s*:\s*"(?:fast-anything:)?fast-(?:anything|optimize|port|verify)"|"file_path"\s*:\s*"(?:\\.|[^"\\])*fast-(?:anything|optimize|port|verify)(?:\\.|[^"\\])*SKILL\.md""#;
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
            "FAST-ANYTHING: load fast-anything:* (V3, 15 tools) before the MCP call.".to_owned(),
        );
    } else if matches_ci(r"(?i)^mcp__(?:plugin_[A-Za-z0-9_.\-]*_)?rust[-_]?anything__")
        && !raw_has(ra_skill)
    {
        notes.push("RUST-ANYTHING: hard-stop gate (38 tools); load /rust-anything:rust-anything (whole-app.md for full apps) + MCP + companion Rust skills first. Repair or stop if unavailable.".to_owned());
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn android_apk_trigger_precedes_security_and_respects_disabled_rea() {
        for pos in [
            "reverse engineer app.apk",
            "debloat and repack split APK with Frida",
            "inspect DEX/JNI in sample.aab",
            "این فایل apk رو ریورس کن",
            "دیکامپایل و پچ برنامه اندرویدی apk",
        ] {
            let keys = get_connector_trigger_keys(pos, &[], "");
            assert!(
                keys.split(',').any(|k| k == "android-apk"),
                "prompt={pos} keys={keys}"
            );
            assert!(
                !keys.split(',').any(|k| k == "rea"),
                "rea should be skipped when android-apk matched: {pos} keys={keys}"
            );
        }
        let line =
            get_connector_trigger_line("reverse engineer app.apk security vulnerability", &[], "");
        assert!(line.contains("Android APK RE"), "{line}");
        assert!(line.contains("apk-reverse:apk-reverse"), "{line}");

        let disabled = vec!["REA".to_owned()];
        assert_eq!(
            get_connector_trigger_keys("reverse engineer app.apk", &disabled, ""),
            ""
        );
        let adv = get_disabled_connector_prompt_advisory("reverse engineer app.apk", &disabled);
        assert!(adv.contains("REA is locally disabled"), "{adv}");
    }

    #[test]
    fn android_apk_trigger_avoids_normal_android_dev_false_positives() {
        for neg in [
            "create a new Android Kotlin app",
            "fix Android Gradle build failure",
            "write a Jetpack Compose screen",
        ] {
            let keys = get_connector_trigger_keys(neg, &[], "");
            assert!(
                !keys.split(',').any(|k| k == "android-apk" || k == "rea"),
                "false positive: {neg} keys={keys}"
            );
        }
    }

    #[test]
    fn v107_connectors_route_cleanly_including_sofa_blender_telegram_graphify() {
        assert!(
            get_connector_trigger_keys("I'm stuck on this weird error", &[], "")
                .split(',')
                .any(|k| k == "sofa")
        );
        assert!(
            get_connector_trigger_keys("inspect my scene in blender", &[], "")
                .split(',')
                .any(|k| k == "blender")
        );
        assert!(
            get_connector_trigger_keys("check Telegram chats via Numera-Telegram-mcp", &[], "")
                .split(',')
                .any(|k| k == "telegram")
        );
        assert!(
            get_connector_trigger_keys("check import_cycles in docs graph", &[], "")
                .split(',')
                .any(|k| k == "graphify")
        );
        assert!(
            get_connector_trigger_keys("profile hot-path functions", &[], "")
                .split(',')
                .any(|k| k == "fast-anything")
        );
        assert!(
            !get_connector_trigger_keys("profile hot-path functions", &[], "")
                .split(',')
                .any(|k| k == "rust-anything")
        );
        assert!(
            get_connector_trigger_keys("rewrite entire app to Rust", &[], "")
                .split(',')
                .any(|k| k == "rust-anything")
        );
        let api_line = get_connector_trigger_line("Explain the API documentation.", &[], "");
        assert!(api_line.contains("Context7"), "{api_line}");
    }
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/mcp_triggers.rs"]
mod coverage_mcp_triggers;
