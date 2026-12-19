use std::fs;
use std::path::Path;
use std::sync::LazyLock;

use nhm_core::manual_workflow::get_workflow_top_triggers;
use regex::{Regex, RegexBuilder};

use super::api::CiRuntimeCtx;

static RE_ON_LINE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"^["']?on["']?\s*:\s*(.*)$"#).ok());
static RE_PUSH_LINE: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r#"^\s*["']?push["']?\s*:\s*(.*)$"#).ok());
static RE_PUSH_KEY: LazyLock<Option<Regex>> = LazyLock::new(|| {
    Regex::new(r"^\s*(branches|branches-ignore|paths|paths-ignore|tags|tags-ignore)\s*:\s*(.*)$")
        .ok()
});
static RE_YAML_LIST_ITEM: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"^\s*-\s*(.+?)\s*$").ok());
static RE_YAML_COMMENT: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"\s+#.*$").ok());
static RE_BAD_GLOB: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"[?+\[\]]").ok());

fn glob_to_regex(glob: &str) -> String {
    let chars: Vec<char> = glob.chars().collect();
    let mut sb = String::from("^");
    let mut i = 0usize;
    while i < chars.len() {
        let c = chars[i];
        if c == '*' && i + 1 < chars.len() && chars[i + 1] == '*' {
            if i + 2 < chars.len() && chars[i + 2] == '/' {
                sb.push_str("(?:.*/)?");
                i += 3;
                continue;
            }
            sb.push_str(".*");
            i += 2;
            continue;
        }
        if c == '*' {
            sb.push_str("[^/]*");
        } else {
            let mut buf = [0u8; 4];
            sb.push_str(&regex::escape(c.encode_utf8(&mut buf)));
        }
        i += 1;
    }
    sb.push('$');
    sb
}

fn filter_match(value: &str, patterns: &[String]) -> bool {
    let mut matched = false;
    for p in patterns {
        let (neg, glob) = match p.strip_prefix('!') {
            Some(r) => (true, r),
            None => (false, p.as_str()),
        };
        if RegexBuilder::new(&glob_to_regex(glob))
            .case_insensitive(true)
            .build()
            .is_ok_and(|re| re.is_match(value))
        {
            matched = !neg;
        }
    }
    matched
}

fn strip_comment(s: &str) -> String {
    RE_YAML_COMMENT
        .as_ref()
        .map(|re| re.replace(s, "").trim().to_owned())
        .unwrap_or_else(|| s.trim().to_owned())
}

pub fn test_no_workflow_for_changed_paths(
    ctx: &mut CiRuntimeCtx,
    project_root: &str,
    branch: &str,
    upstream: &str,
    sha: &str,
) -> bool {
    if upstream.trim().is_empty() {
        return false;
    }
    let reflog = format!("{upstream}@{{1}}");
    let (bok, bcode, blines) =
        ctx.run_git(project_root, &["rev-parse", "--verify", "--quiet", &reflog]);
    if !bok || bcode != 0 || blines.len() != 1 {
        return false;
    }
    let (dok, dcode, changed) = ctx.run_git(
        project_root,
        &[
            "-c",
            "core.quotePath=false",
            "diff",
            "--name-only",
            "--no-renames",
            blines[0].trim(),
            sha,
        ],
    );
    if !dok || dcode != 0 || changed.is_empty() || changed.len() > 1000 {
        return false;
    }
    let wf_dir = Path::new(project_root).join(".github").join("workflows");
    let Ok(rd) = fs::read_dir(&wf_dir) else {
        return false;
    };
    let files: Vec<_> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            p.is_file()
                && p.extension().and_then(|e| e.to_str()).is_some_and(|e| {
                    e.eq_ignore_ascii_case("yml") || e.eq_ignore_ascii_case("yaml")
                })
        })
        .collect();
    if files.is_empty() || files.len() > 50 {
        return false;
    }
    let mut has_push = false;
    for file in files {
        let Ok(meta) = fs::metadata(&file) else {
            return false;
        };
        if meta.len() > 262_144 {
            return false;
        }
        let Ok(text) = fs::read_to_string(&file) else {
            return false;
        };
        let triggers = get_workflow_top_triggers(&text);
        if triggers.is_empty()
            || triggers
                .iter()
                .any(|t| !matches!(t.as_str(), "push" | "workflow_dispatch" | "workflow_call"))
        {
            return false;
        }
        if !triggers.iter().any(|t| t == "push") {
            continue;
        }
        has_push = true;
        let Some(pf) = parse_push_filter(&text) else {
            return false;
        };
        let (branches, branches_ign, paths, paths_ign) =
            (pf.branches, pf.branches_ignore, pf.paths, pf.paths_ignore);
        if branches
            .iter()
            .chain(branches_ign.iter())
            .chain(paths.iter())
            .chain(paths_ign.iter())
            .any(|p| RE_BAD_GLOB.as_ref().is_some_and(|re| re.is_match(p)))
        {
            return false;
        }
        if (!branches.is_empty() && !filter_match(branch, &branches))
            || (!branches_ign.is_empty() && filter_match(branch, &branches_ign))
            || (paths.is_empty() && paths_ign.is_empty())
        {
            return false;
        }
        for ch in &changed {
            if (!paths.is_empty() && filter_match(ch, &paths))
                || (!paths_ign.is_empty() && !filter_match(ch, &paths_ign))
            {
                return false;
            }
        }
    }
    has_push
}

struct PushFilter {
    branches: Vec<String>,
    branches_ignore: Vec<String>,
    paths: Vec<String>,
    paths_ignore: Vec<String>,
}

fn parse_push_filter(text: &str) -> Option<PushFilter> {
    let lines: Vec<&str> = text.lines().map(|l| l.trim_end_matches('\r')).collect();
    for (i, line) in lines.iter().enumerate() {
        let Some(caps) = RE_ON_LINE.as_ref().and_then(|re| re.captures(line)) else {
            continue;
        };
        let rest = strip_comment(&caps[1]);
        if !rest.is_empty() {
            if rest.starts_with('{') {
                return None;
            }
            let has_push = rest
                .trim_matches(|c| c == '[' || c == ']')
                .split(',')
                .map(|s| s.trim().trim_matches(|c| c == '"' || c == '\''))
                .any(|n| n == "push");
            return if has_push {
                Some(PushFilter {
                    branches: Vec::new(),
                    branches_ignore: Vec::new(),
                    paths: Vec::new(),
                    paths_ignore: Vec::new(),
                })
            } else {
                None
            };
        }
        let mut push_indent: isize = -1;
        let mut found = false;
        let (mut branches, mut branches_ign, mut paths, mut paths_ign) =
            (Vec::new(), Vec::new(), Vec::new(), Vec::new());
        let mut key = String::new();
        for l in &lines[i + 1..] {
            if l.trim().is_empty() || l.trim().starts_with('#') {
                continue;
            }
            let indent = (l.len() - l.trim_start_matches(' ').len()) as isize;
            if indent == 0 {
                break;
            }
            if push_indent < 0 {
                if let Some(pcaps) = RE_PUSH_LINE.as_ref().and_then(|re| re.captures(l)) {
                    push_indent = indent;
                    found = true;
                    if !matches!(strip_comment(&pcaps[1]).as_str(), "" | "{}" | "null" | "~") {
                        return None;
                    }
                }
                continue;
            }
            if indent <= push_indent {
                break;
            }
            if let Some(kcaps) = RE_PUSH_KEY.as_ref().and_then(|re| re.captures(l)) {
                key = kcaps[1].to_owned();
                let v = strip_comment(&kcaps[2]);
                if !v.is_empty() {
                    if !(v.starts_with('[') && v.ends_with(']')) {
                        return None;
                    }
                    let items: Vec<String> = v[1..v.len() - 1]
                        .split(',')
                        .map(|s| s.trim().trim_matches(|c| c == '"' || c == '\'').to_owned())
                        .filter(|s| !s.is_empty())
                        .collect();
                    match key.as_str() {
                        "branches" => branches.extend(items),
                        "branches-ignore" => branches_ign.extend(items),
                        "paths" => paths.extend(items),
                        "paths-ignore" => paths_ign.extend(items),
                        _ => return None,
                    }
                    key.clear();
                }
                continue;
            }
            if !key.is_empty()
                && let Some(icaps) = RE_YAML_LIST_ITEM.as_ref().and_then(|re| re.captures(l))
            {
                let item = strip_comment(&icaps[1])
                    .trim_matches(|c| c == '"' || c == '\'')
                    .to_owned();
                match key.as_str() {
                    "branches" => branches.push(item),
                    "branches-ignore" => branches_ign.push(item),
                    "paths" => paths.push(item),
                    "paths-ignore" => paths_ign.push(item),
                    _ => return None,
                }
                continue;
            }
            return None;
        }
        return if found {
            Some(PushFilter {
                branches,
                branches_ignore: branches_ign,
                paths,
                paths_ignore: paths_ign,
            })
        } else {
            None
        };
    }
    None
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/ci_paths_filter.rs"]
mod coverage_ci_paths_filter;
