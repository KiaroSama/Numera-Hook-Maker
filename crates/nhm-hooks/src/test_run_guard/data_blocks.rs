//! Inline data-block stripping (`_datablocks.ps1`) and own-hook script filtering (`_ownscripts.ps1`).
//!
//! Only spans that are pure content (PowerShell here-strings and non-shell heredocs) are stripped
//! before command tokenization so prose mentioning test runners never triggers false positives.

use nhm_core::tokens::program_name;

/// Programs that execute their standard input (`_commandanalysis.ps1`).
pub(crate) const SHELL_PROGRAMS: &[&str] = &[
    "bash",
    "sh",
    "zsh",
    "dash",
    "ksh",
    "ash",
    "busybox",
    "pwsh",
    "powershell",
    "cmd",
];

/// Wrappers that pass a command along without turning stdin into shell code (`_commandanalysis.ps1`).
pub(crate) const TRANSPARENT_WRAPPERS: &[&str] = &[
    "sudo", "env", "doas", "nice", "time", "nohup", "stdbuf", "command", "exec",
];

/// Returns `true` when `path` identifies one of this tool's own hook scripts
/// (`.../hooks/<HookName>/<HookName>.ps1`), preventing condition scripts like
/// `Test-Plan-Check.ps1` or `Test-Completion-Check.ps1` from matching `Test-*.ps1` suite rules.
pub fn test_is_own_hook_script(path: &str) -> bool {
    if path.trim().is_empty() {
        return false;
    }
    let normalized = path.replace('/', "\\");
    let segments: Vec<&str> = normalized.split('\\').filter(|s| !s.is_empty()).collect();
    if segments.len() < 3 {
        return false;
    }
    let leaf = segments[segments.len() - 1];
    if leaf.len() < 4 || !leaf[leaf.len() - 4..].eq_ignore_ascii_case(".ps1") {
        return false;
    }
    let base_name = &leaf[..leaf.len() - 4];
    let parent = segments[segments.len() - 2];
    if !parent.eq_ignore_ascii_case(base_name) {
        return false;
    }
    segments[..segments.len() - 2]
        .iter()
        .any(|seg| seg.eq_ignore_ascii_case("hooks"))
}

/// Splits command text on `\r\n`, `\n`, or `\r` while preserving empty lines.
pub fn split_command_text_lines(text: &str) -> Vec<&str> {
    let bytes = text.as_bytes();
    let mut lines = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            lines.push(&text[start..i]);
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
            start = i;
        } else if bytes[i] == b'\n' {
            lines.push(&text[start..i]);
            i += 1;
            start = i;
        } else {
            i += 1;
        }
    }
    lines.push(&text[start..]);
    lines
}

/// Resolves the effective program reading stdin after skipping flags, `NAME=value` words, and transparent wrappers.
pub(crate) fn get_effective_receiving_program(tokens: &[String]) -> String {
    for token in tokens {
        let t = token.trim_matches('"').trim_matches('\'');
        if t.is_empty() || t.starts_with('-') || is_env_assignment_prefix(t) {
            continue;
        }
        let name = program_name(t);
        if TRANSPARENT_WRAPPERS.contains(&name.as_str()) {
            continue;
        }
        return name;
    }
    String::new()
}

pub(crate) fn is_env_assignment_prefix(token: &str) -> bool {
    let Some((lhs, _)) = token.split_once('=') else {
        return false;
    };
    let mut chars = lhs.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Returns whitespace-split tokens of the last command segment before a heredoc opener.
pub fn get_receiving_segment_tokens(text: &str) -> Vec<String> {
    if text.trim().is_empty() {
        return Vec::new();
    }
    let mut last_start = 0usize;
    let bytes = text.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if (bytes[i] == b'|' && i + 1 < bytes.len() && bytes[i + 1] == b'|')
            || (bytes[i] == b'&' && i + 1 < bytes.len() && bytes[i + 1] == b'&')
        {
            i += 2;
            last_start = i;
        } else if matches!(bytes[i], b';' | b'|' | b'&') {
            i += 1;
            last_start = i;
        } else {
            i += 1;
        }
    }
    text[last_start..]
        .split_whitespace()
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Returns `true` when the command segment feeds a shell interpreter.
pub(crate) fn test_segment_feeds_shell(text: &str) -> bool {
    let tokens = get_receiving_segment_tokens(text);
    if tokens.is_empty() {
        return false;
    }
    if SHELL_PROGRAMS.contains(&get_effective_receiving_program(&tokens).as_str()) {
        return true;
    }
    for token in &tokens {
        let t = token.trim_matches('"').trim_matches('\'');
        if t.is_empty() || t.starts_with('-') {
            continue;
        }
        if SHELL_PROGRAMS.contains(&program_name(t).as_str()) {
            return true;
        }
    }
    false
}

/// Removes PowerShell `@'...'@` and `@"..."@` here-string bodies while preserving line boundaries.
pub fn remove_power_shell_here_strings(text: &str) -> String {
    let lines = split_command_text_lines(text);
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut closer = String::new();

    for line in lines {
        if !closer.is_empty() {
            if let Some(rest) = line.strip_prefix(&closer) {
                out.push(rest.to_owned());
                closer.clear();
            } else {
                out.push(String::new());
            }
            continue;
        }

        let pos_single = line.find("@'");
        let pos_double = line.find("@\"");
        let (open_idx, quote_char) = match (pos_single, pos_double) {
            (Some(a), Some(b)) if a <= b => (a, '\''),
            (Some(_), Some(b)) => (b, '"'),
            (Some(a), None) => (a, '\''),
            (None, Some(b)) => (b, '"'),
            (None, None) => {
                out.push(line.to_owned());
                continue;
            }
        };

        if !line[open_idx + 2..].trim().is_empty() {
            out.push(line.to_owned());
            continue;
        }
        if open_idx > 0
            && let Some(prev) = line[..open_idx].chars().next_back()
            && (prev.is_ascii_alphanumeric() || matches!(prev, '_' | '.' | '-'))
        {
            out.push(line.to_owned());
            continue;
        }
        out.push(line[..open_idx].to_owned());
        closer = format!("{quote_char}@");
    }

    out.join("\n")
}

struct HeredocOpener {
    start: usize,
    end: usize,
    allow_indent: bool,
    delimiter: String,
}

fn find_heredoc_opener(line: &str) -> Option<HeredocOpener> {
    let bytes = line.as_bytes();
    let mut idx = 0usize;
    while idx + 1 < bytes.len() {
        if bytes[idx] == b'<' && bytes[idx + 1] == b'<' {
            let mut pos = idx + 2;
            let allow_indent = if pos < bytes.len() && bytes[pos] == b'-' {
                pos += 1;
                true
            } else {
                false
            };
            while pos < bytes.len() && matches!(bytes[pos], b' ' | b'\t') {
                pos += 1;
            }
            let quote = if pos < bytes.len() && matches!(bytes[pos], b'"' | b'\'') {
                let q = bytes[pos];
                pos += 1;
                Some(q)
            } else {
                None
            };
            let word_start = pos;
            if pos < bytes.len() && (bytes[pos].is_ascii_alphabetic() || bytes[pos] == b'_') {
                pos += 1;
                while pos < bytes.len()
                    && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_')
                {
                    pos += 1;
                }
                let word_end = pos;
                let quote_ok = match quote {
                    Some(q) => {
                        if pos < bytes.len() && bytes[pos] == q {
                            pos += 1;
                            true
                        } else {
                            false
                        }
                    }
                    None => true,
                };
                if quote_ok {
                    return Some(HeredocOpener {
                        start: idx,
                        end: pos,
                        allow_indent,
                        delimiter: line[word_start..word_end].to_owned(),
                    });
                }
            }
        }
        idx += 1;
    }
    None
}

/// Removes non-shell heredoc bodies while preserving shell-fed heredocs and line structure.
pub(crate) fn remove_heredoc_bodies(text: &str) -> String {
    let lines = split_command_text_lines(text);
    let mut out: Vec<String> = Vec::with_capacity(lines.len());
    let mut delimiter = String::new();
    let mut allow_indent = false;
    let mut keep_body = false;

    for line in lines {
        if !delimiter.is_empty() {
            let candidate = if allow_indent {
                line.trim_start_matches([' ', '\t'])
            } else {
                line
            };
            if candidate == delimiter {
                delimiter.clear();
                out.push(String::new());
                continue;
            }
            out.push(if keep_body {
                line.to_owned()
            } else {
                String::new()
            });
            continue;
        }

        let Some(opener) = find_heredoc_opener(line) else {
            out.push(line.to_owned());
            continue;
        };
        let before = &line[..opener.start];
        keep_body = test_segment_feeds_shell(before);
        delimiter = opener.delimiter;
        allow_indent = opener.allow_indent;
        if keep_body {
            out.push(line.to_owned());
        } else {
            out.push(format!("{before}{}", &line[opener.end..]));
        }
    }

    out.join("\n")
}

/// Strips inline data spans (PowerShell here-strings first, then non-shell heredoc bodies).
pub fn remove_inline_data_blocks(text: &str) -> String {
    if text.is_empty() || (!text.contains("<<") && !text.contains('@')) {
        return text.to_owned();
    }
    let without_here = remove_power_shell_here_strings(text);
    remove_heredoc_bodies(&without_here)
}
