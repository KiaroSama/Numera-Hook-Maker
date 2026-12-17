//! PowerShell literal command tokenization and static AST-equivalent literal extraction
//! (`_invocationidentity.ps1` `Get-GuardedLiteralValue`). Never evaluates or expands variables.

const MAX_LITERAL_DEPTH: usize = 32;
const MAX_LITERAL_VALUES: usize = 4096;

#[derive(Debug, Clone)]
pub(crate) struct LiteralValue {
    pub known: bool,
    pub values: Vec<String>,
}

impl LiteralValue {
    pub(crate) fn unknown() -> Self {
        Self {
            known: false,
            values: Vec::new(),
        }
    }

    pub(crate) fn single(val: String) -> Self {
        Self {
            known: true,
            values: vec![val],
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct SpanToken {
    pub raw: String,
    pub start: usize,
    pub end: usize,
}

fn unescape_ps_double_quoted(inner: &str) -> Option<String> {
    let mut out = String::with_capacity(inner.len());
    let chars: Vec<char> = inner.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        if chars[i] == '`' {
            if i + 1 >= chars.len() {
                return None;
            }
            match chars[i + 1] {
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                '0' => out.push('\0'),
                'a' => out.push('\x07'),
                'b' => out.push('\x08'),
                'f' => out.push('\x0c'),
                'v' => out.push('\x0b'),
                other => out.push(other),
            }
            i += 2;
            continue;
        }
        if chars[i] == '$'
            && chars.get(i + 1).copied().is_some_and(|c| {
                c.is_ascii_alphabetic() || matches!(c, '_' | '{' | '(' | '?' | '$' | '@' | '*')
            })
        {
            return None;
        }
        out.push(chars[i]);
        i += 1;
    }
    Some(out)
}

pub(crate) fn parse_ps_commands(raw: &str) -> Option<Vec<Vec<SpanToken>>> {
    let bytes = raw.as_bytes();
    let mut commands: Vec<Vec<SpanToken>> = Vec::new();
    let mut current: Vec<SpanToken> = Vec::new();
    let mut i = 0usize;
    let mut paren_depth = 0usize;
    let mut brace_depth = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if b == b' ' || b == b'\t' {
            i += 1;
            continue;
        }
        if paren_depth == 0 && brace_depth == 0 {
            if b == b'\r' || b == b'\n' || b == b';' {
                if !current.is_empty() {
                    commands.push(current);
                    current = Vec::new();
                }
                i += 1;
                continue;
            }
            if (b == b'&' || b == b'|') && i + 1 < bytes.len() && bytes[i + 1] == b {
                if !current.is_empty() {
                    commands.push(current);
                    current = Vec::new();
                }
                i += 2;
                continue;
            }
            if b == b'|' || b == b'&' {
                if !current.is_empty() {
                    commands.push(current);
                    current = Vec::new();
                }
                i += 1;
                continue;
            }
        }

        let start = i;
        while i < bytes.len() {
            let cur = bytes[i];
            if paren_depth == 0
                && brace_depth == 0
                && matches!(cur, b' ' | b'\t' | b'\r' | b'\n' | b';' | b'|' | b'&')
            {
                break;
            }
            if cur == b',' && paren_depth == 0 && brace_depth == 0 {
                if i == start {
                    i += 1;
                }
                break;
            }
            if cur == b'\'' {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\'' {
                        if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                            i += 2;
                            continue;
                        }
                        break;
                    }
                    i += 1;
                }
                if i >= bytes.len() {
                    return None;
                }
                i += 1;
            } else if cur == b'"' {
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'`' {
                        if i + 1 >= bytes.len() {
                            return None;
                        }
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        break;
                    }
                    i += 1;
                }
                if i >= bytes.len() {
                    return None;
                }
                i += 1;
            } else if cur == b'`' {
                if i + 1 >= bytes.len() {
                    return None;
                }
                i += 2;
            } else if cur == b'(' {
                paren_depth += 1;
                i += 1;
            } else if cur == b')' {
                if paren_depth == 0 {
                    return None;
                }
                paren_depth -= 1;
                i += 1;
            } else if cur == b'{' {
                brace_depth += 1;
                i += 1;
            } else if cur == b'}' {
                if brace_depth == 0 {
                    return None;
                }
                brace_depth -= 1;
                i += 1;
            } else {
                i += 1;
            }
        }
        current.push(SpanToken {
            raw: raw[start..i].to_owned(),
            start,
            end: i,
        });
    }

    if paren_depth != 0 || brace_depth != 0 {
        return None;
    }
    if !current.is_empty() {
        commands.push(current);
    }
    Some(commands)
}

fn split_top_level_commas(expr: &str) -> Option<Vec<String>> {
    let bytes = expr.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'\'' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                    } else {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            if i >= bytes.len() {
                return None;
            }
            i += 1;
        } else if b == b'"' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'`' {
                    if i + 1 >= bytes.len() {
                        return None;
                    }
                    i += 2;
                } else if bytes[i] == b'"' {
                    break;
                } else {
                    i += 1;
                }
            }
            if i >= bytes.len() {
                return None;
            }
            i += 1;
        } else if b == b'(' {
            depth += 1;
            i += 1;
        } else if b == b')' {
            if depth == 0 {
                return None;
            }
            depth -= 1;
            i += 1;
        } else if b == b',' && depth == 0 {
            parts.push(expr[start..i].trim().to_owned());
            i += 1;
            start = i;
        } else {
            i += 1;
        }
    }
    parts.push(expr[start..].trim().to_owned());
    Some(parts)
}

pub(crate) fn parse_literal_expr(expr: &str, depth: usize) -> LiteralValue {
    if depth > MAX_LITERAL_DEPTH {
        return LiteralValue::unknown();
    }
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return LiteralValue::unknown();
    }
    if trimmed.starts_with("@(") && trimmed.ends_with(')') {
        let inner = trimmed[2..trimmed.len() - 1].trim();
        if inner.is_empty() {
            return LiteralValue {
                known: true,
                values: Vec::new(),
            };
        }
        return parse_array_items(inner, depth + 1, false);
    }
    if trimmed.starts_with('(') && trimmed.ends_with(')') {
        let inner = trimmed[1..trimmed.len() - 1].trim();
        return parse_literal_expr(inner, depth + 1);
    }
    if let Some(parts) = split_top_level_commas(trimmed)
        && parts.len() > 1
    {
        return parse_array_items(trimmed, depth + 1, true);
    }
    if trimmed.starts_with('\'') && trimmed.ends_with('\'') && trimmed.len() >= 2 {
        let inner = &trimmed[1..trimmed.len() - 1];
        return LiteralValue::single(inner.replace("''", "'"));
    }
    if trimmed.starts_with('"') && trimmed.ends_with('"') && trimmed.len() >= 2 {
        let inner = &trimmed[1..trimmed.len() - 1];
        return match unescape_ps_double_quoted(inner) {
            Some(s) => LiteralValue::single(s),
            None => LiteralValue::unknown(),
        };
    }
    if trimmed.starts_with('$') {
        return match trimmed.to_ascii_lowercase().as_str() {
            "$true" => LiteralValue::single("True".to_owned()),
            "$false" => LiteralValue::single("False".to_owned()),
            "$null" => LiteralValue::single(String::new()),
            _ => LiteralValue::unknown(),
        };
    }
    if trimmed.contains('$')
        || trimmed.contains('{')
        || trimmed.contains('}')
        || trimmed.contains('(')
        || trimmed.contains(')')
        || trimmed.contains('[')
        || trimmed.contains(']')
        || trimmed.contains('@')
    {
        return LiteralValue::unknown();
    }
    LiteralValue::single(trimmed.to_owned())
}

fn parse_array_items(inner: &str, depth: usize, require_single_each: bool) -> LiteralValue {
    let Some(parts) = split_top_level_commas(inner) else {
        return LiteralValue::unknown();
    };
    let mut values = Vec::new();
    for part in parts {
        if part.is_empty() {
            return LiteralValue::unknown();
        }
        let lit = parse_literal_expr(&part, depth);
        if !lit.known || (require_single_each && lit.values.len() != 1) {
            return LiteralValue::unknown();
        }
        values.extend(lit.values);
        if values.len() > MAX_LITERAL_VALUES {
            return LiteralValue::unknown();
        }
    }
    LiteralValue {
        known: true,
        values,
    }
}

pub(crate) fn merge_comma_tokens(tokens: &[SpanToken]) -> Vec<SpanToken> {
    let mut out: Vec<SpanToken> = Vec::new();
    let mut i = 0usize;
    while i < tokens.len() {
        let mut cur = tokens[i].clone();
        while i + 1 < tokens.len() && (cur.raw.ends_with(',') || tokens[i + 1].raw == ",") {
            if cur.raw.ends_with(',') {
                if tokens[i + 1].raw == "," {
                    cur.raw.push(',');
                    cur.end = tokens[i + 1].end;
                    i += 1;
                } else {
                    cur.raw.push(' ');
                    cur.raw.push_str(&tokens[i + 1].raw);
                    cur.end = tokens[i + 1].end;
                    i += 1;
                }
            } else {
                cur.raw.push(',');
                cur.end = tokens[i + 1].end;
                i += 1;
                if i + 1 < tokens.len() && tokens[i + 1].raw != "," {
                    cur.raw.push(' ');
                    cur.raw.push_str(&tokens[i + 1].raw);
                    cur.end = tokens[i + 1].end;
                    i += 1;
                }
            }
        }
        out.push(cur);
        i += 1;
    }
    out
}

pub(crate) fn strip_outer_quotes_single(s: &str) -> String {
    let lit = parse_literal_expr(s, 0);
    if lit.known && lit.values.len() == 1 {
        lit.values.into_iter().next().unwrap_or_default()
    } else {
        s.trim_matches(['"', '\'']).to_owned()
    }
}
