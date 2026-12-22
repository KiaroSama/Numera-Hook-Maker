//! Python dependency scope and classification helpers for `Dependency-Version-Check`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use regex::Regex;

const MAX_MANIFEST_BYTES: u64 = 512 * 1024;
const MAX_PYTHON_NAMES: usize = 2000;

/// Normalizes a Python package name according to PEP 503 (`Get-NormalizedPythonName`).
pub fn get_normalized_python_name(name: &str) -> String {
    let trimmed = name.trim().to_ascii_lowercase();
    if trimmed.is_empty() {
        return String::new();
    }
    Regex::new(r"[-_.]+")
        .map(|re| re.replace_all(&trimmed, "-").into_owned())
        .unwrap_or(trimmed)
}

/// Extracts a PEP 503 normalized requirement name from a single line (`Get-RequirementName`).
pub fn get_requirement_name(line: &str) -> String {
    let t = line.trim();
    if t.is_empty() || t.starts_with('#') || t.starts_with('-') {
        return String::new();
    }
    let body = t
        .split('#')
        .next()
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .split('@')
        .next()
        .unwrap_or("")
        .trim();
    let Some(caps) = Regex::new(r"^[A-Za-z0-9][A-Za-z0-9._-]*")
        .ok()
        .and_then(|re| re.find(body))
    else {
        return String::new();
    };
    get_normalized_python_name(caps.as_str())
}

pub(super) fn read_bounded_text(path: &Path) -> Option<String> {
    let meta = fs::metadata(path).ok()?;
    if meta.len() > MAX_MANIFEST_BYTES {
        return None;
    }
    fs::read_to_string(path).ok()
}

pub(super) fn get_declared_python_packages(root: &Path) -> (HashSet<String>, Vec<String>) {
    let mut names = HashSet::new();
    let mut unreadable = Vec::new();

    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let fname = entry.file_name().to_string_lossy().into_owned();
            if entry.file_type().is_ok_and(|t| t.is_file())
                && fname.starts_with("requirements")
                && fname.ends_with(".txt")
            {
                let Some(text) = read_bounded_text(&entry.path()) else {
                    unreadable.push(fname);
                    continue;
                };
                for line in text.lines() {
                    let n = get_requirement_name(line);
                    if !n.is_empty() && names.len() < MAX_PYTHON_NAMES {
                        names.insert(n);
                    }
                }
            }
        }
    }

    let pyproject = root.join("pyproject.toml");
    if pyproject.is_file() {
        if let Some(text) = read_bounded_text(&pyproject) {
            let table_re = Regex::new(r"^\[(project\.optional-dependencies|tool\.poetry\.dependencies|tool\.poetry\.group\.[^\]]+\.dependencies)\]").ok();
            let quoted_re = Regex::new(r#""([^"]+)"|'([^']+)'"#).ok();
            let poetry_key_re = Regex::new(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*=").ok();
            let mut in_table = false;
            let mut is_poetry = false;
            let mut saw_any = false;
            for raw in text.lines() {
                let line = raw.trim();
                if line.starts_with('[') {
                    in_table = table_re.as_ref().is_some_and(|re| re.is_match(line));
                    is_poetry = line.starts_with("[tool.poetry");
                    continue;
                }
                if line.starts_with("dependencies") && line.contains('=') {
                    in_table = true;
                    is_poetry = false;
                }
                if !in_table {
                    continue;
                }
                if let Some(ref qre) = quoted_re {
                    for caps in qre.captures_iter(line) {
                        let val = caps
                            .get(1)
                            .or_else(|| caps.get(2))
                            .map(|m| m.as_str())
                            .unwrap_or("");
                        let n = get_requirement_name(val);
                        if !n.is_empty() && names.len() < MAX_PYTHON_NAMES {
                            names.insert(n);
                            saw_any = true;
                        }
                    }
                }
                if is_poetry
                    && let Some(ref pre) = poetry_key_re
                    && let Some(caps) = pre.captures(line)
                {
                    let n = get_normalized_python_name(&caps[1]);
                    if !n.is_empty() && n != "python" && names.len() < MAX_PYTHON_NAMES {
                        names.insert(n);
                        saw_any = true;
                    }
                }
            }
            if !saw_any {
                unreadable.push("pyproject.toml".to_owned());
            }
        } else {
            unreadable.push("pyproject.toml".to_owned());
        }
    }

    for leaf in ["Pipfile", "setup.cfg"] {
        let path = root.join(leaf);
        if !path.is_file() {
            continue;
        }
        let Some(text) = read_bounded_text(&path) else {
            unreadable.push(leaf.to_owned());
            continue;
        };
        let key_re = {
            static RE: std::sync::LazyLock<Option<Regex>> = std::sync::LazyLock::new(|| {
                Regex::new(r#"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*=\s*["']"#).ok()
            });
            RE.as_ref()
        };
        let mut found = false;
        for raw in text.lines() {
            let line = raw.trim();
            let n = if let Some(caps) = key_re.and_then(|re| re.captures(line)) {
                get_normalized_python_name(&caps[1])
            } else if !line.is_empty()
                && !line.starts_with('[')
                && !line.starts_with('#')
                && !line.contains('=')
            {
                get_requirement_name(line)
            } else {
                String::new()
            };
            if !n.is_empty() && n != "python" && names.len() < MAX_PYTHON_NAMES {
                names.insert(n);
                found = true;
            }
        }
        if !found {
            unreadable.push(leaf.to_owned());
        }
    }

    (names, unreadable)
}

pub(super) fn find_project_python(
    root: &Path,
    config: &HashMap<String, String>,
) -> Option<PathBuf> {
    let mut bases = Vec::new();
    for leaf in [".venv", "venv", ".env"] {
        let p = root.join(leaf);
        if p.join("pyvenv.cfg").is_file() {
            bases.push(p);
        }
    }
    for base in bases {
        for rel in [
            "Scripts/python.exe",
            "Scripts/python.cmd",
            "Scripts/python.bat",
            "bin/python3",
            "bin/python",
        ] {
            let exe = base.join(rel);
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    if let Some(cfg_base) = config.get("PYTHON_EXECUTABLE").map(|s| s.trim())
        && !cfg_base.is_empty()
    {
        let p = PathBuf::from(cfg_base);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

#[cfg(test)]
pub(super) fn expand_python_closure(
    python: &Path,
    declared: &HashSet<String>,
) -> Option<HashSet<String>> {
    expand_python_closure_bounded(python, declared, 10)
}

pub(super) fn expand_python_closure_bounded(
    python: &Path,
    declared: &HashSet<String>,
    timeout: u64,
) -> Option<HashSet<String>> {
    if declared.is_empty() {
        return Some(HashSet::new());
    }
    let snippet = [
        "import json,sys,re",
        "try:",
        "    from importlib.metadata import requires",
        "except Exception:",
        "    print('[]'); sys.exit(0)",
        "def norm(n): return re.sub(r'[-_.]+','-',n.strip().lower())",
        "seen=set(); queue=[norm(x) for x in json.loads(sys.argv[1])]",
        "while queue:",
        "    name=queue.pop()",
        "    if name in seen: continue",
        "    seen.add(name)",
        &format!("    if len(seen)>{MAX_PYTHON_NAMES}: break"),
        "    try: reqs=requires(name) or []",
        "    except Exception: continue",
        "    for r in reqs:",
        "        m=re.match(r'[A-Za-z0-9][A-Za-z0-9._-]*', r.strip())",
        "        if m: queue.append(norm(m.group(0)))",
        "print(json.dumps(sorted(seen)))",
    ]
    .join("\n");
    let list: Vec<&str> = declared.iter().map(String::as_str).collect();
    let payload = serde_json::to_string(&list).ok()?;
    let (ok, _, out) = crate::ci_status_check::api::capture_command(
        Command::new(python).args(["-c", &snippet, &payload]),
        timeout,
        1_048_576,
    );
    if !ok {
        return None;
    }
    let parsed: Vec<String> = serde_json::from_str(&out).ok()?;
    let set = parsed
        .into_iter()
        .map(|s| get_normalized_python_name(&s))
        .filter(|s| !s.is_empty())
        .collect();
    Some(set)
}

pub(super) fn update_classification(current: &str, latest: &str) -> &'static str {
    let pre_re = Regex::new(r"(?i)(alpha|beta|rc|preview|canary|nightly|dev)").ok();
    if pre_re.is_some_and(|re| re.is_match(latest)) {
        return "prerelease";
    }
    let parse_ver = |v: &str| -> [u64; 3] {
        let trimmed = v.trim_start_matches(['v', 'V']);
        let core = trimmed.split(['-', '+']).next().unwrap_or("");
        let mut parts = [0u64; 3];
        for (i, seg) in core.split('.').take(3).enumerate() {
            parts[i] = seg.parse::<u64>().unwrap_or(0);
        }
        parts
    };
    let c = parse_ver(current);
    let l = parse_ver(latest);
    if l[0] > c[0] {
        "major"
    } else if l[1] > c[1] {
        "minor"
    } else if l[2] > c[2] {
        "patch"
    } else {
        "unknown"
    }
}

pub(super) struct CachedReport {
    pub fingerprint: String,
    pub checked_iso: String,
    pub report: String,
}

pub(super) const COMPLETE_EMPTY_REPORT: &str = "nhm:complete-empty-inventory:v2";

pub(super) fn read_cached_state(path: &Path) -> Option<CachedReport> {
    let txt = fs::read_to_string(path).ok()?;
    let mut lines = txt.splitn(3, '\n');
    let fingerprint = lines.next()?.trim();
    let checked_iso = lines.next()?.trim();
    let report = lines.next()?.trim();
    if fingerprint.is_empty() || checked_iso.is_empty() || report.is_empty() {
        return None;
    }
    Some(CachedReport {
        fingerprint: fingerprint.to_owned(),
        checked_iso: checked_iso.to_owned(),
        report: if report == COMPLETE_EMPTY_REPORT {
            String::new()
        } else {
            report.to_owned()
        },
    })
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/dependency_python.rs"]
mod coverage_tests;
