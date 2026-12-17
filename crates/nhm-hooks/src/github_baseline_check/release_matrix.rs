//! Release matrix & CI workflow hygiene helpers for `Github-Baseline-Check`.

use std::fs;
use std::path::Path;

use nhm_core::hash::short_hash;
use regex::Regex;

pub(super) const SOURCE_EXTENSIONS: &[&str] = &[
    ".ps1", ".psm1", ".py", ".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".cs", ".java", ".go",
    ".rb", ".php", ".rs", ".c", ".cpp", ".h", ".kt", ".swift",
];

pub(super) fn get_release_matrix_note(root: &str, state_dir: Option<&Path>) -> String {
    let wf_dir = Path::new(root).join(".github").join("workflows");
    if !wf_dir.is_dir() {
        return String::new();
    }
    let Ok(re_mac) = Regex::new(
        r"(?i)\b(macos-[0-9a-z.-]+|apple-darwin|osx-(x64|arm64)|darwin[-/](amd64|arm64))\b",
    ) else {
        return String::new();
    };
    let Ok(re_bit32) = Regex::new(
        r#"(?i)\b(i[3-6]86|win-x86|armv7|armhf|arm-unknown|GOARCH[:=]\s*["']?386|\b386\b)"#,
    ) else {
        return String::new();
    };
    let Ok(re_win_arm) =
        Regex::new(r"(?i)(aarch64-pc-windows|win-arm64|windows-11-arm|windows[^\n]{0,40}arm64)")
    else {
        return String::new();
    };
    let Ok(re_lin_arm) = Regex::new(
        r"(?i)(aarch64-unknown-linux|linux-arm64|ubuntu-[0-9.]+-arm|ubuntu-24\.04-arm|linux/arm64)",
    ) else {
        return String::new();
    };
    let Ok(re_win_x64) = Regex::new(r"(?i)(windows-|pc-windows|win-x64)") else {
        return String::new();
    };
    let Ok(re_lin_x64) = Regex::new(r"(?i)(ubuntu-|unknown-linux|linux-x64|linux/amd64)") else {
        return String::new();
    };
    let Ok(re_sign) = Regex::new(
        r"(?i)(SHA256SUMS|\.sig\b|attest-build-provenance|gh release upload|action-gh-release)",
    ) else {
        return String::new();
    };
    let Ok(re_rel_hdr) = Regex::new(r#"(?im)^name:\s*["']?[^\n]*release"#) else {
        return String::new();
    };
    let Ok(re_tag_push) = Regex::new(r"(?ms)^\s*push:\s*$.{0,200}?^\s*tags:") else {
        return String::new();
    };

    let mut issues = Vec::new();
    for wf in super::collect_workflow_files(&wf_dir).into_iter().take(40) {
        let Ok(text) = fs::read_to_string(&wf) else {
            continue;
        };
        let name = wf.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let is_rel = name.to_ascii_lowercase().contains("release")
            || re_rel_hdr.is_match(&text)
            || re_tag_push.is_match(&text);
        if !is_rel {
            continue;
        }
        let mut found = Vec::new();
        if let Some(m) = re_bit32.find(&text).or_else(|| find_bare_x86_token(&text)) {
            found.push(format!("32-bit {}", m.as_str()));
        }
        if let Some(m) = re_mac.find(&text) {
            found.push(format!("macOS {}", m.as_str()));
        }
        if re_win_x64.is_match(&text) && !re_win_arm.is_match(&text) {
            found.push("no Windows arm64".to_owned());
        }
        if re_lin_x64.is_match(&text) && !re_lin_arm.is_match(&text) {
            found.push("no Linux arm64".to_owned());
        }
        if !re_sign.is_match(&text) {
            found.push("no signed asset upload (SHA256SUMS/.sig/attestation)".to_owned());
        }
        if !found.is_empty() {
            issues.push(format!("- {name}: {}", found.join("; ")));
        }
    }
    if issues.is_empty() {
        return String::new();
    }
    let note = format!(
        "RELEASE MATRIX: Windows+Linux x64/arm64; no 32-bit/macOS unless asked (global-architecture-rules.md Release build matrix). Every published GitHub Release for a compiled project attaches ready-to-download signed binaries/archives for every matrix target plus SHA256SUMS, .sig, and attestations so users never build from source.\n{}",
        issues.join("\n")
    );
    let fp = short_hash(&note);
    if let Some(sd) = state_dir {
        let p = sd.join(format!(
            "GithubBaselineCheck-matrix-{}.txt",
            short_hash(&root.to_lowercase())
        ));
        if fs::read_to_string(&p).is_ok_and(|s| s.trim() == fp) {
            return String::new();
        }
        let _ = fs::create_dir_all(sd);
        let _ = fs::write(&p, &fp);
    }
    note
}

pub(super) fn has_validation_command(text: &str) -> bool {
    let Ok(re_step) = Regex::new(r"^(\s*)-?\s*(run|uses)\s*:\s*(.*)$") else {
        return false;
    };
    let Ok(re_kw) = Regex::new(r"(?i)\b(test|lint|typecheck|type-check|build|verify|check)\b")
    else {
        return false;
    };
    let Ok(re_block) = Regex::new(r"^[|>][+-]?\d*\s*$") else {
        return false;
    };
    let lines: Vec<&str> = text.lines().collect();
    for (i, line) in lines.iter().enumerate() {
        let Some(cap) = re_step.captures(line) else {
            continue;
        };
        let indent = cap.get(1).map(|m| m.as_str().len()).unwrap_or(0);
        let rest = cap.get(3).map(|m| m.as_str().trim_end()).unwrap_or("");
        let rest_trimmed = rest.trim_start();
        let is_block = rest_trimmed.is_empty() || re_block.is_match(rest_trimmed);
        if !is_block && !rest_trimmed.starts_with('#') && re_kw.is_match(rest) {
            return true;
        }
        if is_block {
            for next in lines.iter().skip(i + 1).take(39) {
                if next.trim().is_empty() {
                    continue;
                }
                let next_indent = next.len() - next.trim_start_matches(' ').len();
                if next_indent <= indent {
                    break;
                }
                if next.trim_start().starts_with('#') {
                    continue;
                }
                if re_kw.is_match(next) {
                    return true;
                }
            }
        }
    }
    false
}

fn find_bare_x86_token(text: &str) -> Option<regex::Match<'_>> {
    let re = Regex::new(r"(?i)\bx86(?:[_-]64)?").ok()?;
    re.find_iter(text).find(|m| m.as_str().len() == 3)
}
