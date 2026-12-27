//! V107 outside-project (`tmp`/`Program`/unquoted spaces), V108 APK unpack/repack,
//! and V115 protected shared reusable cache / NTFS junction wipe guards.

use super::families::PolicyWarning;
use super::physical_path::resolve_physical_path;

const PROTECTED_SHARED_CACHES: &[&str] = &[
    "h:/programming languages/rust/cargo/registry",
    "h:/programming languages/rust/cargo/git",
    "h:/programming languages/rust/sccache",
    "h:/programming languages/python/uv/cache",
    "h:/programming languages/python/pip/cache",
    "h:/programming languages/nodejs/pnpm/store",
    "h:/programming languages/nodejs/npm/cache",
    "h:/ai tools/ms-playwright",
];

const PROTECTED_JUNCTIONS: &[&str] = &["c:/users/mobin/.fast-anything"];

const FAST_ANYTHING_PROFILE_PREFIX: &str = "fast-anything-rust-profile";

fn is_win_abs(p: &str) -> bool {
    let b = p.as_bytes();
    b.len() >= 2
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && (b.len() == 2 || b[2] == b'\\' || b[2] == b'/')
}

fn is_posix_abs(p: &str) -> bool {
    p.starts_with('/') && !p.starts_with("//")
}

fn is_short_win_switch(tok: &str) -> bool {
    tok.starts_with('/')
        && tok.len() <= 3
        && !tok[1..].contains('/')
        && !tok.eq_ignore_ascii_case("/tmp")
}

fn canonical_lex_cross_platform(raw: &str) -> (String, bool) {
    let s = raw.trim().trim_matches(['"', '\'']).replace('\\', "/");
    let win = is_win_abs(&s);
    let (prefix, rest) = if win {
        let drive = s[..2].to_ascii_lowercase();
        let after = s[2..].trim_start_matches('/');
        (format!("{drive}/"), after)
    } else if s.starts_with('/') {
        ("/".to_owned(), s.trim_start_matches('/'))
    } else {
        (String::new(), s.as_str())
    };
    let mut parts: Vec<&str> = Vec::new();
    for seg in rest.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                let _ = parts.pop();
            }
            other => parts.push(other),
        }
    }
    let joined = format!("{prefix}{}", parts.join("/"));
    (
        if win {
            joined.to_ascii_lowercase()
        } else {
            joined
        },
        win,
    )
}

fn is_outside_project(target: &str, project_root: &str) -> Option<(String, bool)> {
    let t = target.trim().trim_matches(['"', '\'']);
    if t.is_empty()
        || project_root.trim().is_empty()
        || t.starts_with('$')
        || t.starts_with('%')
        || t.contains("://")
    {
        return None;
    }
    let t_norm_raw = t.replace('\\', "/");
    let root_norm_raw = project_root
        .trim()
        .trim_matches(['"', '\''])
        .replace('\\', "/");
    let (root_lex, root_win) = canonical_lex_cross_platform(&root_norm_raw);
    let target_is_abs = is_win_abs(&t_norm_raw) || is_posix_abs(&t_norm_raw);
    let combined = if target_is_abs {
        t_norm_raw
    } else if !t.contains("..") {
        return None;
    } else {
        format!("{}/{}", root_norm_raw.trim_end_matches('/'), t_norm_raw)
    };
    let (tgt_lex, tgt_win) = canonical_lex_cross_platform(&combined);
    let root_cmp = if tgt_win || root_win {
        root_lex.to_ascii_lowercase()
    } else {
        root_lex
    };
    let tgt_cmp = if tgt_win || root_win {
        tgt_lex.to_ascii_lowercase()
    } else {
        tgt_lex.clone()
    };
    let root_trim = root_cmp.trim_end_matches('/');
    let inside = tgt_cmp == root_trim
        || tgt_cmp
            .strip_prefix(root_trim)
            .is_some_and(|rest| rest.starts_with('/'));
    if inside {
        return None;
    }
    let is_tmp_or_prog = {
        let lower = tgt_cmp.as_str();
        let bytes = lower.as_bytes();
        let after_drive = if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'
        {
            &lower[2..]
        } else {
            lower
        };
        matches!(after_drive, "/tmp" | "/var/tmp" | "/program")
            || after_drive.starts_with("/tmp/")
            || after_drive.starts_with("/var/tmp/")
            || after_drive.starts_with("/program/")
    };
    Some((tgt_lex, is_tmp_or_prog))
}

fn is_ignored_redirect(tok: &str) -> bool {
    let lower = tok.trim().trim_matches(['"', '\'']).to_ascii_lowercase();
    lower.is_empty()
        || matches!(lower.as_str(), "/dev/null" | "nul" | "$null")
        || lower.starts_with('&')
}

fn flag_values(args: &[String], flags: &[&str]) -> Vec<String> {
    let mut vals = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let tok = &args[i];
        let lower = tok.to_ascii_lowercase();
        let mut matched = false;
        for f in flags {
            let fl = f.to_ascii_lowercase();
            if lower == fl && i + 1 < args.len() {
                vals.push(args[i + 1].clone());
                i += 2;
                matched = true;
                break;
            }
            if let Some(rest) = lower.strip_prefix(&format!("{fl}=")) {
                vals.push(tok[tok.len() - rest.len()..].to_owned());
                i += 1;
                matched = true;
                break;
            }
        }
        if !matched {
            i += 1;
        }
    }
    vals
}

fn positional_targets(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < args.len() {
        let tok = &args[i];
        if matches!(
            tok.as_str(),
            ">" | ">>" | "1>" | "2>" | "1>>" | "2>>" | "&>"
        ) {
            i += 2;
            continue;
        }
        if tok.starts_with('-') || is_short_win_switch(tok) {
            if matches!(
                tok.to_ascii_lowercase().as_str(),
                "-itemtype" | "-type" | "-encoding" | "-value" | "-mode" | "-m"
            ) {
                i += 2;
                continue;
            }
            i += 1;
            continue;
        }
        out.push(tok.clone());
        i += 1;
    }
    out
}

/// Evaluates V107 outside-project create/write and V108 APK unpack/repack guards.
pub(super) fn collect_outside_and_apk_warnings(
    clean: &[&String],
    prog: &str,
    sub: &str,
    rest: &[String],
    project_root: &str,
    out: &mut Vec<PolicyWarning>,
) {
    let all_args: Vec<String> = clean.iter().skip(1).map(|s| (*s).clone()).collect();
    let mut write_targets: Vec<String> = Vec::new();

    // 1. Output redirects (`> path`, `>> path`, `>path`, `2>path`).
    let mut i = 0usize;
    while i < clean.len() {
        let tok = clean[i].as_str();
        if matches!(tok, ">" | ">>" | "1>" | "2>" | "1>>" | "2>>" | "&>") && i + 1 < clean.len() {
            let tgt = clean[i + 1].as_str();
            if !is_ignored_redirect(tgt) {
                write_targets.push(tgt.to_owned());
            }
            i += 2;
            continue;
        }
        for op in [">>", "1>>", "2>>", "1>", "2>", "&>", ">"] {
            if let Some(after) = tok.strip_prefix(op)
                && !after.is_empty()
                && !is_ignored_redirect(after)
            {
                write_targets.push(after.to_owned());
                break;
            }
        }
        i += 1;
    }

    // 2. Unquoted Windows `Program Files` path split into `X:\Program` + `Files\...`.
    let mut split_program_files = false;
    for pair in clean.windows(2) {
        let a = pair[0].replace('\\', "/").to_ascii_lowercase();
        let b = pair[1].replace('\\', "/").to_ascii_lowercase();
        if is_win_abs(&a)
            && a.ends_with(":/program")
            && (b == "files" || b.starts_with("files/") || b.starts_with("files (x86)"))
        {
            split_program_files = true;
            break;
        }
    }

    // 3. Directory/file creation, copy/move, and V109 active project folder rename/move block.
    let create_cmd = matches!(
        prog,
        "mkdir"
            | "md"
            | "new-item"
            | "ni"
            | "touch"
            | "out-file"
            | "set-content"
            | "sc"
            | "add-content"
            | "ac"
            | "tee"
            | "tee-object"
    );
    let copy_mv_cmd = matches!(
        prog,
        "cp" | "copy" | "copy-item" | "cpi" | "mv" | "move" | "move-item" | "mi"
    );
    let rename_mv_cmd = matches!(
        prog,
        "mv" | "move" | "move-item" | "mi" | "ren" | "rename" | "rename-item" | "rni"
    );
    let mut rename_sources: Vec<String> = Vec::new();
    if rename_mv_cmd {
        let src_flags = flag_values(&all_args, &["-Path", "-LiteralPath"]);
        if !src_flags.is_empty() {
            rename_sources.extend(src_flags);
        } else {
            let pos = positional_targets(&all_args);
            if let Some(first) = pos.first() {
                rename_sources.push(first.clone());
            }
        }
    } else if matches!(prog, "python" | "python3" | "py") && {
        let joined = all_args.join(" ");
        joined.contains("os.rename(")
            || joined.contains(".rename(")
            || joined.contains("shutil.move(")
    } {
        for tok in &all_args {
            let cleaned = tok.trim_matches(['"', '\'', '(', ')', ',', ';']);
            if !cleaned.is_empty()
                && (cleaned.contains('/') || cleaned.contains('\\') || cleaned == ".")
            {
                rename_sources.push(cleaned.to_owned());
                break;
            }
        }
    }
    let root_norm_raw = project_root
        .trim()
        .trim_matches(['"', '\''])
        .replace('\\', "/");
    let (root_canon, _) = canonical_lex_cross_platform(&root_norm_raw);
    let root_norm = root_canon.trim_end_matches('/');
    for src in &rename_sources {
        let s_raw = src.trim().trim_matches(['"', '\'']).replace('\\', "/");
        if s_raw.is_empty() || root_norm.is_empty() {
            continue;
        }
        let combined = if is_win_abs(&s_raw) || is_posix_abs(&s_raw) {
            s_raw
        } else {
            format!("{root_norm}/{s_raw}")
        };
        let (src_canon, _) = canonical_lex_cross_platform(&combined);
        let src_norm = src_canon.trim_end_matches('/');
        if !src_norm.is_empty()
            && (src_norm.eq_ignore_ascii_case(root_norm)
                || (root_norm.len() > src_norm.len()
                    && root_norm
                        .to_ascii_lowercase()
                        .starts_with(&format!("{}/", src_norm.to_ascii_lowercase()))))
        {
            out.push(PolicyWarning {
                key: "project-folder-rename".to_owned(),
                message: "Blocked: never rename or move the active project folder without explicit user permission.".to_owned(),
            });
            break;
        }
    }
    if create_cmd {
        write_targets.extend(flag_values(
            &all_args,
            &["-Path", "-LiteralPath", "-FilePath", "-Destination"],
        ));
        write_targets.extend(positional_targets(&all_args));
    } else if copy_mv_cmd {
        let dest_flags = flag_values(&all_args, &["-Destination", "-t", "--target-directory"]);
        if !dest_flags.is_empty() {
            write_targets.extend(dest_flags);
        } else {
            let pos = positional_targets(&all_args);
            if pos.len() >= 2 {
                write_targets.push(pos[pos.len() - 1].clone());
            }
        }
    }

    if split_program_files && (create_cmd || copy_mv_cmd || !write_targets.is_empty()) {
        out.push(PolicyWarning {
            key: "outside-project-unquoted-program".to_owned(),
            message: "OUTSIDE-PROJECT: unquoted Windows path splits `Program Files` into `Program/`. Quote paths with spaces and stay inside project_root unless explicitly approved.".to_owned(),
        });
    } else {
        for tgt in &write_targets {
            if let Some((resolved, is_tmp_or_prog)) = is_outside_project(tgt, project_root) {
                let kind = if is_tmp_or_prog {
                    "tmp/Program directory"
                } else {
                    "outside-project path"
                };
                out.push(PolicyWarning {
                    key: "outside-project-write".to_owned(),
                    message: format!(
                        "OUTSIDE-PROJECT: command creates/writes {kind} `{resolved}` outside `{project_root}`. Ask user permission first; never create tmp/Program/outside-project dirs."
                    ),
                });
                break;
            }
        }
    }

    // 4. V108 APK/AAB unpack/repack outside-project guard.
    let has_apk_archive = all_args.iter().any(|a| {
        let l = a.trim_matches(['"', '\'']).to_ascii_lowercase();
        l.ends_with(".apk") || l.ends_with(".aab")
    });
    let mut apk_outputs: Vec<String> = Vec::new();
    if prog == "apktool" && matches!(sub, "d" | "decode") {
        apk_outputs.extend(flag_values(rest, &["-o", "--output"]));
    } else if matches!(prog, "jadx" | "jadx-cli") {
        apk_outputs.extend(flag_values(&all_args, &["-d", "--output-dir"]));
    } else if prog == "unzip" && has_apk_archive {
        apk_outputs.extend(flag_values(&all_args, &["-d"]));
    } else if matches!(prog, "7z" | "7za" | "7zz") && sub == "x" && has_apk_archive {
        for a in rest {
            if let Some(dir) = a.strip_prefix("-o").or_else(|| a.strip_prefix("-O"))
                && !dir.is_empty()
            {
                apk_outputs.push(dir.to_owned());
            }
        }
    } else if (matches!(prog, "python" | "python3" | "py")
        && all_args
            .iter()
            .any(|a| a.to_ascii_lowercase().ends_with("repack.py")))
        || prog == "repack.py"
    {
        apk_outputs.extend(flag_values(&all_args, &["-o", "--output"]));
    }
    for tgt in apk_outputs {
        if let Some((resolved, _)) = is_outside_project(&tgt, project_root) {
            out.push(PolicyWarning {
                key: "apk-unpack-outside-project".to_owned(),
                message: format!(
                    "APK OUTSIDE-PROJECT: unpacking/repacking into `{resolved}` escapes `{project_root}`. Keep APK artifacts inside an ignored project subfolder (never tmp/Program/outside-project). global-apk-reverse-rules.md FULL."
                ),
            });
            break;
        }
    }

    // 5. V108 APK reverse workflow advisories (`META-INF/`, raw `apktool b`, `adb install`).
    let strips_meta_inf = (matches!(
        prog,
        "rm" | "del" | "erase" | "rd" | "rmdir" | "remove-item" | "ri"
    ) || (prog == "zip" && all_args.iter().any(|a| a == "-d")))
        && all_args.iter().any(|a| {
            let l = a
                .trim_matches(['"', '\''])
                .replace('\\', "/")
                .to_ascii_lowercase();
            let trimmed = l.trim_end_matches('/');
            trimmed == "meta-inf"
                || trimmed.ends_with("/meta-inf")
                || trimmed.ends_with("meta-inf/*")
        });
    if strips_meta_inf {
        out.push(PolicyWarning {
            key: "apk-meta-inf-strip".to_owned(),
            message: "APK REVERSE WORKFLOW: avoid stripping all of META-INF/ (remove signature files only; preserve non-signature metadata). Follow apk-reverse R1-R4/G1-G4 sign+zipalign+verify. global-apk-reverse-rules.md FULL.".to_owned(),
        });
    }
    if prog == "apktool" && matches!(sub, "b" | "build") {
        out.push(PolicyWarning {
            key: "apk-raw-build".to_owned(),
            message: "APK REVERSE WORKFLOW: raw `apktool b` needs apk-reverse R1-R4/G1-G4 workflow (zipalign + apksigner sign + verify + SHA-256 original intact). global-apk-reverse-rules.md FULL.".to_owned(),
        });
    }
    if prog == "adb" && matches!(sub, "install" | "install-multiple") {
        out.push(PolicyWarning {
            key: "apk-adb-install".to_owned(),
            message: "APK REVERSE WORKFLOW: `adb install` requires explicit user consent and apk-reverse R1-R4/G1-G4 sign+zipalign+verify checks first. global-apk-reverse-rules.md FULL.".to_owned(),
        });
    }

    // 5. V112 protected shared reusable caches and C: -> G: NTFS junctions wipe guard.
    collect_protected_cache_wipe_warnings(prog, &all_args, out);
}

fn expand_known_env_prefixes(raw: &str) -> Vec<String> {
    let s = raw.trim().trim_matches(['"', '\'']).replace('\\', "/");
    let lower = s.to_ascii_lowercase();
    let mut out = vec![s.clone()];
    for token in [
        "$env:temp",
        "%temp%",
        "${temp}",
        "$temp",
        "$env:tmp",
        "%tmp%",
        "${tmp}",
        "$tmp",
    ] {
        if let Some(rest) = lower.strip_prefix(token)
            && (rest.is_empty() || rest.starts_with('/'))
        {
            out.push(format!("temp{rest}"));
            if let Ok(val) = std::env::var("TEMP").or_else(|_| std::env::var("TMP"))
                && !val.trim().is_empty()
            {
                let base = val.trim().replace('\\', "/");
                out.push(format!("{}{rest}", base.trim_end_matches('/')));
            }
            break;
        }
    }
    for token in ["$env:userprofile", "%userprofile%", "${userprofile}"] {
        if let Some(rest) = lower.strip_prefix(token)
            && (rest.is_empty() || rest.starts_with('/'))
            && let Ok(val) = std::env::var("USERPROFILE")
            && !val.trim().is_empty()
        {
            let base = val.trim().replace('\\', "/");
            out.push(format!("{}{rest}", base.trim_end_matches('/')));
            break;
        }
    }
    out
}

fn path_matches_protected(norm_lower: &str) -> bool {
    let trimmed = norm_lower.trim_end_matches('/');
    let trimmed = trimmed.strip_suffix("/*").unwrap_or(trimmed);
    if PROTECTED_SHARED_CACHES.iter().any(|p| {
        trimmed == *p
            || trimmed
                .strip_prefix(*p)
                .is_some_and(|rest| rest.starts_with('/'))
    }) {
        return true;
    }
    if PROTECTED_JUNCTIONS.iter().any(|j| {
        trimmed == *j
            || trimmed
                .strip_prefix(*j)
                .is_some_and(|rest| rest.starts_with('/'))
    }) {
        return true;
    }
    if let Some((parent, leaf)) = trimmed.rsplit_once('/')
        && leaf.starts_with(FAST_ANYTHING_PROFILE_PREFIX)
        && (parent == "temp"
            || parent == "tmp"
            || parent.ends_with("/temp")
            || parent.ends_with("/tmp"))
    {
        return true;
    }
    false
}

fn is_protected_cache_or_junction(raw_target: &str) -> bool {
    for candidate in expand_known_env_prefixes(raw_target) {
        let (lex, _) = canonical_lex_cross_platform(&candidate);
        if path_matches_protected(&lex.to_ascii_lowercase()) {
            return true;
        }
        let phys = resolve_physical_path(&candidate);
        if phys != candidate {
            let (phys_lex, _) = canonical_lex_cross_platform(&phys);
            if path_matches_protected(&phys_lex.to_ascii_lowercase()) {
                return true;
            }
        }
    }
    false
}

fn extract_python_delete_targets(all_args: &[String]) -> Vec<String> {
    let joined = all_args.join(" ");
    let has_del = joined.contains("shutil.rmtree(")
        || joined.contains(".unlink(")
        || joined.contains("os.remove(")
        || joined.contains("os.unlink(");
    if !has_del {
        return Vec::new();
    }
    let mut targets = Vec::new();
    let bytes = joined.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        let q = bytes[i];
        if q == b'"' || q == b'\'' {
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j] != q {
                j += 1;
            }
            if j > start {
                let s = &joined[start..j];
                if s.contains('/') || s.contains('\\') || s.contains('%') || s.contains('$') {
                    targets.push(s.to_owned());
                }
            }
            i = j + 1;
            continue;
        }
        i += 1;
    }
    targets
}

fn collect_protected_cache_wipe_warnings(
    prog: &str,
    all_args: &[String],
    out: &mut Vec<PolicyWarning>,
) {
    let mut targets: Vec<String> = Vec::new();
    if matches!(
        prog,
        "rm" | "del" | "erase" | "rd" | "rmdir" | "remove-item" | "ri"
    ) {
        targets.extend(flag_values(all_args, &["-Path", "-LiteralPath"]));
        targets.extend(positional_targets(all_args));
    } else if matches!(prog, "python" | "python3" | "py") {
        targets.extend(extract_python_delete_targets(all_args));
    } else {
        return;
    }

    for tgt in targets {
        if is_protected_cache_or_junction(&tgt) {
            let cleaned = tgt.trim().trim_matches(['"', '\'']);
            out.push(PolicyWarning {
                key: "protected-shared-cache-wipe".to_owned(),
                message: format!(
                    "PROTECTED CACHE/JUNCTION: never delete shared reusable cache or C:->H: NTFS junction `{cleaned}`. See global-project-lifecycle-rules.md Cleanup; rely on RustCacheSweepWeekly (sweep-rust-cache.ps1 -Days 14)."
                ),
            });
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use nhm_core::tokens::tokenize_command;

    use super::super::cargo_policy::get_segment_policy_warnings;
    use super::PolicyWarning;

    fn warns(cmd: &str, root: &str) -> Vec<PolicyWarning> {
        let mut staged = HashSet::new();
        get_segment_policy_warnings(&tokenize_command(cmd), root, &mut staged, false)
    }

    #[test]
    fn flags_outside_project_tmp_program_and_unquoted_spaces() {
        let root = r"G:\Repos\demo";
        assert!(
            warns("mkdir /tmp/out", root)
                .iter()
                .any(|w| w.key == "outside-project-write")
        );
        assert!(
            warns(r"mkdir C:\tmp\foo", root)
                .iter()
                .any(|w| w.key == "outside-project-write")
        );
        assert!(
            warns(r"New-Item -ItemType Directory G:\Program\foo", root)
                .iter()
                .any(|w| w.key == "outside-project-write")
        );
        assert!(
            warns(r"mkdir G:\Program Files\Demo", root)
                .iter()
                .any(|w| w.key == "outside-project-unquoted-program")
        );
        assert!(
            warns("mkdir ../../escape", root)
                .iter()
                .any(|w| w.key == "outside-project-write")
        );
        assert!(
            warns("echo hi > /tmp/log.txt", root)
                .iter()
                .any(|w| w.key == "outside-project-write")
        );
        assert!(warns("mkdir inside/sub", root).is_empty());
        assert!(warns("echo hi > /dev/null", root).is_empty());
    }

    #[test]
    fn flags_apk_unpack_outside_project_and_reverse_workflow_steps() {
        let root = r"G:\Repos\demo";
        assert!(
            warns("apktool d app.apk -o /tmp/unpacked", root)
                .iter()
                .any(|w| w.key == "apk-unpack-outside-project")
        );
        assert!(
            warns("jadx -d ../outside app.apk", root)
                .iter()
                .any(|w| w.key == "apk-unpack-outside-project")
        );
        assert!(
            warns("unzip app.apk -d /tmp/u", root)
                .iter()
                .any(|w| w.key == "apk-unpack-outside-project")
        );
        assert!(
            warns(r"7z x app.aab -oC:\tmp\z", root)
                .iter()
                .any(|w| w.key == "apk-unpack-outside-project")
        );
        assert!(
            warns("apktool d app.apk -o .work/unpacked", root)
                .iter()
                .all(|w| w.key != "apk-unpack-outside-project")
        );
        assert!(
            warns("rm -rf app/META-INF/*", root)
                .iter()
                .any(|w| w.key == "apk-meta-inf-strip")
        );
        assert!(
            warns("apktool b .work/unpacked", root)
                .iter()
                .any(|w| w.key == "apk-raw-build")
        );
        assert!(
            warns("adb install out.apk", root)
                .iter()
                .any(|w| w.key == "apk-adb-install")
        );
    }

    #[test]
    fn flags_protected_shared_caches_and_junctions_but_allows_project_caches() {
        let root = r"G:\Repos\demo";
        for cmd in [
            r#"Remove-Item -Recurse -Force "H:\Programming Languages\Rust\sccache""#,
            r#"rm -rf "H:\Programming Languages\Rust\cargo\registry""#,
            r#"rm -rf "H:\Programming Languages\Rust\cargo\git""#,
            r#"Remove-Item -Recurse "$env:TEMP\fast-anything-rust-profile-*""#,
            r#"rm -rf "%TEMP%\fast-anything-rust-profile-123""#,
            r#"rm -rf "C:\Users\mobin\.fast-anything""#,
            r#"python -c "import shutil; shutil.rmtree(r'H:\Programming Languages\python\uv\cache')""#,
            r#"ri -Recurse -Force "H:\Programming Languages\nodejs\pnpm\store\v11""#,
            r#"Remove-Item -Recurse -Force "H:\Programming Languages\nodejs\npm\cache""#,
            r#"rm -rf "H:/Programming Languages/nodejs/npm/cache""#,
            r#"del /s /q "H:\AI Tools\ms-playwright\*""#,
            r#"rm -rf "H:\Programming Languages\python\pip\cache""#,
        ] {
            assert!(
                warns(cmd, root)
                    .iter()
                    .any(|w| w.key == "protected-shared-cache-wipe"),
                "expected protected-shared-cache-wipe for: {cmd}"
            );
        }

        for allowed in [
            "rm -rf .pytest_cache",
            "Remove-Item -Recurse -Force .ruff_cache",
            "Remove-Item -Recurse -Force .vitest-cache",
            r#"rm -rf "G:\Repos\demo\.vitest-cache""#,
            r#"Remove-Item -Recurse "G:\Repos\demo\target\tmp""#,
            r#"rm -rf "G:\Repos\demo\.pytest_cache""#,
        ] {
            assert!(
                warns(allowed, root)
                    .iter()
                    .all(|w| w.key != "protected-shared-cache-wipe"),
                "did not expect warning for: {allowed}"
            );
        }
    }
}
