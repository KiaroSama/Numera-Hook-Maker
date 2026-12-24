//! Git repository tracked/staged/outgoing secret scanning helpers for `Secrets-Check`.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use nhm_core::clock::Utc;
use nhm_protocol::scope::ProjectEnvFile;
use regex::Regex;

use super::classify::{Classification, DiscoveredEntry, get_secret_value_text};

static PATTERN_SEQ: AtomicU64 = AtomicU64::new(0);

/// Runs `git -C <cwd> <args...>` and returns `(exit_code, stdout_bytes)` when spawn succeeds.
pub fn run_git(cwd: &Path, args: &[&str]) -> Option<(i32, Vec<u8>)> {
    crate::common::run_git_bytes_bounded(cwd, args, 15)
}

fn unique_pattern_path(state_dir: &Path) -> PathBuf {
    let seq = PATTERN_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    state_dir.join(format!(
        "SecretsCheck-pattern-{}-{nanos}-{seq}.txt",
        std::process::id()
    ))
}

/// Runs `git grep` reading secret pattern lines from a private temporary file, never argv.
pub fn invoke_git_grep_with_value(
    cwd: &Path,
    state_dir: Option<&Path>,
    value: &str,
    grep_options: &[&str],
    trailing: &[&str],
) -> (i32, Vec<String>) {
    let lines: Vec<&str> = value.lines().filter(|l| !l.is_empty()).collect();
    if lines.is_empty() {
        return (1, Vec::new());
    }
    let Some(dir) = state_dir else {
        return (2, Vec::new());
    };
    if fs::create_dir_all(dir).is_err() {
        return (2, Vec::new());
    }
    let pattern_path = unique_pattern_path(dir);
    let payload = format!("{}\n", lines.join("\n"));
    if fs::write(&pattern_path, payload.as_bytes()).is_err() {
        return (2, Vec::new());
    }
    let mut cmd = Command::new("git");
    cmd.arg("-C")
        .arg(cwd)
        .arg("grep")
        .args(grep_options)
        .arg("-f")
        .arg(&pattern_path)
        .args(trailing);
    let result = crate::common::run_cmd_bytes_bounded(cmd, 30, 8 * 1024 * 1024);
    let _ = fs::remove_file(&pattern_path);
    match result {
        Some((code, stdout)) => {
            let lines_out = String::from_utf8_lossy(&stdout)
                .lines()
                .filter(|l| !l.is_empty())
                .map(str::to_owned)
                .collect();
            (code, lines_out)
        }
        None => (2, Vec::new()),
    }
}

/// Resolves outgoing commit SHAs for `pre-push` ref updates (`Get-OutgoingCommits`).
pub fn get_outgoing_commits(cwd: &Path, ref_update_lines: &[String]) -> (Vec<String>, Vec<String>) {
    let all_zero = "0".repeat(40);
    let mut commits = BTreeSet::new();
    let mut errors = Vec::new();
    for line in ref_update_lines {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let local_ref = parts[0];
        let local_sha = parts[1];
        let remote_sha = parts[3];
        if local_sha == all_zero {
            continue;
        }
        let revs = if remote_sha == all_zero {
            let Some((code, out)) = run_git(cwd, &["rev-list", local_sha, "--not", "--remotes"])
            else {
                errors.push(format!("new ref {local_ref} rev-list failed"));
                continue;
            };
            if code != 0 {
                errors.push(format!("new ref {local_ref} rev-list failed"));
                continue;
            }
            out
        } else {
            let commit_spec = format!("{remote_sha}^{{commit}}");
            let verify_ok = run_git(cwd, &["rev-parse", "--verify", "--quiet", &commit_spec])
                .is_some_and(|(c, _)| c == 0);
            if !verify_ok {
                let short_remote = if remote_sha.len() > 7 {
                    &remote_sha[..7]
                } else {
                    remote_sha
                };
                errors.push(format!("ref {local_ref} remote {short_remote} unresolved"));
                continue;
            }
            let range = format!("{remote_sha}..{local_sha}");
            let Some((code, out)) = run_git(cwd, &["rev-list", &range]) else {
                errors.push(format!("ref {local_ref} rev-list failed"));
                continue;
            };
            if code != 0 {
                errors.push(format!("ref {local_ref} rev-list failed"));
                continue;
            }
            out
        };
        for rev in String::from_utf8_lossy(&revs).lines() {
            let t = rev.trim();
            if !t.is_empty() {
                commits.insert(t.to_owned());
            }
        }
    }
    (commits.into_iter().collect(), errors)
}

fn invoke_outgoing_grep_batched(
    cwd: &Path,
    state_dir: Option<&Path>,
    value: &str,
    commits: &[String],
) -> (Vec<String>, bool) {
    let mut hits = Vec::new();
    let mut had_error = false;
    for chunk in commits.chunks(200) {
        let trailing: Vec<&str> = chunk.iter().map(String::as_str).collect();
        let (code, lines) =
            invoke_git_grep_with_value(cwd, state_dir, value, &["-Il", "-F"], &trailing);
        if code > 1 {
            had_error = true;
            continue;
        }
        hits.extend(lines);
    }
    (hits, had_error)
}

/// Context passed into [`scan_git_repository`].
pub struct GitScanContext<'a> {
    pub cwd_path: &'a Path,
    pub state_dir: Option<&'a Path>,
    pub secrets_exists: bool,
    pub env_files: &'a [ProjectEnvFile],
    pub discovered: &'a BTreeMap<String, DiscoveredEntry>,
    pub min_secret_length: usize,
    pub git_pre_push: bool,
    pub ref_update_lines: &'a [String],
}

/// Scans Git ignored/tracked/staged/outgoing status and secret value leaks into `critical`.
pub fn scan_git_repository(ctx: &GitScanContext<'_>, critical: &mut Vec<String>) {
    let GitScanContext {
        cwd_path,
        state_dir,
        secrets_exists,
        env_files,
        discovered,
        min_secret_length,
        git_pre_push,
        ref_update_lines,
    } = *ctx;
    let (outgoing_commits, outgoing_resolve_errors) =
        if git_pre_push && !ref_update_lines.is_empty() {
            get_outgoing_commits(cwd_path, ref_update_lines)
        } else {
            (Vec::new(), Vec::new())
        };
    let mut outgoing_scan_failed_closed = false;

    let mut tracked_set: Option<HashSet<String>> = None;
    let mut staged_set: Option<HashSet<String>> = None;
    let mut secrets_ignored = true;
    let norm_git_key = |p: &str| {
        if cfg!(windows) {
            p.to_ascii_lowercase()
        } else {
            p.to_owned()
        }
    };
    if secrets_exists || !env_files.is_empty() {
        let (ls_res, diff_res, ignore_res) = std::thread::scope(|s| {
            let h_ls = s.spawn(|| run_git(cwd_path, &["ls-files", "-z"]));
            let h_diff = s.spawn(|| run_git(cwd_path, &["diff", "--cached", "--name-only", "-z"]));
            let h_ign = secrets_exists.then(|| {
                s.spawn(|| run_git(cwd_path, &["check-ignore", "-q", "--", "secrets.md"]))
            });
            (
                h_ls.join().ok().flatten(),
                h_diff.join().ok().flatten(),
                h_ign.and_then(|h| h.join().ok().flatten()),
            )
        });
        if let Some((0, out)) = ls_res {
            tracked_set = Some(
                out.split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| norm_git_key(&String::from_utf8_lossy(s)))
                    .collect(),
            );
        } else {
            critical.push("Secret coverage UNKNOWN: git ls-files failed.".to_owned());
        }
        if let Some((0, out)) = diff_res {
            staged_set = Some(
                out.split(|&b| b == 0)
                    .filter(|s| !s.is_empty())
                    .map(|s| norm_git_key(&String::from_utf8_lossy(s)))
                    .collect(),
            );
        } else {
            critical.push("Secret coverage UNKNOWN: git diff --cached failed.".to_owned());
        }
        if secrets_exists {
            secrets_ignored = ignore_res.is_some_and(|(c, _)| c == 0);
        }
    }
    if secrets_exists {
        if !secrets_ignored {
            critical.push("Registry unignored.".to_owned());
        }
        if tracked_set
            .as_ref()
            .is_some_and(|s| s.contains("secrets.md"))
        {
            critical.push("Registry TRACKED.".to_owned());
        }
        if staged_set
            .as_ref()
            .is_some_and(|s| s.contains("secrets.md"))
        {
            critical.push("Registry STAGED.".to_owned());
        }
    }
    for file in env_files {
        let rel_key = norm_git_key(&file.name.replace('\\', "/"));
        if tracked_set.as_ref().is_some_and(|s| s.contains(&rel_key)) {
            critical.push(format!("{} secrets TRACKED.", file.name));
        }
        if staged_set.as_ref().is_some_and(|s| s.contains(&rel_key)) {
            critical.push(format!("{} secrets STAGED.", file.name));
        }
    }

    let mut exclude_names: HashSet<String> = HashSet::new();
    exclude_names.insert(norm_git_key("secrets.md"));
    for file in env_files {
        exclude_names.insert(norm_git_key(&file.name.replace('\\', "/")));
    }

    let mut value_groups: HashMap<String, Vec<String>> = HashMap::new();
    let mut ordered_values: Vec<String> = Vec::new();
    for (key, entry) in discovered {
        if entry.classification != Classification::Secret {
            continue;
        }
        let group_val = get_secret_value_text(&entry.value);
        if group_val.encode_utf16().count() < min_secret_length {
            continue;
        }
        if !value_groups.contains_key(&group_val) {
            ordered_values.push(group_val.clone());
        }
        value_groups.entry(group_val).or_default().push(key.clone());
    }

    for val in ordered_values {
        let key_label = value_groups
            .get(&val)
            .map(|v| v.join(", "))
            .unwrap_or_default();
        let mut match_paths = BTreeSet::new();
        let (wc, wlines) =
            invoke_git_grep_with_value(cwd_path, state_dir, &val, &["-Il", "-F"], &["--"]);
        if wc == 0 {
            match_paths.extend(wlines);
        } else if wc > 1 {
            critical.push(format!(
                "Secret coverage UNKNOWN: worktree leak scan failed for {key_label} (exit {wc})."
            ));
        }
        let (ic, ilines) = invoke_git_grep_with_value(
            cwd_path,
            state_dir,
            &val,
            &["--cached", "-Il", "-F"],
            &["--"],
        );
        if ic == 0 {
            match_paths.extend(ilines);
        } else if ic > 1 {
            critical.push(format!(
                "Secret coverage UNKNOWN: staged leak scan failed for {key_label} (exit {ic})."
            ));
        }
        for match_file in match_paths {
            if exclude_names.contains(&norm_git_key(&match_file.replace('\\', "/"))) {
                continue;
            }
            critical.push(format!("Value of {key_label} tracked leak: {match_file}"));
        }
        if !outgoing_commits.is_empty() {
            let (hits, had_err) =
                invoke_outgoing_grep_batched(cwd_path, state_dir, &val, &outgoing_commits);
            if had_err {
                outgoing_scan_failed_closed = true;
            }
            let mut seen_outgoing = HashSet::new();
            for hit in hits {
                if let Some((hit_sha, hit_path)) = hit.split_once(':')
                    && seen_outgoing.insert(hit_path.to_owned())
                {
                    let sha7 = if hit_sha.len() > 7 {
                        &hit_sha[..7]
                    } else {
                        hit_sha
                    };
                    critical.push(format!(
                        "Value of {key_label} outgoing leak: {sha7}: {hit_path}"
                    ));
                }
            }
        }
    }
    for err in &outgoing_resolve_errors {
        critical.push(format!("Outgoing coverage UNKNOWN: {err}."));
    }
    if outgoing_scan_failed_closed {
        critical.push("Outgoing grep failed; push refused, UNKNOWN.".to_owned());
    }
}

/// Periodically checks whether `secrets.md` keys still appear outside `.env`/`secrets.md`.
pub fn scan_unused_secrets(
    cwd_path: &Path,
    cwd_hash: &str,
    state_dir: Option<&Path>,
    secrets_content: &str,
    env_files: &[ProjectEnvFile],
    unused_cooldown_minutes: i64,
) -> Vec<String> {
    let mut run_unused_scan = true;
    if let Some(dir) = state_dir {
        let unused_path = dir.join(format!("Secrets-Check-Unused-{cwd_hash}.txt"));
        if let Ok(raw) = fs::read_to_string(&unused_path)
            && let Ok(last) = Utc::parse_from_rfc3339(raw.trim())
            && (Utc::now() - last).as_mins() < unused_cooldown_minutes
        {
            run_unused_scan = false;
        }
    }
    let mut unused = Vec::new();
    if run_unused_scan {
        let env_names: HashSet<&str> = env_files.iter().map(|f| f.name.as_str()).collect();
        if let Ok(hd_re) = Regex::new(r"(?m)^##\s+(\S+)\s*$") {
            let doc_keys: BTreeSet<String> = hd_re
                .captures_iter(secrets_content)
                .map(|c| c[1].to_owned())
                .collect();
            for key in doc_keys {
                let mut used_elsewhere = false;
                if let Some((0, out)) = run_git(cwd_path, &["grep", "-Il", "-F", "--", &key]) {
                    for line in String::from_utf8_lossy(&out).lines() {
                        let leaf = Path::new(line)
                            .file_name()
                            .map(|n| n.to_string_lossy())
                            .unwrap_or_default();
                        if leaf == "secrets.md" || env_names.contains(leaf.as_ref()) {
                            continue;
                        }
                        used_elsewhere = true;
                        break;
                    }
                }
                if !used_elsewhere {
                    unused.push(key);
                }
            }
        }
        if let Some(dir) = state_dir {
            let _ = fs::create_dir_all(dir);
            let _ = fs::write(
                dir.join(format!("Secrets-Check-Unused-{cwd_hash}.txt")),
                Utc::now().to_rfc3339().as_bytes(),
            );
        }
    }
    unused
}
