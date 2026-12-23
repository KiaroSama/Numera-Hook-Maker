//! Port of `hooks/Test-Temp-Cleanup/_gitstate.ps1`.

use std::collections::{HashMap, HashSet};
use std::process::Command;

pub fn get_git_candidate_state_table(
    root: &str,
    rel_paths: &[String],
    git_available: bool,
) -> HashMap<String, String> {
    let mut table: HashMap<String, String> = rel_paths
        .iter()
        .map(|p| (p.clone(), "unknown".to_owned()))
        .collect();
    if !git_available || rel_paths.is_empty() {
        return table;
    }
    let git_rel: HashMap<&str, String> = rel_paths
        .iter()
        .filter_map(|p| {
            let r = p.replace('\\', "/");
            if r.is_empty() {
                None
            } else {
                Some((p.as_str(), r))
            }
        })
        .collect();

    let mut batches: Vec<Vec<&str>> = Vec::new();
    let mut current: Vec<&str> = Vec::new();
    let mut chars = 0usize;
    for (p, r) in &git_rel {
        let spec_len = r.len() + if cfg!(windows) { 8 } else { 0 } + 3;
        if !current.is_empty() && chars + spec_len > 8000 {
            batches.push(current);
            current = Vec::new();
            chars = 0;
        }
        current.push(*p);
        chars += spec_len;
    }
    if !current.is_empty() {
        batches.push(current);
    }

    for batch in batches {
        let specs: Vec<String> = batch
            .iter()
            .filter_map(|p| {
                git_rel.get(p).map(|r| {
                    if cfg!(windows) {
                        format!(":(icase){r}")
                    } else {
                        r.clone()
                    }
                })
            })
            .collect();
        let Some((c_ok, _, cached)) = git_nul(root, &["ls-files", "-z", "--cached", "--"], &specs)
        else {
            continue;
        };
        if !c_ok {
            continue;
        }
        let Some((s_ok, _, staged)) = git_nul(
            root,
            &["diff", "--cached", "--name-only", "-z", "--"],
            &specs,
        ) else {
            continue;
        };

        let mut not_tracked: Vec<&str> = Vec::new();
        for p in &batch {
            let r = git_rel.get(p).map(String::as_str).unwrap_or("");
            if cached.iter().any(|l| covers(l, r)) {
                if !s_ok {
                    continue;
                }
                let state = if staged.iter().any(|l| covers(l, r)) {
                    "staged"
                } else {
                    "tracked"
                };
                table.insert((*p).to_owned(), state.to_owned());
            } else {
                not_tracked.push(*p);
            }
        }
        if not_tracked.is_empty() {
            continue;
        }

        let nt_args: Vec<String> = not_tracked
            .iter()
            .filter_map(|p| git_rel.get(p).cloned())
            .collect();
        let mut cmd = Command::new("git");
        cmd.args([
            "-c",
            "core.quotePath=false",
            "-C",
            root,
            "check-ignore",
            "-v",
            "--",
        ])
        .args(&nt_args);
        let Some((code, stdout)) = crate::common::run_cmd_bytes_bounded(cmd, 15, 8 * 1024 * 1024)
        else {
            continue;
        };
        if code > 1 {
            continue;
        }
        let mut ignored_set: HashSet<String> = HashSet::new();
        for line in String::from_utf8_lossy(&stdout).lines() {
            let Some((source, path)) = line.split_once('\t') else {
                continue;
            };
            let Some((_, pattern)) = source.rsplit_once(':') else {
                continue;
            };
            if !pattern.starts_with('!') {
                let key = if cfg!(windows) {
                    path.to_ascii_lowercase()
                } else {
                    path.to_owned()
                };
                ignored_set.insert(key);
            }
        }
        for p in not_tracked {
            let r = git_rel.get(p).map(String::as_str).unwrap_or("");
            let rk = if cfg!(windows) {
                r.to_ascii_lowercase()
            } else {
                r.to_owned()
            };
            let state = if ignored_set.contains(&rk) {
                "ignored"
            } else {
                "untracked"
            };
            table.insert(p.to_owned(), state.to_owned());
        }
    }
    table
}

fn covers(listed: &str, candidate: &str) -> bool {
    if cfg!(windows) {
        listed.eq_ignore_ascii_case(candidate)
            || listed.to_ascii_lowercase().starts_with(&format!(
                "{}/",
                candidate.trim_end_matches('/').to_ascii_lowercase()
            ))
    } else {
        listed == candidate || listed.starts_with(&format!("{}/", candidate.trim_end_matches('/')))
    }
}

fn git_nul(root: &str, prefix: &[&str], specs: &[String]) -> Option<(bool, i32, Vec<String>)> {
    let mut cmd = Command::new("git");
    cmd.arg("-C").arg(root).args(prefix).args(specs);
    let (code, stdout) = crate::common::run_cmd_bytes_bounded(cmd, 15, 8 * 1024 * 1024)?;
    let items: Vec<String> = stdout
        .split(|&b| b == 0)
        .filter(|s| !s.is_empty())
        .map(|s| {
            String::from_utf8_lossy(s)
                .trim_matches(&['\r', '\n'][..])
                .to_owned()
        })
        .collect();
    Some((code == 0, code, items))
}
