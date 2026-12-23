//! Port of `hooks/Large-File-Check/Large-File-Check.ps1`.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::path::{Path, PathBuf};
use std::time::Instant;

use nhm_core::clock::{Duration, Utc};
use nhm_core::hash::short_hash;
use nhm_core::json_io::{read_json_file, write_json_file_atomic};
use nhm_core::paths::test_is_marker_pruned_directory;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use nhm_protocol::scope::get_hook_excluded_dirs;
use serde_json::{Value, json};

use crate::common::{
    GateReceiptGuard, StopTarget, hookmaker_state_dir, message_output, read_hook_env_for,
    silent_output, stop_block_output, test_stop_stand_down,
};

const HOOK_NAME: &str = "Large-File-Check";
const DEFAULT_EXTENSIONS: &str = ".ps1,.psm1,.py,.js,.ts,.jsx,.tsx,.mjs,.cjs,.cs,.java,.go,.rb,.php,.rs,.c,.cpp,.h,.kt,.swift,.vue,.svelte";
const MAX_SOURCE_FILE_BYTES: u64 = 3 * 1024 * 1024;
const DOTNET_UNIX_EPOCH_TICKS: i64 = 621_355_968_000_000_000;

struct Offender {
    path: String,
    lines: usize,
}

fn is_reparse_point(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

fn parse_env_usize(
    cfg: &HashMap<String, String>,
    key: &str,
    min: usize,
    max: usize,
    default: usize,
) -> usize {
    cfg.get(key)
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&v| v >= min && v <= max)
        .unwrap_or(default)
}

fn parse_env_u64(
    cfg: &HashMap<String, String>,
    key: &str,
    min: u64,
    max: u64,
    default: u64,
) -> u64 {
    cfg.get(key)
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|&v| v >= min && v <= max)
        .unwrap_or(default)
}

fn parse_baseline_ticks(val: &str) -> Option<Utc> {
    let ticks = val.trim().parse::<i64>().ok()?;
    let rel_ticks = ticks.checked_sub(DOTNET_UNIX_EPOCH_TICKS)?;
    let secs = rel_ticks.div_euclid(10_000_000);
    let nanos = (rel_ticks.rem_euclid(10_000_000) * 100) as u32;
    Utc::from_timestamp(secs, nanos)
}

/// Executes `Large-File-Check` (`git_pre_push = true` always stays silent).
pub fn execute_with_flags(
    input: &HookInput,
    client: Option<ClientId>,
    git_pre_push: bool,
) -> HookOutput {
    if git_pre_push {
        return silent_output("GitPrePush", client);
    }
    execute(input, client)
}

/// Executes `Large-File-Check` for the supplied hook input and resolved client.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let raw_event = input.hook_event_name.as_deref().unwrap_or("").trim();
    let event_name = if raw_event.is_empty() {
        "SessionStart"
    } else {
        raw_event
    };
    let cwd = input.cwd_str();
    let guard = GateReceiptGuard::start(input, HOOK_NAME);
    if cwd.trim().is_empty() || !Path::new(cwd).is_dir() {
        return guard.finish(silent_output(event_name, client));
    }

    let is_stop = matches!(event_name, "Stop" | "SubagentStop");
    let config = read_hook_env_for(HOOK_NAME);
    let line_threshold = parse_env_usize(&config, "LINE_THRESHOLD", 50, 100_000, 800);

    let mut pre_task_guidance: Option<HookOutput> = None;
    if !is_stop {
        let headline = format!(
            "FILE SIZE: HARD CEILING {line_threshold} lines/source file; enforce before writing."
        );
        // The validated ceiling can be below the 100-line reminder margin.
        let reminder_threshold = line_threshold as i64 - 100;
        let bullet1 = format!(
            "- Count first: >={reminder_threshold} lines CLOSED to new code; cohesive module/wired imports."
        );
        let bullet2 = format!("- Extract instead of exceeding {line_threshold}.");
        let mut lines = vec![headline, bullet1, bullet2];
        if event_name != "UserPromptSubmit" {
            lines.push(
                "- BEFORE splitting: global-architecture-rules.md FULL. Tests/worker briefs count."
                    .to_owned(),
            );
        }
        let msg_out = message_output(
            event_name,
            HookResultKind::Context,
            HOOK_NAME,
            lines.join("\n"),
            client,
        );
        if event_name != "SessionStart" {
            return guard.finish(msg_out);
        }
        pre_task_guidance = Some(msg_out);
    }

    if is_stop && test_stop_stand_down(input, HOOK_NAME) {
        return guard.finish(silent_output(event_name, client));
    }

    let record_baseline = !is_stop;
    let cooldown_minutes = parse_env_u64(&config, "COOLDOWN_MINUTES", 0, 100_000, 60);
    let max_files = parse_env_usize(&config, "MAX_FILES", 1, 1_000_000, 5000);
    let max_dirs = parse_env_usize(&config, "MAX_DIRECTORIES", 1, 1_000_000, 4000);
    let max_scan_seconds = parse_env_u64(&config, "MAX_SCAN_SECONDS", 1, 3600, 5);
    let test_trip_after_files = std::env::var("LARGEFILECHECK_TEST_TRIP_TIME_AFTER_FILES")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&v| v >= 1)
        .unwrap_or(0);

    let ext_raw = config
        .get("EXTENSIONS")
        .filter(|s| !s.is_empty())
        .map(String::as_str)
        .unwrap_or(DEFAULT_EXTENSIONS);
    let mut extensions: HashSet<String> = ext_raw
        .split(',')
        .map(|e| e.trim().to_ascii_lowercase())
        .filter(|e| !e.is_empty())
        .map(|e| {
            if e.starts_with('.') {
                e
            } else {
                format!(".{e}")
            }
        })
        .collect();
    if extensions.is_empty() {
        for ext in DEFAULT_EXTENSIONS.split(',') {
            extensions.insert(ext.to_owned());
        }
    }

    let cwd_key = short_hash(&cwd.to_ascii_lowercase());
    let state_dir = hookmaker_state_dir();
    let state_path = state_dir.as_ref().map(|d| {
        d.join(format!(
            "LargeFileCheck-{}.txt",
            short_hash(&format!("{}|{line_threshold}", cwd.to_ascii_lowercase()))
        ))
    });
    let mut cooldown_active = false;
    if is_stop
        && let Some(ref sp) = state_path
        && let Ok(txt) = fs::read_to_string(sp)
        && let Ok(dt) = Utc::parse_from_rfc3339(txt.trim())
        && (Utc::now() - dt).as_mins() < cooldown_minutes as i64
    {
        cooldown_active = true;
    }

    let baseline_path = state_dir
        .as_ref()
        .map(|d| d.join(format!("LargeFileCheckBaseline-{cwd_key}.json")));

    if is_stop && cooldown_active && !record_baseline {
        return guard.finish(silent_output(event_name, client));
    }

    if is_reparse_point(Path::new(cwd)) {
        return guard
            .finish(pre_task_guidance.unwrap_or_else(|| silent_output(event_name, client)));
    }

    let excluded_dirs: HashSet<String> =
        get_hook_excluded_dirs(&["logs", ".cross-project-sync", ".specify"])
            .into_iter()
            .map(|s| s.to_ascii_lowercase())
            .collect();

    let mut offenders: Vec<Offender> = Vec::new();
    let mut baseline_entries: Vec<Value> = Vec::new();
    let mut stack: Vec<PathBuf> = vec![PathBuf::from(cwd)];
    let mut scanned_files = 0usize;
    let mut dirs_visited = 0usize;
    let scan_timer = Instant::now();
    let mut scan_limit_reached = false;
    let mut dir_limit_reached = false;
    let mut time_limit_reached = false;
    let mut scan_incomplete = false;
    let mut oversized = false;

    while let Some(current_dir) = stack.pop() {
        if scanned_files >= max_files {
            scan_limit_reached = true;
            break;
        }
        if dirs_visited >= max_dirs {
            dir_limit_reached = true;
            break;
        }
        if scan_timer.elapsed().as_secs_f64() >= max_scan_seconds as f64 {
            time_limit_reached = true;
            break;
        }
        dirs_visited += 1;

        let Ok(entries) = fs::read_dir(&current_dir) else {
            scan_incomplete = true;
            continue;
        };
        let mut child_files = Vec::new();
        for res in entries {
            let Ok(entry) = res else {
                scan_incomplete = true;
                continue;
            };
            let path = entry.path();
            if is_reparse_point(&path) {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                scan_incomplete = true;
                continue;
            };
            if ft.is_dir() {
                let leaf = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if excluded_dirs.contains(&leaf)
                    || test_is_marker_pruned_directory(&path.to_string_lossy())
                {
                    continue;
                }
                stack.push(path);
            } else if ft.is_file() {
                child_files.push(path);
            }
        }

        for file in child_files {
            let ext = file
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| format!(".{}", s.to_ascii_lowercase()))
                .unwrap_or_default();
            if !extensions.contains(&ext) {
                continue;
            }
            if scanned_files >= max_files {
                scan_limit_reached = true;
                break;
            }
            let time_up = if test_trip_after_files > 0 {
                scanned_files >= test_trip_after_files
            } else {
                scan_timer.elapsed().as_secs_f64() >= max_scan_seconds as f64
            };
            if time_up {
                time_limit_reached = true;
                break;
            }
            scanned_files += 1;

            let Ok(meta) = fs::metadata(&file) else {
                scan_incomplete = true;
                continue;
            };
            if meta.len() > MAX_SOURCE_FILE_BYTES {
                oversized = true;
                continue;
            }
            let Ok(f) = File::open(&file) else {
                scan_incomplete = true;
                continue;
            };
            let mut reader = BufReader::new(f.take(MAX_SOURCE_FILE_BYTES + 1));
            let mut line_count = 0usize;
            let mut line_buf = Vec::new();
            let mut bytes_read = 0u64;
            let mut read_err = false;
            loop {
                line_buf.clear();
                match reader.read_until(b'\n', &mut line_buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        bytes_read += n as u64;
                        line_count += 1;
                    }
                    Err(_) => {
                        read_err = true;
                        break;
                    }
                }
            }
            if read_err {
                scan_incomplete = true;
                continue;
            }
            if bytes_read > MAX_SOURCE_FILE_BYTES {
                oversized = true;
                continue;
            }
            if bytes_read != meta.len() {
                scan_incomplete = true;
                continue;
            }
            let relative = file
                .strip_prefix(cwd)
                .map(|p| p.to_string_lossy().into_owned())
                .unwrap_or_else(|_| file.to_string_lossy().into_owned());
            if record_baseline {
                baseline_entries.push(json!({ "p": relative, "l": line_count }));
            }
            if line_count > line_threshold {
                offenders.push(Offender {
                    path: relative,
                    lines: line_count,
                });
            }
        }
        if time_limit_reached {
            break;
        }
    }

    let mut causes = Vec::new();
    if scan_limit_reached {
        causes.push(format!("source-file ceiling {max_files} reached"));
    }
    if dir_limit_reached {
        causes.push(format!("directory ceiling {max_dirs} reached"));
    }
    if time_limit_reached {
        causes.push(format!("scan time limit {max_scan_seconds}s reached"));
    }
    if scan_incomplete {
        causes.push("unreadable files/directories".to_owned());
    }
    if oversized {
        causes.push(format!(
            "source byte ceiling {MAX_SOURCE_FILE_BYTES} exceeded"
        ));
    }
    let partial = !causes.is_empty();
    let partial_cause = causes.join(" and ");

    if record_baseline {
        if let Some(ref bp) = baseline_path {
            let ticks = Utc::now().timestamp() * 10_000_000 + DOTNET_UNIX_EPOCH_TICKS;
            let mut doc = json!({
                "schema": 1,
                "baseline": {
                    "createdUtcTicks": ticks.to_string(),
                    "partial": partial,
                    "partialCause": partial_cause,
                    "files": baseline_entries,
                },
                "lastBlockFingerprint": "",
                "updatedUtc": Utc::now().to_rfc3339(),
            });
            if partial
                && bp.is_file()
                && let Ok(mut previous) = read_json_file(bp.to_string_lossy().into_owned())
                && let Some(baseline) = previous.get_mut("baseline").and_then(Value::as_object_mut)
            {
                baseline.insert("partial".into(), json!(true));
                baseline.insert("partialCause".into(), json!(partial_cause));
                doc = previous;
            }
            let _ = write_json_file_atomic(doc, bp.to_string_lossy().into_owned());
        }
        return guard
            .finish(pre_task_guidance.unwrap_or_else(|| silent_output(event_name, client)));
    }

    let baseline_doc = baseline_path
        .as_ref()
        .and_then(|bp| read_json_file(bp.to_string_lossy().into_owned()).ok());
    let last_block_fp = baseline_doc
        .as_ref()
        .and_then(|d| d.get("lastBlockFingerprint"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_owned();

    let mut baseline_usable = false;
    let mut baseline_lines: HashMap<String, usize> = HashMap::new();
    if let Some(ref doc) = baseline_doc
        && let Some(node) = doc.get("baseline")
        && let Some(ticks_str) = node.get("createdUtcTicks").and_then(Value::as_str)
        && let Some(created) = parse_baseline_ticks(ticks_str)
    {
        let age = Utc::now() - created;
        if age <= Duration::from_hours(168)
            && age >= Duration::from_hours(-24)
            && node.get("partial").and_then(Value::as_bool) != Some(true)
        {
            baseline_usable = true;
            if let Some(arr) = node.get("files").and_then(Value::as_array) {
                for entry in arr {
                    if let Some(p) = entry.get("p").and_then(Value::as_str)
                        && !p.is_empty()
                        && let Some(l) = entry.get("l").and_then(Value::as_u64)
                    {
                        baseline_lines.insert(p.to_owned(), l as usize);
                    }
                }
            }
        }
    }

    if baseline_usable && !partial {
        let mut grown: Vec<(&str, usize, usize)> = offenders
            .iter()
            .filter_map(|o| {
                let &was = baseline_lines.get(&o.path)?;
                (was <= line_threshold).then_some((o.path.as_str(), o.lines, was))
            })
            .collect();
        if !grown.is_empty() {
            let session_id = input.session_id.as_deref().unwrap_or("");
            let mut sig_parts: Vec<String> =
                grown.iter().map(|(p, l, _)| format!("{p}:{l}")).collect();
            sig_parts.sort();
            let fp = short_hash(&format!(
                "{session_id}|{line_threshold}|{}",
                sig_parts.join(";")
            ));
            if fp != last_block_fp {
                if let Some(ref bp) = baseline_path
                    && let Some(ref doc) = baseline_doc
                {
                    let _ = write_json_file_atomic(
                        json!({
                            "schema": 1,
                            "baseline": doc.get("baseline").cloned().unwrap_or(Value::Null),
                            "lastBlockFingerprint": fp,
                            "updatedUtc": Utc::now().to_rfc3339(),
                        }),
                        bp.to_string_lossy().into_owned(),
                    );
                }
                grown.sort_by_key(|item| std::cmp::Reverse(item.1));
                let mut block_lines = vec![format!(
                    "LARGE FILE CHECK: task grew {} source files from <={line_threshold} to above hard ceiling:",
                    grown.len()
                )];
                let shown = grown.len().min(5);
                for &(path, lines, was) in grown.iter().take(5) {
                    block_lines.push(format!(
                        "- {path} ({lines} lines now, {was} at session start): move the code added to {path} into a new responsibility-named file; do not create a wrapper."
                    ));
                }
                if grown.len() > shown {
                    block_lines.push(format!("(+{} more, same recovery.)", grown.len() - shown));
                }
                block_lines.push(format!(
                    "Each file: real responsibility extraction, no wrapper/forwarding/count dodge. Stop again; clear when each <={line_threshold} lines."
                ));
                return guard.finish(stop_block_output(
                    input,
                    StopTarget {
                        hook_name: HOOK_NAME,
                        event_name,
                        finding_fingerprint: &fp,
                        condition: "advisory",
                    },
                    block_lines.join("\n"),
                    &config,
                    client,
                ));
            }
        }
    }

    if offenders.is_empty() {
        if partial {
            let msg = format!(
                "LARGE FILE CHECK: INCOMPLETE scan ({partial_cause}); unseen unverified. Retry after fixing."
            );
            return guard.finish(message_output(
                event_name,
                HookResultKind::Advisory,
                HOOK_NAME,
                msg,
                client,
            ));
        }
        return guard.finish(silent_output(event_name, client));
    }

    if cooldown_active {
        return guard.finish(silent_output(event_name, client));
    }
    if let Some(ref sp) = state_path {
        if let Some(parent) = sp.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(sp, Utc::now().to_rfc3339());
    }

    offenders.sort_by_key(|o| std::cmp::Reverse(o.lines));
    let top_strs: Vec<String> = offenders
        .iter()
        .take(5)
        .map(|o| format!("{} ({} lines)", o.path, o.lines))
        .collect();
    let more = if offenders.len() > top_strs.len() {
        format!(" and {} more", offenders.len() - top_strs.len())
    } else {
        String::new()
    };
    let partial_note = if partial {
        format!(" (PARTIAL: {partial_cause})")
    } else {
        String::new()
    };
    let reason = format!(
        "LARGE FILE CHECK: {} source file(s) exceed {line_threshold} lines: {}{more}.{partial_note} Existing overflow advisory; task-grown overflow gates. BEFORE extraction: global-architecture-rules.md FULL. Stop growth; verify build/tests.",
        offenders.len(),
        top_strs.join("; "),
    );
    guard.finish(message_output(
        event_name,
        HookResultKind::Advisory,
        HOOK_NAME,
        reason,
        client,
    ))
}
