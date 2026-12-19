//! Port of `hooks/Test-Plan-Check/Test-Plan-Check.ps1`.

use std::collections::VecDeque;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Instant;

use chrono::Utc;
use nhm_core::git_meta::get_repo_state_fingerprint;
use nhm_core::hash::{sha256_hex, short_hash};
use nhm_core::json_io::{read_json_file, write_json_file_atomic};
use nhm_core::paths::{normalize_path, test_is_marker_pruned_directory};
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use nhm_protocol::scope::{get_hook_excluded_dirs, is_reparse_or_symlink};
use regex::Regex;
use serde_json::{Value, json};

use crate::common::{hookmaker_state_dir, message_output, read_hook_env_for, silent_output};

const TIMING_MIN_BASELINE: usize = 2;

pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    if input.stop_hook_active == Some(true) {
        return silent_output("SessionStart", client);
    }
    let event_name = input
        .hook_event_name
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("SessionStart");
    if !matches!(event_name, "SessionStart" | "UserPromptSubmit") {
        return silent_output(event_name, client);
    }
    let cwd = input.cwd.as_deref().unwrap_or("").trim();
    if cwd.is_empty() || !Path::new(cwd).is_dir() {
        return silent_output(event_name, client);
    }

    let mut config_warnings: Vec<String> = Vec::new();
    let config = read_hook_env_for("Test-Plan-Check");
    let read_int = |key: &str, def: i64, min: i64, max: i64, warnings: &mut Vec<String>| -> i64 {
        let Some(raw) = config.get(key) else {
            return def;
        };
        if let Ok(v) = raw.trim().parse::<i64>()
            && (min..=max).contains(&v)
        {
            return v;
        }
        if !raw.trim().is_empty() {
            warnings.push(format!(
                "{key} is not an integer in {min}..{max}; using the default {def}."
            ));
        }
        def
    };

    let cooldown_minutes = read_int(
        "TEST_PLAN_COOLDOWN_MINUTES",
        120,
        1,
        10080,
        &mut config_warnings,
    );
    let mut always_report = false;
    if let Some(raw) = config.get("TEST_PLAN_ALWAYS_REPORT") {
        if raw == "1" {
            always_report = true;
        } else if raw != "0" && !raw.trim().is_empty() {
            config_warnings
                .push("TEST_PLAN_ALWAYS_REPORT must be 0 or 1; using the default 0.".to_owned());
        }
    }
    let re_extra_kw = Regex::new(r"^[\w.+#-]{2,40}$").ok();
    let extra_keywords: Vec<String> = config
        .get("TEST_PLAN_EXTRA_KEYWORDS")
        .map(|s| {
            s.split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty() && re_extra_kw.as_ref().is_some_and(|r| r.is_match(t)))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();

    let mut deep_debug = false;
    if event_name == "UserPromptSubmit" {
        let prompt = input.prompt.as_deref().unwrap_or("");
        if prompt.trim().is_empty() {
            return silent_output(event_name, client);
        }
        if Regex::new(r"(?i)(^|\s)::deep-debug([\s.,;:!?]|$)").is_ok_and(|r| r.is_match(prompt)) {
            deep_debug = true;
        }
        let pattern = r"(?i)\b(test|tests|testing|tested|testsuite|suite|suites|regression|ci|pipeline|workflow|runner|runners|pytest|vitest|jest|pester|nunit|xunit|mocha|hang|hangs|hung|hanging|stuck|freeze|frozen|timeout|timeouts|time-out|deadline|parallel|parallelism|serial|concurrency|worker|workers|throttle|cpu|memory|ram|oom|sleep|sleeps|poll|polling|wait|waits|flaky|flakiness|coverage|cleanup|clean-up|leak|leaked|leaking|zombie|orphan)\b";
        let mut relevant = deep_debug || Regex::new(pattern).is_ok_and(|r| r.is_match(prompt));
        if !relevant && !extra_keywords.is_empty() {
            relevant = extra_keywords
                .iter()
                .any(|kw| has_word_boundary_match(prompt, kw));
        }
        if !relevant {
            return silent_output(event_name, client);
        }
    }

    let max_dirs = read_int(
        "TEST_PLAN_MAX_DIRS",
        4000,
        1,
        1_000_000,
        &mut config_warnings,
    ) as usize;
    let max_files = read_int("TEST_PLAN_MAX_FILES", 200, 1, 100_000, &mut config_warnings) as usize;
    let max_file_kb = read_int(
        "TEST_PLAN_MAX_FILE_KB",
        400,
        1,
        1_048_576,
        &mut config_warnings,
    ) as u64;
    let max_file_bytes = max_file_kb * 1024;
    let max_seconds = read_int(
        "TEST_PLAN_MAX_SCAN_SECONDS",
        5,
        1,
        3600,
        &mut config_warnings,
    ) as f64;
    let max_findings =
        read_int("TEST_PLAN_MAX_FINDINGS", 8, 1, 1000, &mut config_warnings) as usize;
    let max_blind_sleep_seconds = read_int(
        "TEST_PLAN_MAX_BLIND_SLEEP_SECONDS",
        30,
        0,
        86400,
        &mut config_warnings,
    );

    let test_trip_after_entries: usize = std::env::var("TESTPLANCHECK_TEST_TRIP_TIME_AFTER_FILES")
        .ok()
        .and_then(|s| s.trim().parse::<usize>().ok())
        .filter(|&n| n >= 1)
        .unwrap_or(0);

    let excluded_dirs: Vec<String> = get_hook_excluded_dirs(&[
        "vendors",
        "coverage",
        ".cache",
        "cache",
        "env",
        ".agents",
        ".tox",
        "site-packages",
    ]);

    let mut file_limit_reached = false;
    let mut dir_limit_reached = false;
    let mut time_limit_reached = false;
    let mut findings_limit_reached = false;
    let mut scan_incomplete = false;
    let root_full = normalize_path(cwd);
    let root_reparse = is_reparse_or_symlink(Path::new(&root_full));

    let scan_timer = Instant::now();
    let mut dirs_visited = 0usize;
    let mut entries_enumerated = 0usize;
    let mut candidates: Vec<PathBuf> = Vec::new();
    let mut stack: VecDeque<PathBuf> = VecDeque::new();
    if !root_reparse {
        stack.push_back(PathBuf::from(&root_full));
    }

    let re_ext = Regex::new(r"(?i)^\.(ps1|psm1|py|js|mjs|cjs|ts|sh|rb|go)$").ok();
    let re_test_name = Regex::new(r"(?i)(^|[\\/._-])(test|tests|spec)").ok();
    let re_test_dir = Regex::new(r"(?i)[\\/](tests?|spec|specs|__tests__)([\\/]|$)").ok();

    while let Some(current) = stack.pop_back() {
        if candidates.len() >= max_files {
            file_limit_reached = true;
            break;
        }
        if dirs_visited >= max_dirs {
            dir_limit_reached = true;
            break;
        }
        if scan_timer.elapsed().as_secs_f64() >= max_seconds {
            time_limit_reached = true;
            break;
        }
        dirs_visited += 1;

        let Ok(entries) = fs::read_dir(&current) else {
            scan_incomplete = true;
            continue;
        };
        let mut subdirs = Vec::new();
        let mut files = Vec::new();
        for entry_res in entries {
            let Ok(entry) = entry_res else {
                scan_incomplete = true;
                continue;
            };
            entries_enumerated += 1;
            let time_up = if test_trip_after_entries > 0 {
                entries_enumerated >= test_trip_after_entries
            } else {
                scan_timer.elapsed().as_secs_f64() >= max_seconds
            };
            if time_up {
                time_limit_reached = true;
                break;
            }
            let p = entry.path();
            if is_reparse_or_symlink(&p) {
                continue;
            }
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if ft.is_dir() {
                let name_lower = entry.file_name().to_string_lossy().to_ascii_lowercase();
                if let Some(p_str) = p.to_str()
                    && test_is_marker_pruned_directory(p_str)
                {
                    continue;
                }
                if !excluded_dirs.iter().any(|e| e == &name_lower) {
                    subdirs.push(p);
                }
            } else if ft.is_file() {
                files.push(p);
            }
        }
        if time_limit_reached {
            break;
        }
        for d in subdirs {
            stack.push_back(d);
        }
        let cur_str = current.to_string_lossy();
        for f in files {
            if candidates.len() >= max_files {
                file_limit_reached = true;
                break;
            }
            let ext = f
                .extension()
                .and_then(|s| s.to_str())
                .map(|e| format!(".{e}"))
                .unwrap_or_default();
            if !re_ext.as_ref().is_some_and(|r| r.is_match(&ext)) {
                continue;
            }
            let name = f.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let is_test = re_test_name.as_ref().is_some_and(|r| r.is_match(name))
                || re_test_dir.as_ref().is_some_and(|r| r.is_match(&cur_str));
            if is_test {
                candidates.push(f);
            }
        }
    }

    candidates.sort();
    candidates.truncate(max_files);

    let re_bound = Regex::new(
        r"(?i)(timeout|deadline|elapsed|stopwatch|maxwait|max_wait|max-wait|maxattempt|max_attempt|waitforexit\(\s*[^)\s]|-wait\b|cancellationtoken|SIGALRM|ctrl\+c)",
    )
    .ok();
    let re_comment = Regex::new(r"^\s*(#|//)").ok();
    let re_match_op = Regex::new(r"(?i)-(c?match|notmatch|c?replace|c?like|notlike)\b").ok();
    let re_child_host = Regex::new(r"(?i)\b(Invoke-Command|ssh|docker\s+run)\b").ok();
    let re_sleep_ps = Regex::new(r"(?i)\bStart-Sleep\s+(?:-Seconds\s+)?(\d+)\b").ok();
    let re_sleep_ps_ms = Regex::new(r"(?i)\bStart-Sleep\s+-Milliseconds\s+(\d+)\b").ok();
    let re_sleep_fn = Regex::new(r"(?i)\b(?:time\.)?sleep\(\s*(\d+)").ok();
    let re_sleep_sh = Regex::new(r"(?i)^\s*sleep\s+(\d+)\b").ok();
    let re_wait_unbounded = Regex::new(r"(?i)WaitForExit\(\s*\)").ok();
    let re_poll = Regex::new(r"(?i)(?:while\s*\(\s*\$?true\s*\)|^\s*while\s+True\s*:)").ok();
    let re_child =
        Regex::new(r"(?i)(?:\bStart-Process\b|\bsubprocess\.(run|Popen|call)\b|\bchild_process\b)")
            .ok();

    let mut findings: Vec<String> = Vec::new();
    let mut signature_parts: Vec<String> = Vec::new();
    let mut oversized_files = 0usize;

    for file in &candidates {
        if scan_timer.elapsed().as_secs_f64() >= max_seconds {
            time_limit_reached = true;
            break;
        }
        let Ok(meta) = fs::metadata(file) else {
            scan_incomplete = true;
            signature_parts.push(format!("{}:unreadable", file.display()));
            continue;
        };
        if meta.len() > max_file_bytes {
            signature_parts.push(format!("{}:oversize:{}", file.display(), meta.len()));
            oversized_files += 1;
            continue;
        }
        let Ok(text) = fs::read_to_string(file) else {
            scan_incomplete = true;
            signature_parts.push(format!("{}:unreadable", file.display()));
            continue;
        };
        let has_bound = re_bound.as_ref().is_some_and(|r| r.is_match(&text));
        let is_ps = file
            .extension()
            .and_then(|s| s.to_str())
            .is_some_and(|e| matches!(e.to_ascii_lowercase().as_str(), "ps1" | "psm1"));
        let full_str = file.to_string_lossy();
        let relative = full_str
            .strip_prefix(&root_full)
            .unwrap_or(&full_str)
            .trim_start_matches(['\\', '/'])
            .to_owned();
        let mtime_secs = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        signature_parts.push(format!("{relative}:{}:{mtime_secs}", meta.len()));

        let mut reported_no_bound = false;
        for (idx, line) in text.lines().enumerate() {
            if re_comment.as_ref().is_some_and(|r| r.is_match(line)) {
                continue;
            }
            if re_match_op.as_ref().is_some_and(|r| r.is_match(line)) {
                continue;
            }
            if !is_ps && re_child_host.as_ref().is_some_and(|r| r.is_match(line)) {
                continue;
            }
            let where_ref = format!("{relative}:{}", idx + 1);
            let mut seconds = -1i64;
            if let Some(c) = re_sleep_ps.as_ref().and_then(|r| r.captures(line)) {
                seconds = c[1].parse().unwrap_or(-1);
            } else if let Some(c) = re_sleep_ps_ms.as_ref().and_then(|r| r.captures(line)) {
                seconds = c[1].parse::<i64>().unwrap_or(-1) / 1000;
            } else if let Some(c) = re_sleep_fn.as_ref().and_then(|r| r.captures(line)) {
                seconds = c[1].parse().unwrap_or(-1);
            } else if let Some(c) = re_sleep_sh.as_ref().and_then(|r| r.captures(line)) {
                seconds = c[1].parse().unwrap_or(-1);
            }
            if max_blind_sleep_seconds > 0 && seconds >= max_blind_sleep_seconds {
                findings.push(format!(
                    "{where_ref}: blind sleep {seconds}s >= {max_blind_sleep_seconds}s ceiling; use signal/bounded polling."
                ));
            }
            if re_wait_unbounded.as_ref().is_some_and(|r| r.is_match(line)) {
                findings.push(format!(
                    "{where_ref}: WaitForExit() unbounded; add timeout."
                ));
            }
            if !has_bound && re_poll.as_ref().is_some_and(|r| r.is_match(line)) {
                findings.push(format!(
                    "{where_ref}: poll loop; no file timeout/deadline/elapsed bound."
                ));
            }
            if !has_bound
                && !reported_no_bound
                && re_child.as_ref().is_some_and(|r| r.is_match(line))
            {
                findings.push(format!(
                    "{where_ref}: child without file wall/idle bound; ownerless hang risk."
                ));
                reported_no_bound = true;
            }
            if findings.len() >= max_findings {
                findings_limit_reached = true;
                break;
            }
        }
        if findings.len() >= max_findings {
            findings_limit_reached = true;
            break;
        }
    }

    let mut causes = Vec::new();
    if root_reparse {
        causes.push("root junction/symlink not followed".to_owned());
    }
    if file_limit_reached {
        causes.push(format!("candidate-file ceiling {max_files} reached"));
    }
    if dir_limit_reached {
        causes.push(format!("directory ceiling {max_dirs} reached"));
    }
    if time_limit_reached {
        causes.push(format!("scan time limit {max_seconds}s reached"));
    }
    if findings_limit_reached {
        causes.push(format!("findings ceiling {max_findings} reached"));
    }
    if scan_incomplete {
        causes.push("files/directories could not be read".to_owned());
    }
    if oversized_files > 0 {
        causes.push(format!(
            "{oversized_files} files exceed {max_file_kb} KB/file"
        ));
    }
    let partial_scan = !causes.is_empty();
    let partial_cause = causes.join(" and ");

    let repo_state = get_repo_state_fingerprint(cwd);
    let fingerprint = short_hash(&format!(
        "{}|{}|{}|{}|{}|partial={}|dd={}",
        cwd.to_lowercase(),
        repo_state,
        signature_parts.join(";"),
        findings.join(";"),
        config_warnings.join(";"),
        partial_scan,
        deep_debug
    ));

    let state_dir = hookmaker_state_dir();
    if !always_report && let Some(ref sd) = state_dir {
        let sp = sd.join(format!(
            "TestPlanCheck-{}.json",
            short_hash(&normalize_path(cwd).to_lowercase())
        ));
        if let Ok(prev) = read_json_file(sp.to_string_lossy().into_owned())
            && prev.get("fingerprint").and_then(Value::as_str) == Some(fingerprint.as_str())
            && let Some(ticks_str) = prev.get("reportedUtcTicks").and_then(Value::as_str)
            && let Ok(ticks) = ticks_str.parse::<i64>()
        {
            let now_ticks = dotnet_utc_ticks_now();
            let elapsed_mins = (now_ticks - ticks) / 600_000_000;
            if elapsed_mins < cooldown_minutes {
                return silent_output(event_name, client);
            }
        }
        let doc = json!({
            "fingerprint": fingerprint,
            "reportedUtcTicks": dotnet_utc_ticks_now().to_string(),
            "reportedUtc": Utc::now().to_rfc3339(),
        });
        let _ = write_json_file_atomic(doc, sp.to_string_lossy().into_owned());
    }

    let mut lines = vec![
        "Test-Plan-Check: advisory; global-test-rules.md FULL. Hook runs/edits nothing.".to_owned(),
        "- Bound wall + idle/no-progress; no blind sleeps (use signal/readiness/bounded poll).".to_owned(),
        "- Workers max(2,min(8,cores-2)); no nesting; reap owned tree/temp/state.".to_owned(),
        "- Discover suites dynamically; map every suite to CI; CPU!=hang (kill on bound/stall).".to_owned(),
        "- One final exact pushed-SHA hosted CI batch: public GitHub Actions (GitHub-hosted); private Linux sengi.run and Windows circleci.com. If a provider cannot run, ask the operator. Billing is not local approval.".to_owned(),
        "- Local CI, tests and builds (including debug/release Cargo) require explicit repository/task consent. Debug tests plus Clippy once left 24.16 GB in target/. Cache-free: cargo fmt --check, git diff --check. No bare cargo clean; use --workspace or -p, --dry-run first. ONE binary in <project>/bin/.".to_owned(),
        "- CI coverage: >85% on code repos (honest measurement without padding or excluding core logic; non-code repos N/A).".to_owned(),
        "- Optimization needs before/after timings in .ai/TESTING_NOTES.md; bg needs PID+start + reaper.".to_owned(),
    ];
    if let Some(cov_note) = inspect_ci_coverage_status(cwd) {
        lines.push(format!("- {cov_note}"));
    }
    if deep_debug {
        lines.push(String::new());
        lines.push("::deep-debug: regression/real fixture per defect; rerun failures; bounds, worker cap, no blind sleeps, cleanup, invariants, Ponytail once, UTF-8 logs, every Test-*.ps1 -> CI.".to_owned());
    }
    if !findings.is_empty() {
        lines.push(String::new());
        lines.push("Observed file:line (source-confirm first):".to_owned());
        for f in &findings {
            lines.push(format!("- {f}"));
        }
    }
    if partial_scan {
        lines.push(String::new());
        lines.push(format!("PARTIAL: {partial_cause}; sample only."));
    }
    for w in &config_warnings {
        lines.push(format!("Test-Plan-Check .env: {w}"));
    }

    let timing_baselines = count_timing_baselines(cwd, state_dir.as_deref());
    if timing_baselines > 0 {
        lines.push(String::new());
        lines.push(format!(
            "- Local timing baselines: {timing_baselines} commands. Compare median/same workers; investigate slowdowns."
        ));
    }
    lines.push(String::new());
    lines.push(format!("Silent on unchanged state or {cooldown_minutes}m."));

    message_output(
        event_name,
        HookResultKind::Advisory,
        "Test-Plan-Check",
        lines.join("\n"),
        client,
    )
}

fn dotnet_utc_ticks_now() -> i64 {
    const UNIX_EPOCH_TICKS: i64 = 621_355_968_000_000_000;
    let ms = Utc::now().timestamp_millis();
    UNIX_EPOCH_TICKS + ms * 10_000
}

fn runner_project_key(path: &str) -> String {
    sha256_hex(path.to_lowercase().as_bytes())[..12].to_owned()
}

fn count_timing_baselines(cwd: &str, state_dir: Option<&Path>) -> usize {
    let Some(sd) = state_dir else {
        return 0;
    };
    if !sd.is_dir() {
        return 0;
    }
    let k1 = runner_project_key(cwd);
    let k2 = runner_project_key(&normalize_path(cwd));
    let Ok(rd) = fs::read_dir(sd) else {
        return 0;
    };
    let mut count = 0usize;
    for entry in rd.filter_map(Result::ok) {
        let name = entry.file_name().to_string_lossy().into_owned();
        if !(name.starts_with(&format!("TestTiming-{k1}-"))
            || name.starts_with(&format!("TestTiming-{k2}-")))
            || !name.ends_with(".json")
        {
            continue;
        }
        let Ok(doc) = read_json_file(entry.path().to_string_lossy().into_owned()) else {
            continue;
        };
        let pk = doc.get("projectKey").and_then(Value::as_str).unwrap_or("");
        if pk != k1 && pk != k2 {
            continue;
        }
        let ok_count = doc
            .get("samples")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .filter(|s| s.get("outcome").and_then(Value::as_str) == Some("ok"))
                    .count()
            })
            .unwrap_or(0);
        if ok_count >= TIMING_MIN_BASELINE {
            count += 1;
        }
    }
    count
}

fn has_word_boundary_match(haystack: &str, needle: &str) -> bool {
    let Ok(re) = Regex::new(&format!("(?i){}", regex::escape(needle))) else {
        return false;
    };
    let bytes = haystack.as_bytes();
    re.find_iter(haystack).any(|m| {
        let before_ok = m.start() == 0
            || !(bytes[m.start() - 1].is_ascii_alphanumeric()
                || bytes[m.start() - 1] == b'_'
                || bytes[m.start() - 1] == b'-');
        let after_ok = m.end() == bytes.len()
            || !(bytes[m.end()].is_ascii_alphanumeric()
                || bytes[m.end()] == b'_'
                || bytes[m.end()] == b'-');
        before_ok && after_ok
    })
}

fn inspect_ci_coverage_status(cwd: &str) -> Option<String> {
    let root = Path::new(cwd);
    let is_code_repo = [
        "Cargo.toml",
        "package.json",
        "pyproject.toml",
        "go.mod",
        "pom.xml",
        "build.gradle",
        "build.gradle.kts",
    ]
    .iter()
    .any(|f| root.join(f).is_file())
        || root.join("src").is_dir()
        || fs::read_dir(root)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| {
                e.path()
                    .extension()
                    .and_then(|x| x.to_str())
                    .is_some_and(|x| {
                        x.eq_ignore_ascii_case("sln") || x.eq_ignore_ascii_case("csproj")
                    })
            });
    if !is_code_repo {
        return None;
    }
    let wf_dir = root.join(".github").join("workflows");
    if !wf_dir.is_dir() {
        return Some(
            "CI coverage: >85% check missing (.github/workflows not found on code repo)."
                .to_owned(),
        );
    }
    let re_cov = Regex::new(
        r"(?i)\b(?:llvm-cov|tarpaulin|grcov|pytest-cov|cov-fail-under|coverage|c8|istanbul|jacoco|lcov|coverlet|dotcover)\b|--cov\b|-cover\b",
    )
    .ok()?;
    let re_thresh = Regex::new(
        r"(?i)(?:--fail-under(?:-lines)?|--cov-fail-under|fail-under|cov-threshold|coverage[_-]threshold)\s*[=:]\s*(\d{1,3}(?:\.\d+)?)",
    )
    .ok()?;

    let mut saw_workflow = false;
    let mut saw_coverage = false;
    let mut low_threshold: Option<(String, f64)> = None;
    for entry in fs::read_dir(&wf_dir).ok()?.flatten().take(20) {
        let path = entry.path();
        let is_yaml = path
            .extension()
            .and_then(|x| x.to_str())
            .is_some_and(|x| x.eq_ignore_ascii_case("yml") || x.eq_ignore_ascii_case("yaml"));
        if !is_yaml || !path.is_file() {
            continue;
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        if meta.len() > 65_536 {
            continue;
        }
        let Ok(text) = fs::read_to_string(&path) else {
            continue;
        };
        saw_workflow = true;
        if re_cov.is_match(&text) {
            saw_coverage = true;
        }
        if let Some(val) = re_thresh
            .captures_iter(&text)
            .filter_map(|c| c.get(1).and_then(|m| m.as_str().parse::<f64>().ok()))
            .find(|&n| n < 85.0)
        {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            low_threshold = Some((name, val));
        }
    }
    if let Some((name, val)) = low_threshold {
        return Some(format!(
            "CI coverage: {name} threshold {val}% < 85% (raise to >85%)."
        ));
    }
    if saw_workflow && !saw_coverage {
        return Some(
            "CI coverage: >85% missing from .github/workflows/*.yml (add real coverage reporting or mark non-code N/A)."
                .to_owned(),
        );
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_missing_or_low_ci_coverage_thresholds_on_code_repos() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("Cargo.toml"), "[package]\nname=\"demo\"\n").unwrap();
        let wf_dir = dir.path().join(".github/workflows");
        fs::create_dir_all(&wf_dir).unwrap();
        fs::write(wf_dir.join("ci.yml"), "name: CI\nrun: cargo test\n").unwrap();
        let missing = inspect_ci_coverage_status(&dir.path().to_string_lossy()).unwrap();
        assert!(missing.contains(">85%"), "{missing}");

        fs::write(
            wf_dir.join("ci.yml"),
            "run: cargo llvm-cov --fail-under-lines=70\n",
        )
        .unwrap();
        let low = inspect_ci_coverage_status(&dir.path().to_string_lossy()).unwrap();
        assert!(low.contains("70%") && low.contains("< 85%"), "{low}");

        fs::write(
            wf_dir.join("ci.yml"),
            "run: cargo llvm-cov --fail-under-lines=86\n",
        )
        .unwrap();
        assert!(inspect_ci_coverage_status(&dir.path().to_string_lossy()).is_none());
    }
}

#[cfg(test)]
#[path = "../tests/coverage_cases/plan_check.rs"]
mod coverage_plan_check;
