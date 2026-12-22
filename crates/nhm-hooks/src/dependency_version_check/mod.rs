//! Port of `hooks/Dependency-Version-Check/` (`Dependency-Version-Check.ps1` + `_pythonscope.ps1`).

mod python_scope;

pub use python_scope::{get_normalized_python_name, get_requirement_name};

use crate::ci_status_check::api::capture_command;
use nhm_core::budget::HookDeadline;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

use nhm_core::clock::Utc;
use nhm_core::hash::short_hash;
use nhm_core::paths::resolve_real_directory_path;
use nhm_protocol::client::{ClientId, HookInput, HookOutput, HookResultKind};
use nhm_protocol::scope::{
    AdvisoryWalkOptions, get_advisory_project_files, get_hook_excluded_dirs,
};
use regex::Regex;
use serde_json::Value;

use crate::common::{
    hookmaker_state_dir, message_output, read_hook_env_for, rel_unix_dir, silent_output,
};

use python_scope::{
    find_project_python, get_declared_python_packages, read_cached_state, update_classification,
};

const HOOK_NAME: &str = "Dependency-Version-Check";
const DECISION_LINE: &str = "Dependency decisions: <name>=update|keep|defer (<reason>) (or \"Dependency decisions: none - <reason>\")";

static ACTION_USES: std::sync::LazyLock<Option<Regex>> = std::sync::LazyLock::new(|| {
    Regex::new(r#"(?im)^[ \t]*-?[ \t]*uses[ \t]*:[ \t]*["']?([^\s"'#@]+)@([^\s"'#]+)["']?[ \t]*(?:#[^\r\n]*)?$"#).ok()
});

fn action_release_major(reference: &str) -> Option<u32> {
    if reference.len() == 40 && reference.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let digits = reference
        .strip_prefix('v')
        .or_else(|| reference.strip_prefix('V'))
        .unwrap_or(reference);
    let parts: Vec<_> = digits.split('.').collect();
    if parts.is_empty()
        || parts.len() > 3
        || parts
            .iter()
            .any(|part| part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    parts[0].parse().ok()
}

/// Executes `Dependency-Version-Check` for the supplied hook input and resolved client.
pub fn execute(input: &HookInput, client: Option<ClientId>) -> HookOutput {
    let raw_event = input.hook_event_name.as_deref().unwrap_or("").trim();
    let event_name = if raw_event.is_empty() {
        "SessionStart"
    } else {
        raw_event
    };
    if !matches!(
        event_name,
        "SessionStart" | "UserPromptSubmit" | "Stop" | "SubagentStop"
    ) {
        return silent_output(event_name, client);
    }
    let closing = matches!(event_name, "Stop" | "SubagentStop");
    if closing && input.stop_hook_active.unwrap_or(false) {
        return silent_output(event_name, client);
    }
    let raw_cwd = input.cwd_str();
    if raw_cwd.trim().is_empty() || !Path::new(raw_cwd).is_dir() {
        return silent_output(event_name, client);
    }
    let cwd = resolve_real_directory_path(raw_cwd);
    let config = read_hook_env_for(HOOK_NAME);
    if closing && config.get("CLOSING_REMINDER").map(|s| s.trim()) == Some("0") {
        return silent_output(event_name, client);
    }

    let cooldown_minutes = config
        .get("COOLDOWN_MINUTES")
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|&v| (0..=10080).contains(&v))
        .unwrap_or(10080);
    let max_findings = config
        .get("MAX_FINDINGS")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&v| (1..=1000).contains(&v))
        .unwrap_or(12);

    let root_path = Path::new(&cwd);
    let deadline = HookDeadline::from_timeout_seconds(
        crate::common::runtime_timeout(HOOK_NAME).unwrap_or(60),
        5,
    );

    let excluded = get_hook_excluded_dirs(&["logs", ".cross-project-sync"]);
    let excl_refs: Vec<&str> = excluded.iter().map(String::as_str).collect();
    let discovery =
        get_advisory_project_files(root_path, &excl_refs, AdvisoryWalkOptions::default());
    if !discovery.complete {
        let kind = if closing {
            HookResultKind::Advisory
        } else {
            HookResultKind::Context
        };
        let msg = format!(
            "DEPENDENCY VERSION CHECK: partial discovery ({}); scope UNKNOWN.",
            discovery.reasons.join(", ")
        );
        return message_output(event_name, kind, HOOK_NAME, msg, client);
    }

    let mut manifest_paths: BTreeMap<&'static str, Vec<PathBuf>> = BTreeMap::new();
    let mut manifest_files: BTreeSet<PathBuf> = BTreeSet::new();
    let mut dockerfiles: Vec<PathBuf> = Vec::new();

    for file in discovery.files {
        let Some(name) = file.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        let parent = file.parent().unwrap_or(root_path).to_path_buf();
        if matches!(
            name,
            "package-lock.json"
                | "npm-shrinkwrap.json"
                | "Cargo.lock"
                | "go.sum"
                | "Pipfile.lock"
                | "composer.lock"
                | "Gemfile.lock"
                | "bun.lockb"
        ) {
            manifest_files.insert(file.clone());
        }
        let eco = match name {
            "package.json" => Some("npm"),
            "pnpm-lock.yaml" => Some("pnpm"),
            "yarn.lock" => Some("yarn"),
            "bun.lock" | "bun.lockb" => Some("bun"),
            n if n.starts_with("requirements") && n.ends_with(".txt") => Some("pip"),
            "Pipfile" => Some("pip"),
            "poetry.lock" => Some("poetry"),
            "uv.lock" => Some("uv"),
            "pyproject.toml" => {
                if !parent.join("poetry.lock").is_file() && !parent.join("uv.lock").is_file() {
                    Some("pip")
                } else {
                    None
                }
            }
            "go.mod" => Some("go"),
            "Cargo.toml" => Some("cargo"),
            n if n.ends_with(".csproj")
                || n.ends_with(".fsproj")
                || n.ends_with(".vbproj")
                || n == "global.json" =>
            {
                Some("nuget")
            }
            "pom.xml" => Some("maven"),
            "build.gradle" | "build.gradle.kts" => Some("gradle"),
            "composer.json" => Some("composer"),
            "Gemfile" => Some("bundler"),
            n if n.starts_with("Dockerfile") => {
                dockerfiles.push(file.clone());
                None
            }
            _ => None,
        };
        if let Some(e) = eco {
            manifest_paths.entry(e).or_default().push(parent);
            manifest_files.insert(file);
        }
    }

    for dirs in manifest_paths.values_mut() {
        dirs.sort();
        dirs.dedup();
        for dir in dirs.iter() {
            for name in [
                "package-lock.json",
                "npm-shrinkwrap.json",
                "Cargo.lock",
                "go.sum",
                "Pipfile.lock",
                "composer.lock",
                "Gemfile.lock",
                "bun.lockb",
                "pnpm-lock.yaml",
                "yarn.lock",
                "uv.lock",
                "poetry.lock",
            ] {
                let path = dir.join(name);
                if fs::symlink_metadata(&path).is_ok() {
                    manifest_files.insert(path);
                }
            }
        }
    }
    let workflows_dir = root_path.join(".github").join("workflows");
    let mut workflow_files: Vec<PathBuf> = Vec::new();
    if let Ok(entries) = fs::read_dir(&workflows_dir) {
        for p in entries.flatten().map(|e| e.path()) {
            if p.is_file()
                && p.extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| matches!(e, "yml" | "yaml"))
            {
                workflow_files.push(p);
            }
        }
        workflow_files.sort();
    }

    let runtime_pins: Vec<PathBuf> = [".nvmrc", ".node-version", ".python-version", "runtime.txt"]
        .iter()
        .map(|f| root_path.join(f))
        .filter(|p| p.is_file())
        .collect();

    if manifest_paths.is_empty()
        && workflow_files.is_empty()
        && dockerfiles.is_empty()
        && runtime_pins.is_empty()
    {
        return silent_output(event_name, client);
    }

    let mut fp_parts: Vec<String> = Vec::new();
    for (eco, dirs_list) in &manifest_paths {
        let mut sorted: Vec<String> = dirs_list
            .iter()
            .map(|d| d.to_string_lossy().into_owned())
            .collect();
        sorted.sort();
        for d in sorted {
            fp_parts.push(format!("{eco}|{d}"));
        }
    }
    for f in &manifest_files {
        if deadline.is_exhausted() || nhm_protocol::scope::is_reparse_or_symlink(f) {
            return message_output(
                event_name,
                HookResultKind::Advisory,
                HOOK_NAME,
                format!(
                    "DEPENDENCY VERSION CHECK: manifest inspection incomplete: {}",
                    f.display()
                ),
                client,
            );
        }
        let mut bytes = Vec::new();
        if fs::File::open(f)
            .and_then(|file| file.take(4_194_305).read_to_end(&mut bytes))
            .is_err()
            || bytes.len() > 4_194_304
        {
            return message_output(
                event_name,
                HookResultKind::Advisory,
                HOOK_NAME,
                format!(
                    "DEPENDENCY VERSION CHECK: manifest evidence unavailable: {}",
                    f.display()
                ),
                client,
            );
        }
        fp_parts.push(format!(
            "manifest|{}|{}",
            f.display(),
            nhm_core::hash::sha256_hex(&bytes)
        ));
    }
    for wf in &workflow_files {
        if let Ok(txt) = fs::read_to_string(wf) {
            fp_parts.push(format!("workflow|{}|{}", wf.display(), short_hash(&txt)));
        }
    }
    for rp in &runtime_pins {
        if let Ok(txt) = fs::read_to_string(rp) {
            fp_parts.push(format!("runtimepin|{}|{}", rp.display(), short_hash(&txt)));
        }
    }
    dockerfiles.sort();
    for df in &dockerfiles {
        if let Ok(txt) = fs::read_to_string(df) {
            fp_parts.push(format!("dockerfile|{}|{}", df.display(), short_hash(&txt)));
        }
    }
    let fingerprint = short_hash(&fp_parts.join("|"));
    let cwd_hash = short_hash(&cwd.to_ascii_lowercase());
    let state_dir = hookmaker_state_dir();
    let state_path = state_dir
        .as_ref()
        .map(|d| d.join(format!("DependencyVersionCheck-{cwd_hash}.txt")));
    let cached = state_path.as_deref().and_then(read_cached_state);

    if closing {
        let Some(c) =
            cached.filter(|c| c.fingerprint == fingerprint && !c.report.trim().is_empty())
        else {
            return silent_output(event_name, client);
        };
        let line_re = Regex::new(r"\[(patch|minor|major|prerelease|EOL|unknown)\]\s*$").ok();
        let finding_lines: Vec<&str> = c
            .report
            .lines()
            .filter(|l| l.starts_with("- ") && line_re.as_ref().is_some_and(|re| re.is_match(l)))
            .collect();
        if finding_lines.is_empty() {
            return silent_output(event_name, client);
        }
        let session_id = input.session_id.as_deref().unwrap_or("");
        let close_fp = short_hash(&format!(
            "{session_id}|{event_name}|{fingerprint}|{}",
            finding_lines.len()
        ));
        if let Some(ref dir) = state_dir {
            let cpath = dir.join(format!("DependencyVersionCheck-close-{cwd_hash}.txt"));
            if let Ok(prev) = fs::read_to_string(&cpath)
                && prev.trim() == close_fp
            {
                return silent_output(event_name, client);
            }
            let _ = fs::create_dir_all(dir);
            let _ = fs::write(&cpath, &close_fp);
        }
        let urgent_count = finding_lines
            .iter()
            .filter(|l| l.ends_with("[EOL]") || l.ends_with("[major]"))
            .count();
        let mut close_lines = vec![format!(
            "DEPENDENCY VERSION CHECK: {} earlier findings need decisions:",
            finding_lines.len()
        )];
        for l in finding_lines.iter().take(max_findings) {
            close_lines.push((*l).to_owned());
        }
        if urgent_count > 0 {
            close_lines.push(format!(
                "{urgent_count} EOL/old-major: explicit retain reason required."
            ));
        }
        close_lines.push(format!("One line/finding: {DECISION_LINE}"));
        close_lines.push(
            "Unanswered=UNREVIEWED RISK. BEFORE decisions: global-environment-rules.md FULL."
                .to_owned(),
        );
        return message_output(
            event_name,
            HookResultKind::Advisory,
            HOOK_NAME,
            close_lines.join("\n"),
            client,
        );
    }

    if event_name == "UserPromptSubmit" {
        let prompt = input.prompt.as_deref().unwrap_or("");
        let dep_prompt = Regex::new(
            r"(?i)\b(add|introduce|adopt|install|upgrade|replace|modernize|switch to|migrate to)\b.{0,40}\b(dependency|dependencies|package|library|libraries|framework|runtime|sdk|build tool|cli|action|docker image|base image)\b|\b(create|start|scaffold|bootstrap)\b.{0,20}\b(project|app|application|repo|repository)\b.{0,20}\bfrom scratch\b|\bnew feature\b",
        )
        .ok()
        .is_some_and(|re| re.is_match(prompt));
        let mut parts = Vec::new();
        if dep_prompt {
            parts.push("BEFORE dependency/runtime/tool/Action/image changes: global-environment-rules.md FULL; latest compatible STABLE/pin+lock.".to_owned());
        }
        if let Some(c) =
            cached.filter(|c| c.fingerprint == fingerprint && !c.report.trim().is_empty())
        {
            parts.push(c.report);
        }
        if parts.is_empty() {
            return silent_output(event_name, client);
        }
        return message_output(
            event_name,
            HookResultKind::Context,
            HOOK_NAME,
            parts.join("\n\n"),
            client,
        );
    }

    if let Some(ref c) = cached
        && c.fingerprint == fingerprint
        && !c.report.contains("Incomplete (UNKNOWN != fine):")
        && let Ok(dt) = Utc::parse_from_rfc3339(&c.checked_iso)
        && (Utc::now() - dt).as_mins() < cooldown_minutes
    {
        if c.report.trim().is_empty() {
            return silent_output(event_name, client);
        }
        return message_output(
            event_name,
            HookResultKind::Context,
            HOOK_NAME,
            c.report.clone(),
            client,
        );
    }

    let mut findings: Vec<String> = Vec::new();
    let mut incomplete: BTreeSet<String> = BTreeSet::new();

    if let Some(npm_dirs) = manifest_paths.get("npm") {
        if npm_dirs.len() > 3 {
            incomplete.insert(format!(
                "npm: {} inventory roots omitted",
                npm_dirs.len() - 3
            ));
        }
        for dir in npm_dirs.iter().take(3) {
            let mut cmd = Command::new(if cfg!(windows) { "npm.cmd" } else { "npm" });
            cmd.current_dir(dir).args(["outdated", "--json"]);
            let (_, mut code, mut txt) =
                capture_command(&mut cmd, deadline.remaining_seconds().min(15), 1_048_576);
            if cfg!(windows) && code == 127 {
                let (_, rc, output) = capture_command(
                    Command::new("npm")
                        .current_dir(dir)
                        .args(["outdated", "--json"]),
                    deadline.remaining_seconds().min(15),
                    1_048_576,
                );
                code = rc;
                txt = output;
            }
            let parsed = serde_json::from_str::<Value>(&txt);
            if code <= 1
                && let Ok(Value::Object(map)) = parsed
            {
                for (name, pkg) in map {
                    let cur = pkg
                        .get("current")
                        .and_then(Value::as_str)
                        .unwrap_or("(not installed)");
                    let Some(latest) = pkg
                        .get("latest")
                        .and_then(Value::as_str)
                        .filter(|v| !v.is_empty())
                    else {
                        incomplete.insert(format!(
                            "npm {}: malformed inventory",
                            rel_unix_dir(dir, root_path)
                        ));
                        continue;
                    };
                    let cls = update_classification(cur, latest);
                    findings.push(format!(
                        "npm {}: {name} {cur} -> {latest} [{cls}]",
                        rel_unix_dir(dir, root_path)
                    ));
                }
            } else {
                incomplete.insert(format!(
                    "npm {}: inventory incomplete (exit {code})",
                    rel_unix_dir(dir, root_path)
                ));
            }
        }
    }

    if let Some(pip_dirs) = manifest_paths.get("pip") {
        let omitted = pip_dirs.iter().filter(|dir| *dir != root_path).count();
        if omitted > 0 {
            incomplete.insert(format!("Python: {omitted} nested inventory roots omitted"));
        }
        if let Some(py) = find_project_python(root_path, &config) {
            let (ok, code, txt) = capture_command(
                Command::new(&py).args(["-m", "pip", "list", "--outdated", "--format=json"]),
                deadline.remaining_seconds().min(15),
                1_048_576,
            );
            if !ok {
                incomplete.insert(format!("Python (pip) inventory incomplete (exit {code})"));
            } else if let Ok(Value::Array(items)) = serde_json::from_str::<Value>(&txt) {
                if !items.is_empty() {
                    let (declared, unreadable) = get_declared_python_packages(root_path);
                    if !unreadable.is_empty() {
                        incomplete.insert(format!(
                            "Python declarations UNKNOWN: {}.",
                            unreadable.join(", ")
                        ));
                    }
                    let in_scope = if !declared.is_empty() {
                        match python_scope::expand_python_closure_bounded(
                            &py,
                            &declared,
                            deadline.remaining_seconds().min(10),
                        ) {
                            Some(set) => set,
                            None => {
                                incomplete.insert(
                                    "Python transitive closure unavailable; showing declared only."
                                        .to_owned(),
                                );
                                declared
                            }
                        }
                    } else {
                        if unreadable.is_empty() {
                            incomplete.insert("Python manifests unparseable.".to_owned());
                        }
                        HashSet::new()
                    };
                    for item in items {
                        let Some(name) = item
                            .get("name")
                            .and_then(Value::as_str)
                            .filter(|name| !name.is_empty())
                        else {
                            incomplete.insert("Python (pip): malformed inventory row.".to_owned());
                            continue;
                        };
                        if !in_scope.contains(&get_normalized_python_name(name)) {
                            continue;
                        }
                        let ver = item.get("version").and_then(Value::as_str).unwrap_or("");
                        let latest = item
                            .get("latest_version")
                            .and_then(Value::as_str)
                            .unwrap_or("");
                        if ver.is_empty() || latest.is_empty() {
                            incomplete
                                .insert("Python (pip): malformed version evidence.".to_owned());
                            continue;
                        }
                        let cls = update_classification(ver, latest);
                        findings.push(format!("pip: {name} {ver} -> {latest} [{cls}]"));
                    }
                }
            } else {
                incomplete
                    .insert("Python (pip): bad `pip list --outdated --format=json`.".to_owned());
            }
        } else {
            incomplete.insert(
                "Python/no venv: PATH!=project. Use venv or .env PYTHON_EXECUTABLE=<path>."
                    .to_owned(),
            );
        }
    }

    let hints = [
        ("poetry", "poetry show --outdated --format=json"),
        ("uv", "uv pip list --outdated --format json"),
        ("pnpm", "pnpm outdated --format json"),
        ("yarn", "yarn outdated / upgrade-interactive"),
        ("bun", "bun outdated"),
        (
            "nuget",
            "dotnet list package --outdated --format json --output-version 1",
        ),
        ("maven", "mvn versions:display-dependency-updates"),
        ("gradle", "./gradlew dependencyUpdates"),
        (
            "cargo",
            "cargo outdated --format json (cargo-outdated required)",
        ),
        ("composer", "composer outdated --format=json"),
        ("bundler", "bundle outdated"),
    ];
    for (eco, cmd) in hints {
        if manifest_paths.contains_key(eco) {
            incomplete.insert(format!("{eco} UNCHECKED; run `{cmd}`."));
        }
    }

    if let Some(go_dirs) = manifest_paths.get("go") {
        if go_dirs.len() > 3 {
            incomplete.insert(format!("Go: {} inventory roots omitted", go_dirs.len() - 3));
        }
        static RE_GO_MOD: std::sync::LazyLock<Option<Regex>> =
            std::sync::LazyLock::new(|| Regex::new(r"^(\S+)\s+(\S+)\s+\[(\S+)\]$").ok());
        for dir in go_dirs.iter().take(3) {
            let (ok, code, txt) = capture_command(
                Command::new("go")
                    .current_dir(dir)
                    .args(["list", "-u", "-m", "all"]),
                deadline.remaining_seconds().min(15),
                1_048_576,
            );
            if !ok {
                incomplete.insert(format!(
                    "Go {}: inventory incomplete (exit {code})",
                    rel_unix_dir(dir, root_path)
                ));
                continue;
            }
            if let Some(re) = RE_GO_MOD.as_ref() {
                for line in txt.lines() {
                    if let Some(caps) = re.captures(line) {
                        let cls = update_classification(&caps[2], &caps[3]);
                        findings.push(format!(
                            "go {}: {} {} -> {} [{cls}]",
                            rel_unix_dir(dir, root_path),
                            &caps[1],
                            &caps[2],
                            &caps[3]
                        ));
                    }
                }
            }
        }
    }

    let action_min: &[(&str, u32)] = &[
        ("actions/checkout", 3),
        ("actions/setup-node", 3),
        ("actions/setup-python", 4),
        ("actions/setup-dotnet", 3),
        ("actions/cache", 3),
        ("actions/upload-artifact", 3),
        ("actions/download-artifact", 3),
        ("docker/build-push-action", 5),
        ("docker/login-action", 2),
        ("docker/setup-buildx-action", 2),
        ("cloudflare/wrangler-action", 2),
    ];
    if let Some(uses_re) = ACTION_USES.as_ref() {
        for wf in &workflow_files {
            if let Ok(txt) = fs::read_to_string(wf) {
                let wname = wf.file_name().and_then(|n| n.to_str()).unwrap_or("");
                for caps in uses_re.captures_iter(&txt) {
                    if let Some(major) = action_release_major(&caps[2])
                        && action_min.iter().any(|&(a, m)| a == &caps[1] && major < m)
                    {
                        findings.push(format!(
                            "github-actions {wname}: {}@v{major} old major; verify latest [major]",
                            &caps[1]
                        ));
                    }
                }
            }
        }
    }

    for pin in [".nvmrc", ".node-version"] {
        if let Ok(ver) = fs::read_to_string(root_path.join(pin)) {
            let trimmed = ver.trim().trim_start_matches('v');
            if let Ok(major) = trimmed.split('.').next().unwrap_or("").parse::<u32>()
                && matches!(major, 10 | 12 | 14 | 16)
            {
                findings.push(format!(
                    "runtime pin {pin}: Node {trimmed} known end-of-life major [EOL]"
                ));
            }
        }
    }
    if let Some(npm_dirs) = manifest_paths.get("npm") {
        static RE_NODE_MAJOR: std::sync::LazyLock<Option<Regex>> =
            std::sync::LazyLock::new(|| Regex::new(r"(\d+)").ok());
        for dir in npm_dirs {
            if let Ok(txt) = fs::read_to_string(dir.join("package.json"))
                && let Ok(val) = serde_json::from_str::<Value>(&txt)
                && let Some(en) = val
                    .get("engines")
                    .and_then(|e| e.get("node"))
                    .and_then(Value::as_str)
                && let Some(caps) = RE_NODE_MAJOR.as_ref().and_then(|re| re.captures(en))
                && let Ok(major) = caps[1].parse::<u32>()
                && matches!(major, 10 | 12 | 14 | 16)
            {
                findings.push(format!(
                    "runtime pin {}/package.json engines.node: {en} permits end-of-life Node major [EOL]",
                    rel_unix_dir(dir, root_path)
                ));
            }
        }
    }
    static RE_PY_PIN: std::sync::LazyLock<Option<Regex>> =
        std::sync::LazyLock::new(|| Regex::new(r"(\d+\.\d+)").ok());
    for py_pin in [".python-version", "runtime.txt"] {
        if let Ok(txt) = fs::read_to_string(root_path.join(py_pin))
            && let Some(caps) = RE_PY_PIN.as_ref().and_then(|re| re.captures(&txt))
            && matches!(&caps[1], "2.7" | "3.5" | "3.6" | "3.7" | "3.8")
        {
            findings.push(format!(
                "runtime pin {py_pin}: Python {} known end-of-life [EOL]",
                &caps[1]
            ));
        }
    }

    let docker_eol = [
        "node:14",
        "node:16",
        "node:18",
        "python:3.7",
        "python:3.8",
        "ubuntu:18.04",
        "ubuntu:16.04",
        "debian:9",
        "debian:10",
        "debian:stretch",
        "debian:buster",
    ];
    if let Ok(from_re) = Regex::new(r"(?im)^\s*FROM\s+([^\s]+)") {
        for df in &dockerfiles {
            if let Ok(txt) = fs::read_to_string(df) {
                let rel = df
                    .strip_prefix(root_path)
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
                    .unwrap_or_else(|_| df.to_string_lossy().into_owned());
                for caps in from_re.captures_iter(&txt) {
                    let img = &caps[1];
                    if img.eq_ignore_ascii_case("scratch") {
                        continue;
                    }
                    if img.ends_with(":latest") || !img.contains(':') {
                        findings.push(format!(
                            "docker {rel}: {img} floating/untagged (:latest) [unknown]"
                        ));
                        continue;
                    }
                    if docker_eol
                        .iter()
                        .any(|&eol| img == eol || img.starts_with(&format!("{eol}-")))
                    {
                        findings.push(format!("docker {rel}: {img} known end-of-life base [EOL]"));
                    }
                }
            }
        }
    }

    let mut report_lines: Vec<String> = Vec::new();
    if !findings.is_empty() {
        report_lines.push(format!("DEPENDENCY VERSION CHECK ({cwd}):"));
        for f in findings.iter().take(max_findings) {
            report_lines.push(format!("- {f}"));
        }
        if findings.len() > max_findings {
            report_lines.push(format!(
                "- (+{} more; MAX_FINDINGS={max_findings})",
                findings.len() - max_findings
            ));
        }
    }
    if !incomplete.is_empty() {
        if report_lines.is_empty() {
            report_lines.push(format!("DEPENDENCY VERSION CHECK ({cwd}):"));
        }
        report_lines.push("Incomplete (UNKNOWN != fine):".to_owned());
        for i in &incomplete {
            report_lines.push(format!("- {i}"));
        }
    }
    if !report_lines.is_empty() {
        report_lines.push("Verify releases/breaks/runtime/peers/advisories; latest compatible STABLE, no default prerelease.".to_owned());
        report_lines.push(
            "Per finding: update+lock+real checks, keep(reason), defer(blocker); silence!=review."
                .to_owned(),
        );
        report_lines.push("Small verified batches; majors need break review.".to_owned());
        report_lines.push("[EOL]/old major retain reason.".to_owned());
        report_lines.push(format!("Final standalone: {DECISION_LINE}"));
        report_lines.push("Hook never edits/upgrades/blocks.".to_owned());
    }

    let report = report_lines.join("\n");
    if let Some(ref sp) = state_path {
        if let Some(parent) = sp.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let body = format!("{fingerprint}\n{}\n{report}", Utc::now().to_rfc3339());
        let _ = fs::write(sp, body);
    }
    if report_lines.is_empty() {
        return silent_output(event_name, client);
    }
    message_output(
        event_name,
        HookResultKind::Context,
        HOOK_NAME,
        report,
        client,
    )
}

#[cfg(test)]
#[path = "../../tests/coverage_cases/dep_fleet.rs"]
mod fleet_regressions;
