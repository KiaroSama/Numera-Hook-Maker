use crate::common::{IsolatedEnv, NhlOutput, git_commit_all, init_git_repo};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::Command;

const HOOK: &str = "Utf8-Encoding-Check";
const LEGACY: [u8; 6] = [0xff, 0xfe, b'A', 0, b'B', 0];

fn configure(env: &IsolatedEnv, contents: &str) {
    let dir = env.tool_root.join("hooks").join(HOOK);
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(".env"), contents).unwrap();
}

fn run(env: &IsolatedEnv, args: &[&str], stdin: &str) -> NhlOutput {
    env.run_with_env(
        args,
        stdin,
        None,
        &BTreeMap::from([("HOOKMAKER_ROOT", env.tool_root.to_str().unwrap())]),
    )
}

fn event(env: &IsolatedEnv, root: &Path, event: &str, session: &str) -> NhlOutput {
    let out = run(
        env,
        &["hook", HOOK, "--client", "claude"],
        &json!({
            "cwd": root,
            "session_id": session,
            "hook_event_name": event,
            "stop_hook_active": false,
        })
        .to_string(),
    );
    assert_eq!(out.code, 0, "{}\n{}", out.stdout, out.stderr);
    out
}

fn reports(env: &IsolatedEnv) -> Vec<Value> {
    fs::read_dir(env.local_app_data.join("HookMaker").join("state"))
        .unwrap()
        .filter_map(|entry| {
            let path = entry.unwrap().path();
            if path.extension()?.to_str()? != "json" {
                return None;
            }
            path.file_name()
                .unwrap()
                .to_string_lossy()
                .starts_with("Utf8EncodingCheck-")
                .then(|| serde_json::from_slice(&fs::read(path).unwrap()).unwrap())
        })
        .collect()
}

fn git(project: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(project)
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "{args:?}: {out:?}");
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

#[test]
fn utf8_baseline_tracks_each_project_and_recovers_after_conversion() {
    let env = IsolatedEnv::new();
    configure(&env, "UTF8_ADVISORY_ONLY=true\n");
    let other = env.root.join("other-workspace");
    fs::create_dir(&other).unwrap();
    fs::write(env.project.join("legacy.txt"), LEGACY).unwrap();
    fs::write(other.join("other.txt"), "درود\n").unwrap();

    let initial = event(&env, &env.project, "SessionStart", "primary");
    assert!(initial.stdout.contains("UTF-8 baseline advisory"));
    assert!(initial.stdout.contains("legacy.txt - UTF-16 LE"));
    assert!(
        event(&env, &other, "SessionStart", "secondary")
            .stdout
            .is_empty()
    );
    assert_eq!(reports(&env).len(), 2);

    assert!(
        event(&env, &env.project, "Stop", "primary")
            .stdout
            .is_empty()
    );
    fs::write(env.project.join("new.txt"), LEGACY).unwrap();
    let changed = event(&env, &env.project, "Stop", "primary");
    assert!(
        changed.stdout.contains("new.txt - UTF-16 LE"),
        "{:?}",
        changed.stdout
    );
    assert!(!changed.stdout.contains("legacy.txt"));
    assert_eq!(fs::read(env.project.join("new.txt")).unwrap(), LEGACY);
    assert!(
        event(&env, &env.project, "Stop", "primary")
            .stdout
            .is_empty()
    );
    assert!(event(&env, &other, "Stop", "secondary").stdout.is_empty());
    assert_eq!(
        reports(&env)
            .iter()
            .filter(|r| r["lastBlockFingerprint"] != "")
            .count(),
        1
    );

    fs::write(env.project.join("new.txt"), "Converted به UTF-8\n").unwrap();
    assert!(
        event(&env, &env.project, "Stop", "primary")
            .stdout
            .is_empty()
    );
    assert!(
        reports(&env)
            .iter()
            .all(|r| r["lastBlockFingerprint"] == "")
    );
    fs::write(env.project.join("new.txt"), LEGACY).unwrap();
    assert!(
        event(&env, &env.project, "Stop", "primary-after-conversion")
            .stdout
            .contains("new.txt")
    );
}

#[test]
fn utf8_baseline_persists_bom_binary_exception_and_oversized_distinctions() {
    let env = IsolatedEnv::new();
    configure(
        &env,
        "UTF8_MAX_FILE_KB=1\nUTF8_MAX_SCAN_SECONDS=broken\nUTF8_ADVISORY_ONLY=yes\n",
    );
    let p = &env.project;
    fs::write(p.join("bom.txt"), "\u{feff}متن\n").unwrap();
    fs::write(p.join("odd.PSD"), [0xff, 0x80, 0x82]).unwrap();
    fs::write(p.join("large.txt"), vec![b'x'; 1500]).unwrap();
    fs::write(p.join("legacy.txt"), LEGACY).unwrap();
    fs::create_dir(p.join("TARGET")).unwrap();
    fs::write(p.join("TARGET").join("generated.txt"), LEGACY).unwrap();
    let exception_doc = json!({"version":1,"exceptions":[
        {"path":"legacy.txt","encoding":"utf-16le","reason":"Documented legacy integration"},
        {"path":"placeholder.txt","encoding":"utf-16le","reason":"TODO"},
        {"path":"bad-encoding.txt","encoding":"unknown","reason":"Documented old format"}
    ]});
    fs::write(
        p.join(".utf8-encoding-exceptions.json"),
        format!("\u{feff}{exception_doc}"),
    )
    .unwrap();

    let out = event(&env, p, "SessionStart", "classification");
    assert!(out.stdout.contains("1 >UTF8_MAX_FILE_KB UNKNOWN"));
    for warning in [
        "UTF8_MAX_SCAN_SECONDS",
        "placeholder.txt",
        "bad-encoding.txt",
    ] {
        assert!(
            out.stdout.contains(warning),
            "missing {warning}: {}",
            out.stdout
        );
    }
    let report = reports(&env).pop().unwrap();
    let map: BTreeMap<_, _> = report["baseline"]["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r["p"].as_str().unwrap(), r["c"].as_str().unwrap()))
        .collect();
    assert_eq!(
        map,
        BTreeMap::from([
            (".utf8-encoding-exceptions.json", "utf8bom"),
            ("bom.txt", "utf8bom"),
            ("large.txt", "oversized"),
            ("legacy.txt", "excepted"),
            ("odd.PSD", "binary"),
        ])
    );
    assert_eq!(report["baseline"]["partial"], false);
}

#[test]
fn utf8_invalid_policy_and_file_ceiling_are_visible_without_modifying_input() {
    let env = IsolatedEnv::new();
    configure(&env, "UTF8_MAX_FILES=1\nUTF8_ADVISORY_ONLY=typo\n");
    for file in ["first.txt", "next.txt"] {
        fs::write(env.project.join(file), LEGACY).unwrap();
    }
    let start = event(&env, &env.project, "SessionStart", "policy");
    assert!(
        start.stdout.contains("file ceiling 1 reached"),
        "{}",
        start.stdout
    );
    assert!(
        start.stdout.contains("UTF8_ADVISORY_ONLY"),
        "{}",
        start.stdout
    );
    assert_eq!(reports(&env)[0]["baseline"]["partial"], true);
    assert_eq!(fs::read(env.project.join("first.txt")).unwrap(), LEGACY);
}

#[test]
fn utf8_git_discloses_unverified_staged_data_even_when_findings_are_truncated() {
    let env = IsolatedEnv::new();
    let p = &env.project;
    init_git_repo(p);
    fs::write(p.join("base.txt"), "base").unwrap();
    git_commit_all(p, "base");
    configure(
        &env,
        "UTF8_MAX_FILE_KB=1\nUTF8_MAX_FINDINGS=1\nUTF8_EXCEPTION_FILE=custom.json\n",
    );
    event(&env, p, "SessionStart", "staged");
    for file in ["a.txt", "b.txt"] {
        fs::write(p.join(file), LEGACY).unwrap();
    }
    fs::write(p.join("large.txt"), "z".repeat(1025)).unwrap();
    git(p, &["add", "--", "large.txt"]);
    fs::write(p.join("large.txt"), "small").unwrap();
    let stop = event(&env, p, "Stop", "staged");
    for expected in [
        "(+1 more)",
        "UNVERIFIED",
        "large.txt staged >UTF8_MAX_FILE_KB",
        "custom.json",
    ] {
        assert!(
            stop.stdout.contains(expected),
            "missing {expected} in {}",
            stop.stdout
        );
    }
    assert_eq!(fs::read_to_string(p.join("large.txt")).unwrap(), "small");
}

#[test]
fn utf8_partial_baseline_reports_unknown_new_files_without_rewriting() {
    let env = IsolatedEnv::new();
    configure(&env, "UTF8_MAX_DIRECTORIES=1\n");
    let p = &env.project;
    fs::create_dir(p.join("unvisited")).unwrap();
    fs::write(p.join("unvisited").join("sample.txt"), "valid UTF-8\n").unwrap();
    let start = event(&env, p, "SessionStart", "partial");
    assert!(start.stdout.contains("directory ceiling 1 reached"));
    assert_eq!(reports(&env)[0]["baseline"]["partial"], true);

    fs::write(p.join("new-legacy.txt"), LEGACY).unwrap();
    let first = event(&env, p, "Stop", "partial");
    assert!(
        first.stdout.contains("Changed files UNVERIFIED"),
        "{}",
        first.stdout
    );
    assert!(first.stdout.contains("new-legacy.txt - UTF-16 LE"));
    assert!(first.stdout.contains("baseline PARTIAL"));
    assert_eq!(fs::read(p.join("new-legacy.txt")).unwrap(), LEGACY);
    assert!(event(&env, p, "Stop", "partial").stdout.is_empty());
}

#[test]
fn utf8_git_stop_scans_staged_bytes_and_commits_since_clean_baseline() {
    let env = IsolatedEnv::new();
    configure(&env, "UTF8_ADVISORY_ONLY=true\n");
    let p = &env.project;
    init_git_repo(p);
    git(p, &["config", "core.quotepath", "true"]);
    let name = "نمونه notes.txt";
    fs::write(p.join(name), "Initial text\n").unwrap();
    git_commit_all(p, "initial");
    assert!(event(&env, p, "SessionStart", "git").stdout.is_empty());
    assert_eq!(
        reports(&env)[0]["baseline"]["head"],
        git(p, &["rev-parse", "HEAD"])
    );

    fs::write(p.join(name), LEGACY).unwrap();
    git(p, &["add", "--", name]);
    fs::write(p.join(name), "Worktree is valid UTF-8\n").unwrap();
    let staged = event(&env, p, "Stop", "git");
    assert!(
        staged
            .stdout
            .contains(&format!("{name} (staged content) - UTF-16 LE")),
        "{}",
        staged.stdout
    );

    fs::write(p.join(name), LEGACY).unwrap();
    git_commit_all(p, "save legacy sample");
    assert!(git(p, &["status", "--porcelain"]).is_empty());
    let committed = event(&env, p, "Stop", "git");
    assert!(
        committed.stdout.contains(&format!("{name} - UTF-16 LE")),
        "{}",
        committed.stdout
    );
    assert!(!committed.stdout.contains("(staged content)"));
}

#[test]
fn utf8_pre_push_reports_actual_outgoing_content_without_push() {
    let env = IsolatedEnv::new();
    configure(&env, "UTF8_MAX_FINDINGS=1\nUTF8_MAX_FILE_KB=1\n");
    let p = &env.project;
    init_git_repo(p);
    fs::write(p.join("README.md"), "# Test project\n").unwrap();
    git_commit_all(p, "base");
    let base = git(p, &["rev-parse", "HEAD"]);
    let args = ["hook", HOOK, "--git-pre-push"];
    let ref_line = |from: &str, to: &str| format!("refs/heads/main {from} refs/heads/main {to}\n");
    assert!(run(&env, &args, &ref_line(&base, &base)).stderr.is_empty());

    fs::write(p.join("α.txt"), LEGACY).unwrap();
    fs::write(p.join("second.txt"), LEGACY).unwrap();
    fs::write(p.join("long.txt"), vec![b'x'; 1500]).unwrap();
    git_commit_all(p, "outgoing examples");
    let head = git(p, &["rev-parse", "HEAD"]);
    let out = run(&env, &args, &ref_line(&head, &base));
    assert_eq!(out.code, 0);
    for expected in [
        "UTF8 advisory, outgoing findings",
        "UTF-16 LE text",
        "(outgoing)",
        "(+1 more)",
        "long.txt >UTF8_MAX_FILE_KB",
    ] {
        assert!(
            out.stderr.contains(expected),
            "missing {expected}: {}",
            out.stderr
        );
    }
    let malformed = run(&env, &args, "missing fields\n");
    assert_eq!(malformed.code, 0);
    assert!(
        malformed
            .stderr
            .contains("Outgoing PARTIAL: Malformed ref.")
    );
    let deletion = run(&env, &args, &ref_line(&"0".repeat(40), &head));
    assert_eq!((deletion.code, deletion.stderr.as_str()), (0, ""));
    assert_eq!(git(p, &["rev-parse", "HEAD"]), head);
}

#[test]
fn utf8_stream_classifies_multibyte_text_across_read_boundaries() {
    let env = IsolatedEnv::new();
    configure(&env, "UTF8_MAX_FILE_KB=256\n");
    let p = &env.project;
    let mut valid = vec![b'x'; 8191];
    valid.extend_from_slice("🦀".as_bytes());
    valid.resize(8192 + 65535, b'y');
    valid.extend_from_slice("سلام\n".as_bytes());
    fs::write(p.join("valid.txt"), &valid).unwrap();
    valid.push(0xe2);
    fs::write(p.join("truncated.txt"), &valid).unwrap();
    valid[8192 + 65536] = b'x';
    fs::write(p.join("invalid.txt"), &valid).unwrap();

    let out = event(&env, p, "SessionStart", "chunked");
    assert!(
        out.stdout
            .contains("truncated.txt - an invalid UTF-8 byte sequence")
    );
    assert!(
        out.stdout
            .contains("invalid.txt - an invalid UTF-8 byte sequence")
    );
    assert!(!out.stdout.contains("- valid.txt"));
    let saved = reports(&env).pop().unwrap();
    let valid_entry = saved["baseline"]["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["p"] == "valid.txt")
        .unwrap();
    assert_eq!(valid_entry["c"], "utf8");
}
