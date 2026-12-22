use std::env;
use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_hooks::dependabot_check;
use nhm_hooks::utf8_encoding_check::classification::{
    Utf8Exception, binary_evidence_is_opaque, convert_from_git_quoted_path, get_class_label,
    get_utf8_classification, ps_like_match, resolve_class_with_extension,
    test_exception_match_typed,
};
use nhm_protocol::client::{ClientId, HookInput, HookResultKind};
use tempfile::tempdir;

fn run_isolated(test_name: &str, env_var: &str, root: &Path, bin_dir: Option<&Path>) {
    let mut cmd = Command::new(env::current_exe().unwrap());
    cmd.args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(env_var, root)
        .env("NHM_CLIENT", "claude")
        .env("CLAUDE_PROJECT_DIR", root)
        .env("HOME", root)
        .env("USERPROFILE", root)
        .env("LOCALAPPDATA", root)
        .env("APPDATA", root)
        .env("HOOKMAKER_ROOT", root);
    if let Some(dir) = bin_dir {
        let cur = env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![dir.to_path_buf()];
        paths.extend(env::split_paths(&cur));
        cmd.env("PATH", env::join_paths(paths).unwrap());
    }
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\nstdout:\n{}\nstderr:\n{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn write_gh_shim(bin_dir: &Path, mode: &str) {
    fs::create_dir_all(bin_dir).unwrap();
    #[cfg(windows)]
    {
        let src = bin_dir.join("gh_shim.rs");
        let code = match mode {
            "unauth" => "fn main() { std::process::exit(1); }\n",
            "prs" => {
                "fn main() { let args: Vec<String> = std::env::args().collect(); if args.get(1).map(String::as_str) == Some(\"auth\") { std::process::exit(0); } let dir = std::env::current_exe().unwrap().parent().unwrap().to_path_buf(); print!(\"{}\", std::fs::read_to_string(dir.join(\"prs.json\")).unwrap()); }\n"
            }
            "empty" => {
                "fn main() { let args: Vec<String> = std::env::args().collect(); if args.get(1).map(String::as_str) == Some(\"auth\") { std::process::exit(0); } println!(\"[]\"); }\n"
            }
            _ => {
                "fn main() { let args: Vec<String> = std::env::args().collect(); if args.get(1).map(String::as_str) == Some(\"auth\") { std::process::exit(0); } std::process::exit(1); }\n"
            }
        };
        fs::write(&src, code).unwrap();
        let rustc = "rustc";
        let st = Command::new(rustc)
            .args(["-C", "debuginfo=0", "-o"])
            .arg(bin_dir.join("gh.exe"))
            .arg(&src)
            .status()
            .unwrap();
        assert!(st.success(), "compiling fake gh.exe failed");
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let path = bin_dir.join("gh");
        let script = match mode {
            "unauth" => "#!/bin/sh\nexit 1\n".to_owned(),
            "prs" => format!(
                "#!/bin/sh\nif [ \"$1\" = \"auth\" ]; then exit 0; fi\ncat \"{}/prs.json\"\nexit 0\n",
                bin_dir.display()
            ),
            "empty" => "#!/bin/sh\nif [ \"$1\" = \"auth\" ]; then exit 0; fi\necho '[]'\nexit 0\n"
                .to_owned(),
            _ => "#!/bin/sh\nif [ \"$1\" = \"auth\" ]; then exit 0; fi\nexit 1\n".to_owned(),
        };
        fs::write(&path, script).unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).unwrap();
    }
}

fn init_gh_repo(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    let run = |args: &[&str]| {
        let out = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(args)
            .env("GIT_AUTHOR_NAME", "Tester")
            .env("GIT_AUTHOR_EMAIL", "tester@example.invalid")
            .env("GIT_COMMITTER_NAME", "Tester")
            .env("GIT_COMMITTER_EMAIL", "tester@example.invalid")
            .output()
            .unwrap();
        assert!(out.status.success());
    };
    run(&["init", "-b", "main"]);
    fs::write(dir.join("README.md"), "# dep\n").unwrap();
    run(&["add", "README.md"]);
    run(&["commit", "-m", "init"]);
    run(&[
        "remote",
        "add",
        "origin",
        "https://github.com/example-owner/example-dep.git",
    ]);
}

#[test]
fn dependabot_check_covers_unauth_open_prs_error_and_cooldown() {
    const CHILD: &str = "NHM_W2_DEP_ROOT";
    if let Some(root) = child_root::resolve(CHILD) {
        let root_path = Path::new(&root);
        let proj = root_path.join("repo");
        let mode = env::var("NHM_W2_DEP_MODE").unwrap_or_default();
        let input = HookInput {
            hook_event_name: Some("SessionStart".to_owned()),
            cwd: Some(proj.to_str().unwrap().to_owned()),
            session_id: Some("dep-1".to_owned()),
            ..HookInput::default()
        };
        let out = dependabot_check::execute(&input, Some(ClientId::Claude));
        match mode.as_str() {
            "unauth" => {
                assert_eq!(out.kind, HookResultKind::Context);
                assert!(out.message.contains("not authenticated"));
                // Cooldown suppresses duplicate.
                assert_eq!(
                    dependabot_check::execute(&input, Some(ClientId::Claude)).kind,
                    HookResultKind::Silent
                );
            }
            "prs" => {
                assert_eq!(out.kind, HookResultKind::Context);
                assert!(out.message.contains("#12"));
                assert!(out.message.contains("bump serde"));
                assert!(!out.message.contains("#99"));
                assert_eq!(
                    dependabot_check::execute(&input, Some(ClientId::Claude)).kind,
                    HookResultKind::Silent
                );
            }
            "empty" => {
                assert_eq!(out.kind, HookResultKind::Silent);
            }
            "query_err" => {
                assert_eq!(out.kind, HookResultKind::Context);
                assert!(out.message.contains("could not query pull requests"));
            }
            _ => unreachable!(),
        }
        return;
    }

    let prs_json = r#"[
      {"number":12,"title":"chore(deps): bump serde","author":{"login":"dependabot[bot]"},"headRefName":"dependabot/cargo/serde","baseRefName":"main","headRefOid":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","isDraft":false,"mergeStateStatus":"BLOCKED","labels":[{"name":"dependencies"}],"statusCheckRollup":[{"name":"CI","status":"COMPLETED","conclusion":"FAILURE"}]},
      {"number":14,"title":"chore(deps): bump clap","author":{"login":"app/dependabot"},"headRefName":"dependabot/cargo/clap","baseRefName":"main","headRefOid":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","isDraft":true,"mergeStateStatus":"CLEAN","labels":[],"statusCheckRollup":[]},
      {"number":99,"title":"human PR","author":{"login":"alice"},"headRefName":"feat/a","baseRefName":"main","headRefOid":"cccccccccccccccccccccccccccccccccccccccc","isDraft":false,"mergeStateStatus":"CLEAN","labels":[],"statusCheckRollup":[]}
    ]"#;
    for mode in ["unauth", "prs", "empty", "query_err"] {
        let root = tempdir().unwrap();
        init_gh_repo(&root.path().join("repo"));
        let bin = root.path().join("bin");
        write_gh_shim(&bin, mode);
        if mode == "prs" {
            fs::write(bin.join("prs.json"), prs_json).unwrap();
        }
        let mut cmd = Command::new(env::current_exe().unwrap());
        let cur = env::var_os("PATH").unwrap_or_default();
        let mut paths = vec![bin];
        paths.extend(env::split_paths(&cur));
        let out = cmd
            .args([
                "--exact",
                "dependabot_check_covers_unauth_open_prs_error_and_cooldown",
                "--nocapture",
            ])
            .current_dir(root.path())
            .env(CHILD, root.path())
            .env("NHM_W2_DEP_MODE", mode)
            .env("NHM_CLIENT", "claude")
            .env("CLAUDE_PROJECT_DIR", root.path())
            .env("HOME", root.path())
            .env("USERPROFILE", root.path())
            .env("LOCALAPPDATA", root.path())
            .env("APPDATA", root.path())
            .env("HOOKMAKER_ROOT", root.path())
            .env("PATH", env::join_paths(paths).unwrap())
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "mode={mode} failed:\nstdout:\n{}\nstderr:\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
    }
    let _ = run_isolated;
}

#[test]
fn utf8_classification_and_git_quoted_path_cover_all_branches() {
    // Empty, BOM, heuristic UTF-16LE/BE, binary, oversized, plain UTF-8.
    assert_eq!(get_utf8_classification(b"", false), "utf8");
    assert_eq!(
        get_utf8_classification(&[0xFF, 0xFE, b'a', 0], false),
        "utf16le"
    );
    assert_eq!(
        get_utf8_classification(&[0xFE, 0xFF, 0, b'a'], false),
        "utf16be"
    );
    assert_eq!(get_utf8_classification(b"hello world", true), "oversized");
    assert_eq!(
        get_utf8_classification(b"a\x00b\x00c\x00d\x00e\x00f\x00", false),
        "utf16le"
    );
    assert_eq!(
        get_utf8_classification(b"\x00a\x00b\x00c\x00d\x00e\x00f", false),
        "utf16be"
    );
    assert_eq!(
        get_utf8_classification(b"\x00\x00\x00\x00\x00\x00\x00\x00", false),
        "binary"
    );
    // Odd length (95) prevents accidental valid UTF-16LE/BE; >= 1/4 high bytes and >= 1/16 controls.
    let mut opaque = vec![0x81u8; 32];
    opaque.extend(std::iter::repeat_n(0x04u8, 63));
    assert!(binary_evidence_is_opaque(&opaque, true));
    assert_eq!(get_utf8_classification(&opaque, false), "binary");

    // Labels, extension overrides, glob matching, typed exceptions.
    assert!(!get_class_label("utf8").is_empty());
    assert!(!get_class_label("utf16le").is_empty());
    assert!(!get_class_label("unknown-x").is_empty());
    assert_eq!(
        resolve_class_with_extension("asset.png", "invalid"),
        "binary"
    );
    assert_eq!(resolve_class_with_extension("src/lib.rs", "utf8"), "utf8");
    assert!(ps_like_match("docs/guide.md", "docs/*.md"));
    assert!(!ps_like_match("src/main.rs", "docs/*.md"));
    let excs = vec![
        Utf8Exception {
            path: "legacy/*.txt".to_owned(),
            is_glob: true,
            encoding: "windows-1252".to_owned(),
            reason: "legacy fixture".to_owned(),
        },
        Utf8Exception {
            path: "vendor/raw.bin".to_owned(),
            is_glob: false,
            encoding: "binary".to_owned(),
            reason: "raw fixture".to_owned(),
        },
    ];
    assert!(test_exception_match_typed(&excs, "legacy/old.txt"));
    assert!(test_exception_match_typed(&excs, "vendor/raw.bin"));
    assert!(!test_exception_match_typed(&excs, "src/lib.rs"));

    // Git quoted path decoding: plain, escapes, octal UTF-8, and error cases.
    assert_eq!(
        convert_from_git_quoted_path("plain/path.rs").unwrap(),
        "plain/path.rs"
    );
    assert_eq!(
        convert_from_git_quoted_path(r#""a\ab\bf\fn\nr\rt\tv\v\\b\"c""#).unwrap(),
        "a\x07b\x08f\x0cn\nr\rt\tv\x0b\\b\"c"
    );
    assert_eq!(
        convert_from_git_quoted_path(r#""caf\303\251.txt""#).unwrap(),
        "café.txt"
    );
    assert!(convert_from_git_quoted_path("\"unclosed").is_err());
    assert!(convert_from_git_quoted_path("\"mid\"quote\"").is_err());
    assert!(convert_from_git_quoted_path("\"trail\\").is_err());
    assert!(convert_from_git_quoted_path("\"\\99\"").is_err());
    assert!(convert_from_git_quoted_path("\"\\400\"").is_err());
    assert!(convert_from_git_quoted_path("\"\\000\"").is_err());
    assert!(convert_from_git_quoted_path("\"\\377\"").is_err());
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
