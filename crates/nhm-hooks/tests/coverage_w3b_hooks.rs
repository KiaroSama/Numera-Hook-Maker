use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_hooks::cross_project_sync::route_state::{
    convert_file_records_to_map, convert_to_normalized_pending, convert_to_sync_command_argument,
    get_endpoint_roots, get_property_value, get_review_fingerprint, get_safe_id, get_state_paths,
    get_string_hash, new_state, test_wildcard_match,
};
use nhm_hooks::cross_project_sync::sync_paths::{
    get_eligible_files, get_scan_stamp_path, set_route_scan_stamp, test_route_scan_fresh,
    test_sync_path_chain, test_sync_regular_leaf, test_sync_state_path,
};
use nhm_hooks::install_location_check;
use nhm_hooks::mcp_usage_check;
use nhm_hooks::session_summary_check;
use nhm_hooks::skills_check;
use nhm_hooks::utf8_encoding_check::classification::{
    binary_evidence_is_opaque, convert_from_git_quoted_path, ensure_parent_dir, get_class_label,
    get_utf8_classification, get_utf8_exceptions, ps_like_match, resolve_class_with_extension,
    test_path_excluded,
};
use nhm_hooks::writing_voice_check::{self, get_voice_language};
use nhm_protocol::client::{ClientId, HookInput};
use serde_json::json;
use tempfile::tempdir;

fn run_isolated(test_name: &str, sentinel: &str, root: &Path) {
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", test_name, "--nocapture"])
        .current_dir(root)
        .env(sentinel, root)
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("home"))
        .env("LOCALAPPDATA", root.join("localdata"))
        .env("APPDATA", root.join("appdata"))
        .env("XDG_DATA_HOME", root.join("xdgdata"))
        .env("HOOKMAKER_STATE_DIR", root.join("state"))
        .env("HOOKMAKER_ROOT", root.join("hmroot"))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{test_name} failed:\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn utf8_classification_and_cross_project_sync_helpers_cover_branches() {
    assert!(test_path_excluded("target/debug/app"));
    assert!(!test_path_excluded("src/main.rs"));
    assert!(!binary_evidence_is_opaque(b"hello world", true));
    assert_eq!(get_utf8_classification(b"plain ascii\n", false), "utf8");
    assert_eq!(
        get_utf8_classification(b"\xEF\xBB\xBFhello", false),
        "utf8bom"
    );
    assert!(!get_class_label("utf8bom").is_empty());
    assert!(!resolve_class_with_extension("script.ps1", "utf8").is_empty());
    assert_eq!(
        convert_from_git_quoted_path("plain.txt").unwrap(),
        "plain.txt"
    );
    assert!(convert_from_git_quoted_path("\"dir\\303\\251.txt\"").is_ok());
    assert!(ps_like_match("foo/bar.rs", "foo/*.rs"));
    assert!(!ps_like_match("foo/bar.txt", "foo/*.rs"));

    let dir = tempdir().unwrap();
    let nested = dir.path().join("a/b/c.txt");
    assert!(ensure_parent_dir(&nested));
    fs::write(&nested, "ok").unwrap();
    let mut warns = Vec::new();
    let exc_file = dir.path().join("utf8-exc.json");
    fs::write(
        &exc_file,
        json!([{"path": "legacy/*.txt", "encoding": "latin1", "reason": "vendor"}]).to_string(),
    )
    .unwrap();
    let _exc = get_utf8_exceptions(
        &dir.path().to_string_lossy(),
        "utf8-exc.json",
        1024 * 1024,
        &mut warns,
    );

    // cross_project_sync route_state & sync_paths.
    let obj = json!({"root": "a", "aliases": ["b", "  "], "nested": {"k": "v"}});
    assert!(get_property_value(Some(&obj), None, None, "nested", json!(null)).is_object());
    assert!(!get_string_hash("abc").is_empty());
    assert!(!get_safe_id("Route / One!").is_empty());
    assert!(test_wildcard_match("docs/a.md", &["docs/*.md".to_owned()]));
    assert!(!test_wildcard_match("src/a.rs", &["docs/*.md".to_owned()]));
    assert_eq!(get_endpoint_roots(&obj).len(), 2);
    let _map = convert_file_records_to_map(&[json!({"path": "a.md", "hash": "1"})]);
    let st = new_state("prof", "rt", &dir.path().to_string_lossy());
    assert_eq!(st.profile_id, "prof");
    assert!(convert_to_normalized_pending(None).is_none());
    let _arg = convert_to_sync_command_argument("path with 'quote'");
    assert!(!get_review_fingerprint("fp", &["a.md".to_owned()]).is_empty());
    let (sp_path, _bak_path) = get_state_paths(&dir.path().to_string_lossy(), "prof", "rt", "dst");
    assert!(!sp_path.is_empty());
    let root_s = dir.path().to_string_lossy().into_owned();
    assert!(test_sync_path_chain(
        &root_s,
        &nested.to_string_lossy(),
        true,
        false
    ));
    assert!(test_sync_regular_leaf(&nested.to_string_lossy()));
    assert!(!test_sync_regular_leaf(&dir.path().to_string_lossy()));
    let sp = dir.path().join("sync-state.json");
    let sp_s = sp.to_string_lossy().into_owned();
    assert!(get_scan_stamp_path(&sp_s).is_ok());
    assert!(set_route_scan_stamp(&sp_s).is_ok());
    assert!(!test_route_scan_fresh(&sp_s, "Stop", 60).unwrap());
    assert!(test_route_scan_fresh(&sp_s, "UserPromptSubmit", 60).unwrap());
    let _ = test_sync_state_path(&root_s, &sp_s);
    let _elig = get_eligible_files(&root_s, &root_s, &[".txt".to_owned()], &[], 1024 * 1024);
}

#[test]
fn mcp_usage_writing_voice_skills_install_and_summary_cover_execute_paths() {
    const CHILD: &str = "NHM_W3B_HOOKS_MISC";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        let proj = root.join("proj");
        fs::create_dir_all(proj.join(".claude")).unwrap();
        fs::create_dir_all(proj.join(".ai")).unwrap();
        fs::create_dir_all(root.join("home/.claude/skills/demo-skill")).unwrap();
        fs::write(
            root.join("home/.claude/skills/demo-skill/SKILL.md"),
            "---\nname: demo-skill\ndescription: demo helper skill\n---\n# Demo\n",
        )
        .unwrap();
        let cwd = proj.to_string_lossy().into_owned();

        // writing_voice_check languages.
        assert!(!get_voice_language("سلام دنیا این یک متن فارسی است").is_empty());
        assert!(!get_voice_language("Привет мир это русский текст").is_empty());
        assert!(!get_voice_language("Hello world this is plain English prose").is_empty());

        let prompts = [
            "سلام این متن فارسی را ویرایش کن و از پایتون استفاده کن",
            "Please search the web for Rust 1.100 docs and edit README.md",
            "Привет, напиши красивый отчет",
        ];
        for (i, p) in prompts.iter().enumerate() {
            let inp = HookInput {
                hook_event_name: Some("UserPromptSubmit".into()),
                cwd: Some(cwd.clone()),
                session_id: Some(format!("w3b-m-{i}")),
                prompt: Some((*p).to_owned()),
                ..Default::default()
            };
            let _ = writing_voice_check::execute(&inp, Some(ClientId::Claude));
            let _ = mcp_usage_check::execute(&inp, Some(ClientId::Claude));
            let _ = skills_check::execute(&inp, Some(ClientId::Claude));
        }

        let pre_bash = HookInput {
            hook_event_name: Some("PreToolUse".into()),
            cwd: Some(cwd.clone()),
            session_id: Some("w3b-m-pre".into()),
            tool_name: Some("Bash".into()),
            tool_input: Some(json!({"command": "curl https://example.com && winget install jq"})),
            ..Default::default()
        };
        let _ = mcp_usage_check::execute(&pre_bash, Some(ClientId::Claude));
        let _ = install_location_check::execute(&pre_bash, Some(ClientId::Claude));

        let stop_in = HookInput {
            hook_event_name: Some("Stop".into()),
            cwd: Some(cwd.clone()),
            session_id: Some("w3b-m-stop".into()),
            ..Default::default()
        };
        let _ = mcp_usage_check::execute(&stop_in, Some(ClientId::Claude));
        let _ = skills_check::execute(&stop_in, Some(ClientId::Claude));
        let _ = session_summary_check::execute(&stop_in, Some(ClientId::Claude));
        let _ = session_summary_check::get_blocked_gate_names(&cwd, "pk", "w3b-m-stop");
        return;
    }
    let dir = tempdir().unwrap();
    run_isolated(
        "mcp_usage_writing_voice_skills_install_and_summary_cover_execute_paths",
        CHILD,
        dir.path(),
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
