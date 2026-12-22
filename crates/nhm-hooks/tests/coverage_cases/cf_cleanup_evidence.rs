use std::fs;

use nhm_core::clock::{Duration, Utc};
use nhm_core::git_meta::get_repo_state_fingerprint;
use nhm_core::hash::sha256_hex;
use serde_json::{Map, Value, json};
use tempfile::TempDir;

use super::{
    cleanup_project_key, cleanup_result_path, extract_ps_file_target, get_cleanup_evidence_verdict,
    get_cleanup_witness_names, is_nhm_binary_cleanup_command, test_cleanup_evidence_still_current,
    test_cleanup_installed, test_cleanup_manifest, test_cleanup_settings_registration,
    test_cleanup_witness_match, test_reparse_escape,
};

fn valid_record(root: &str, session_id: &str, category: &str, started: &str) -> Value {
    json!({
        "schemaVersion": 3,
        "producerGeneration": 3,
        "sessionId": session_id,
        "fingerprint": get_repo_state_fingerprint(root),
        "category": category,
        "scanComplete": true,
        "partialCauses": [],
        "candidateCount": 0,
        "reviewCount": 0,
        "residueCount": 0,
        "evidenceFingerprint": "abcdef0123",
        "timestampUtc": started,
        "scanStartedUtc": started,
        "extraCandidateNames": [],
        "extraReviewNames": []
    })
}

#[test]
fn project_key_witness_names_and_witness_matching_rules() {
    let key1 = cleanup_project_key("/tmp/DemoApp");
    let key2 = cleanup_project_key("/tmp/demoapp");
    assert_eq!(key1, key2);
    let path = cleanup_result_path("/tmp/DemoApp", std::path::Path::new("state"));
    assert!(path.to_string_lossy().contains(&key1));

    let mut rec = Map::new();
    rec.insert(
        "extraCandidateNames".to_owned(),
        json!(["custom-tmp", " ", "COVERAGE"]),
    );
    rec.insert("extraReviewNames".to_owned(), json!(["review-dir"]));
    let names = get_cleanup_witness_names(&rec).unwrap();
    assert!(names.iter().any(|n| n == "custom-tmp"));
    assert!(names.iter().any(|n| n == "review-dir"));

    let mut bad_char = Map::new();
    bad_char.insert("extraCandidateNames".to_owned(), json!(["bad/name"]));
    assert!(get_cleanup_witness_names(&bad_char).is_none());

    let mut too_long = Map::new();
    too_long.insert("extraCandidateNames".to_owned(), json!(["a".repeat(65)]));
    assert!(get_cleanup_witness_names(&too_long).is_none());

    let mut too_many = Map::new();
    let many: Vec<String> = (0..201).map(|i| format!("w{i}")).collect();
    too_many.insert("extraCandidateNames".to_owned(), json!(many));
    assert!(get_cleanup_witness_names(&too_many).is_none());

    assert!(test_cleanup_witness_match("__pycache__", true, &names));
    assert!(test_cleanup_witness_match("CUSTOM-TMP", false, &names));
    assert!(test_cleanup_witness_match("foo.pyc", false, &[]));
    assert!(test_cleanup_witness_match("coverage.xml", false, &[]));
    assert!(!test_cleanup_witness_match("coverage.xml", true, &[]));
    assert!(!test_cleanup_witness_match("main.rs", false, &names));
}

#[test]
fn cleanup_evidence_currency_and_verdict_validation() {
    let dir = TempDir::new().unwrap();
    let root_dir = dir.path().join("project");
    let state_dir = dir.path().join("state");
    fs::create_dir_all(&root_dir).unwrap();
    fs::create_dir_all(&state_dir).unwrap();
    let root = root_dir.to_string_lossy().into_owned();
    let missing = dir.path().join("missing");
    assert!(!test_cleanup_evidence_still_current(
        &missing,
        Utc::now(),
        &[]
    ));

    // Pruned dir ignored even if newer than recorded timestamp
    let past = Utc::now() - Duration::from_mins(10);
    fs::create_dir_all(root_dir.join("node_modules")).unwrap();
    assert!(test_cleanup_evidence_still_current(&root_dir, past, &[]));

    // Missing result file -> unknown
    assert_eq!(
        get_cleanup_evidence_verdict(&root, "sess-1", &state_dir),
        "unknown"
    );

    let res_path = cleanup_result_path(&root, &state_dir);
    let now_str = Utc::now().to_rfc3339();
    let rec = valid_record(&root, "sess-1", "clean", &now_str);
    fs::write(&res_path, rec.to_string()).unwrap();
    assert_eq!(
        get_cleanup_evidence_verdict(&root, "sess-1", &state_dir),
        "clean"
    );
    assert_eq!(
        get_cleanup_evidence_verdict(&root, "wrong-sess", &state_dir),
        "unknown"
    );

    // Non-clean category passes validation when counts don't conflict
    let review = valid_record(&root, "sess-1", "review-required", &now_str);
    fs::write(&res_path, review.to_string()).unwrap();
    assert_eq!(
        get_cleanup_evidence_verdict(&root, "sess-1", &state_dir),
        "review-required"
    );

    // Invalid mutations all fall back to unknown
    let old_str = (Utc::now() - Duration::from_mins(200)).to_rfc3339();
    let future_str = (Utc::now() + Duration::from_mins(5)).to_rfc3339();
    for (field, val) in [
        ("schemaVersion", json!(2)),
        ("producerGeneration", json!(1)),
        ("scanComplete", json!(false)),
        ("partialCauses", json!(["timeout"])),
        ("category", json!("bogus")),
        ("reviewCount", json!(1)),
        ("residueCount", json!(2)),
        ("scanStartedUtc", json!("not-a-time")),
        ("scanStartedUtc", json!(old_str)),
        ("scanStartedUtc", json!(future_str)),
        ("fingerprint", json!("wrong-fp")),
    ] {
        let mut bad = valid_record(&root, "sess-1", "clean", &now_str);
        bad[field] = val;
        fs::write(&res_path, bad.to_string()).unwrap();
        assert_eq!(
            get_cleanup_evidence_verdict(&root, "sess-1", &state_dir),
            "unknown",
            "expected unknown for {field}"
        );
    }

    // Newer witness directory invalidates clean verdict
    fs::create_dir_all(root_dir.join("__pycache__")).unwrap();
    let earlier = (Utc::now() - Duration::from_mins(5)).to_rfc3339();
    let rec_earlier = valid_record(&root, "sess-1", "clean", &earlier);
    fs::write(&res_path, rec_earlier.to_string()).unwrap();
    assert_eq!(
        get_cleanup_evidence_verdict(&root, "sess-1", &state_dir),
        "unknown"
    );
}

#[test]
fn command_parsers_manifest_and_settings_registration_verify_integrity() {
    assert!(is_nhm_binary_cleanup_command(
        r#""Numera Hook Maker" hook Test-Temp-Cleanup"#
    ));
    assert!(is_nhm_binary_cleanup_command(
        "numera-hook-maker hook test-temp-cleanup"
    ));
    assert!(!is_nhm_binary_cleanup_command("echo hello"));

    assert_eq!(
        extract_ps_file_target(r#"runner -File "C:\hooks\cleanup.ps1" -Flag"#).as_deref(),
        Some(r"C:\hooks\cleanup.ps1")
    );
    assert!(extract_ps_file_target("runner -File unquoted.ps1").is_none());
    assert!(extract_ps_file_target("runner --no-flag").is_none());

    let dir = TempDir::new().unwrap();
    let base = dir.path().join("project");
    let pk = cleanup_project_key(&base.to_string_lossy());
    let runtime_root = base.join(".claude").join("hooks").join("Numera Hook Maker");
    let script_dir = runtime_root.join("Test-Temp-Cleanup");
    fs::create_dir_all(&script_dir).unwrap();
    let script_path = script_dir.join("cleanup.ps1");
    let script_bytes = b"# cleanup stub\n";
    fs::write(&script_path, script_bytes).unwrap();
    let script_hash = sha256_hex(script_bytes);

    assert!(!test_reparse_escape(&script_path, &runtime_root));
    assert!(test_reparse_escape(
        &base.join("missing.ps1"),
        &runtime_root
    ));

    let meta = json!({
        "schemaVersion": "1",
        "friendlyName": "Test-Temp-Cleanup",
        "client": "claude",
        "scope": "project",
        "projectKey": pk,
        "recordId": "rec-1",
        "registrationName": "Numera Hook Maker/Test-Temp-Cleanup",
        "runtimeScriptRelativePath": "Test-Temp-Cleanup/cleanup.ps1",
        "runtimeManifest": [
            {"path": "Test-Temp-Cleanup\\cleanup.ps1", "sha256": script_hash}
        ]
    });
    assert!(test_cleanup_manifest(
        &meta,
        &runtime_root,
        "Test-Temp-Cleanup/cleanup.ps1"
    ));
    assert!(!test_cleanup_manifest(
        &meta,
        &runtime_root,
        "Test-Temp-Cleanup/other.ps1"
    ));
    assert!(!test_cleanup_manifest(
        &json!({"runtimeManifest": []}),
        &runtime_root,
        "a"
    ));

    let mut bad_hash = meta.clone();
    bad_hash["runtimeManifest"][0]["sha256"] = json!("0".repeat(64));
    assert!(!test_cleanup_manifest(
        &bad_hash,
        &runtime_root,
        "Test-Temp-Cleanup/cleanup.ps1"
    ));

    fs::write(script_dir.join(".hookmaker-runtime.json"), meta.to_string()).unwrap();
    let settings_dir = base.join(".claude");
    fs::create_dir_all(&settings_dir).unwrap();
    let settings = json!({
        "hooks": {
            "Stop": [{
                "hooks": [{
                    "type": "command",
                    "command": format!("runner -File \"{}\"", script_path.to_string_lossy())
                }]
            }]
        }
    });
    fs::write(
        settings_dir.join("settings.local.json"),
        settings.to_string(),
    )
    .unwrap();

    let base_str = base.to_string_lossy().into_owned();
    assert!(test_cleanup_settings_registration(
        "claude",
        "project",
        &base_str,
        ".claude/settings.local.json",
        &pk
    ));
    assert!(!test_cleanup_settings_registration(
        "claude",
        "project",
        &base_str,
        ".claude/settings.local.json",
        "wrong-key"
    ));

    // Also confirm NHM binary command is recognized via test_cleanup_installed
    let bin_base = dir.path().join("bin-project");
    let bin_claude = bin_base.join(".claude");
    fs::create_dir_all(&bin_claude).unwrap();
    fs::write(
        bin_claude.join("settings.local.json"),
        json!({
            "hooks": {"Stop": [{"hooks": [{"type": "command", "command": "\"Numera Hook Maker\" hook Test-Temp-Cleanup"}]}]}
        })
        .to_string(),
    )
    .unwrap();
    assert!(test_cleanup_installed(&bin_base.to_string_lossy()));
}
