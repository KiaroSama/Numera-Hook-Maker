use super::*;
use crate::registry::model::{
    DISCOVERED_RECORD_SCHEMA_VERSION, DiscoveredClientEvidence, DiscoveredNativeEvidence,
    DiscoveredRecord, DiscoveredRuntimeArtifact, InstallRegistry, RegistryRecord,
};
use crate::registry::storage::{read_install_registry, save_install_registry};
use serde_json::json;
use std::collections::BTreeMap;

fn make_disc(id: &str, root: &Path, policy: &str) -> DiscoveredRecord {
    DiscoveredRecord {
        id: id.to_owned(),
        schema: DISCOVERED_RECORD_SCHEMA_VERSION,
        record_type: "discovered".to_owned(),
        origin: "statusScan".to_owned(),
        friendly_name: "Secrets-Check".to_owned(),
        hook_type: "ClaudeRegistration".to_owned(),
        scope: "project".to_owned(),
        target_project_root: root.to_string_lossy().into_owned(),
        status: "active".to_owned(),
        status_reason: "seen".to_owned(),
        managed_by: "hookMaker".to_owned(),
        removal_policy: policy.to_owned(),
        needs_manual_repair: false,
        first_seen_utc: "2026-01-01T00:00:00Z".to_owned(),
        last_seen_utc: "2026-01-01T00:00:00Z".to_owned(),
        last_scan_id: "scan-1".to_owned(),
        scan_roots: vec![root.to_string_lossy().into_owned()],
        clients: Vec::new(),
        native_git: None,
        runtime_artifacts: Vec::new(),
        extra: BTreeMap::new(),
    }
}

#[test]
fn uninstall_discovered_enforces_policies_and_cleans_matching_entries() {
    let tmp = tempfile::tempdir().unwrap();
    let tool = tmp.path().join("tool");
    let proj = tmp.path().join("proj");
    fs::create_dir_all(&tool).unwrap();
    fs::create_dir_all(proj.join(".claude")).unwrap();
    fs::create_dir_all(proj.join(".git/hooks")).unwrap();

    // Missing record
    assert!(uninstall_discovered_record(&tool, "missing").is_err());

    let settings = proj.join(".claude/settings.local.json");
    fs::create_dir_all(proj.join(".claude/hooks")).unwrap();
    let target_script = proj.join(".claude/hooks/legacy.exe");
    fs::write(
        &settings,
        serde_json::to_vec(&json!({
            "hooks": {
                "PreToolUse": [
                    {
                        "matcher": "*",
                        "hooks": [
                            { "type": "command", "command": format!("\"{}\"", target_script.display()) },
                            { "type": "command", "command": "echo keep-me" }
                        ]
                    }
                ],
                "Stop": [
                    {
                        "matcher": "*",
                        "hooks": [
                            { "type": "command", "command": "\"Numera Hook Maker\" hook Secrets-Check --client claude" }
                        ]
                    }
                ]
            }
        }))
        .unwrap(),
    )
    .unwrap();

    let eligible_file = target_script.clone();
    let keep_file = proj.join("keep.tmp");
    fs::write(&eligible_file, b"rm").unwrap();
    fs::write(&keep_file, b"stay").unwrap();

    let wrapper = proj.join(".git/hooks/pre-push");
    fs::write(&wrapper, format!("#!/bin/sh\n{PRE_PUSH_MARKER}\n")).unwrap();
    let ext_hook = proj.join(".git/hooks/pre-commit");
    fs::write(&ext_hook, "#!/bin/sh\necho external\n").unwrap();

    let unavail = make_disc("disc-unavail", &proj, "unavailable");
    let mut full = make_disc("disc-full", &proj, "full");
    let scanned: Value = serde_json::from_slice(&fs::read(&settings).unwrap()).unwrap();
    full.clients.push(DiscoveredClientEvidence {
        client: "claude".to_owned(),
        settings_path: settings.to_string_lossy().into_owned(),
        registration_status: "registered".to_owned(),
        handler_fingerprints: ["PreToolUse", "Stop"]
            .iter()
            .map(|ev| handler_fingerprint(ev, "*", &scanned["hooks"][ev][0]["hooks"][0]))
            .collect(),
        parsed_targets: vec![target_script.to_string_lossy().into_owned()],
        ..DiscoveredClientEvidence::default()
    });
    full.runtime_artifacts.push(DiscoveredRuntimeArtifact {
        path: eligible_file.to_string_lossy().into_owned(),
        kind: "file".to_owned(),
        classification: "owned".to_owned(),
        delete_eligibility: "eligible".to_owned(),
        hash: sha256_hex(b"rm"),
        ..DiscoveredRuntimeArtifact::default()
    });
    full.runtime_artifacts.push(DiscoveredRuntimeArtifact {
        path: keep_file.to_string_lossy().into_owned(),
        kind: "file".to_owned(),
        classification: "shared".to_owned(),
        delete_eligibility: "keep".to_owned(),
        ..DiscoveredRuntimeArtifact::default()
    });
    full.native_git = Some(DiscoveredNativeEvidence {
        repository_root: proj.to_string_lossy().into_owned(),
        hooks_path: proj.join(".git/hooks").to_string_lossy().into_owned(),
        hook_path: wrapper.to_string_lossy().into_owned(),
        hook_name: "pre-push".to_owned(),
        hook_hash: sha256_hex(&fs::read(&wrapper).unwrap()),
        classification: "hookMakerWrapper".to_owned(),
        ..DiscoveredNativeEvidence::default()
    });

    let mut ext_native = make_disc("disc-ext", &proj, "nativeFileOnly");
    ext_native.native_git = Some(DiscoveredNativeEvidence {
        repository_root: proj.to_string_lossy().into_owned(),
        hooks_path: proj.join(".git/hooks").to_string_lossy().into_owned(),
        hook_path: ext_hook.to_string_lossy().into_owned(),
        hook_name: "pre-commit".to_owned(),
        classification: "hookMakerWrapper".to_owned(),
        ..DiscoveredNativeEvidence::default()
    });

    let mut reg = InstallRegistry::default();
    reg.installs.push(RegistryRecord::Discovered(unavail));
    reg.installs.push(RegistryRecord::Discovered(full));
    reg.installs.push(RegistryRecord::Discovered(ext_native));
    save_install_registry(&tool, &reg).unwrap();

    // unavailable refuses
    assert!(
        uninstall_discovered_record(&tool, "disc-unavail")
            .unwrap_err()
            .contains("unavailable")
    );

    let prior = fs::read(&settings).unwrap();
    fs::write(&eligible_file, "edited").unwrap();
    assert!(uninstall_discovered_record(&tool, "disc-full").is_err());
    fs::write(&eligible_file, "rm").unwrap();
    let mut changed = scanned.clone();
    changed["hooks"]["Stop"][0]["hooks"][0]["commandWindows"] = json!("echo keep");
    fs::write(&settings, changed.to_string()).unwrap();
    assert!(uninstall_discovered_record(&tool, "disc-full").is_err());
    assert_eq!(fs::read_to_string(&settings).unwrap(), changed.to_string());
    fs::write(&settings, &prior).unwrap();
    uninstall_discovered_with_preview(&tool, "disc-full", true).unwrap();
    assert_eq!(fs::read(&settings).unwrap(), prior);
    assert!(eligible_file.exists() && wrapper.exists());
    assert_eq!(read_install_registry(&tool).installs.len(), 3);

    // full removes matching registrations, eligible artifact, and marked wrapper while keeping unrelated data
    uninstall_discovered_record(&tool, "disc-full").unwrap();
    let updated: Value = serde_json::from_slice(&fs::read(&settings).unwrap()).unwrap();
    assert_eq!(
        updated["hooks"]["PreToolUse"][0]["hooks"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(
        updated["hooks"]["PreToolUse"][0]["hooks"][0]["command"],
        "echo keep-me"
    );
    assert!(updated["hooks"].get("Stop").is_none());
    assert!(!eligible_file.exists());
    assert!(keep_file.is_file());
    assert!(!wrapper.exists());

    // nativeFileOnly does NOT delete an unmarked external hook file
    uninstall_discovered_record(&tool, "disc-ext").unwrap();
    assert!(ext_hook.is_file());
    assert_eq!(read_install_registry(&tool).installs.len(), 1);
}
