use std::collections::HashSet;
use std::fs;

use nhm_manager::installer::install::{InstallRequest, install_hook};
use nhm_manager::registry::model::{InstallRecord, InstallRegistry, RegistryRecord};
use nhm_manager::registry::storage::save_install_registry;
use nhm_manager::relocate::{
    RelocationCandidate, guess_relocated_project_roots, invoke_project_relocation,
};
use nhm_manager::wizard::relocate_flow::run_fix_relocated_projects;
use serde_json::json;
use tempfile::tempdir;

fn make_record(id: &str, hook: &str, old_root: &str) -> InstallRecord {
    InstallRecord {
        id: id.to_owned(),
        friendly_name: hook.to_owned(),
        internal_name: hook.to_owned(),
        scope: "project".to_owned(),
        target_project_root: old_root.to_owned(),
        ..Default::default()
    }
}

#[test]
fn relocate_guess_ranks_record_id_settings_ref_and_hook_overlap() {
    let dir = tempdir().unwrap();
    let root = dunce::canonicalize(dir.path()).unwrap();
    let old_root = root.join("OldProject");
    let old_s = old_root.to_string_lossy().into_owned();

    // Tier 1: matching runtime recordId.
    let t1 = root.join("MovedById");
    let t1_meta = t1.join(".claude/hooks/Numera-Hook-Maker/Rules-Check");
    fs::create_dir_all(&t1_meta).unwrap();
    fs::write(
        t1_meta.join(".hookmaker-runtime.json"),
        json!({"recordId": "rec1111111"}).to_string(),
    )
    .unwrap();

    // Tier 2: settings still reference old_root.
    let t2 = root.join("MovedBySettings");
    fs::create_dir_all(t2.join(".claude")).unwrap();
    fs::write(
        t2.join(".claude/settings.local.json"),
        json!({"note": old_s}).to_string(),
    )
    .unwrap();

    // Tier 3: unregistered sibling with overlapping installed hook names.
    let t3 = root.join("MovedByHooks");
    fs::create_dir_all(t3.join(".claude/hooks/Numera-Hook-Maker/Rules-Check")).unwrap();
    fs::create_dir_all(t3.join(".claude/hooks/Numera-Hook-Maker/Skills-Check")).unwrap();

    // Already-registered existing directory must be excluded.
    let existing = root.join("OtherRegistered");
    fs::create_dir_all(existing.join(".claude/hooks/Numera-Hook-Maker/Rules-Check")).unwrap();
    let mut reg_existing = HashSet::new();
    reg_existing.insert(existing.to_string_lossy().to_ascii_lowercase());

    let cand = RelocationCandidate {
        old_root: old_s,
        real_root: String::new(),
        is_alias: false,
        records: vec![
            make_record("rec1111111", "Rules-Check", "unused"),
            make_record("rec2222222", "Skills-Check", "unused"),
        ],
        has_sync_routes: false,
    };

    let guesses = guess_relocated_project_roots(&cand, &reg_existing);
    assert_eq!(guesses.len(), 3, "guesses={guesses:?}");
    assert!(guesses[0].path.ends_with("MovedById") && guesses[0].proven);
    assert!(guesses[1].path.ends_with("MovedBySettings") && guesses[1].proven);
    assert!(guesses[2].path.ends_with("MovedByHooks") && !guesses[2].proven);
}

#[test]
fn relocate_flow_accepts_single_guess_on_enter_and_batches_registry() {
    let dir = tempdir().unwrap();
    let root = dunce::canonicalize(dir.path()).unwrap();
    let tool = root.join("tool");
    let new_proj = root.join("NewName");
    let old_proj = root.join("OldName");
    fs::create_dir_all(tool.join("bin")).unwrap();
    #[cfg(windows)]
    fs::write(tool.join("bin/Numera Hook Maker.exe"), b"").unwrap();
    #[cfg(not(windows))]
    fs::write(tool.join("bin/Numera Hook Maker"), b"").unwrap();
    fs::create_dir_all(&new_proj).unwrap();

    let cfg = tool.join("sync-hooks.json");
    let inst = install_hook(&InstallRequest {
        tool_root: tool.clone(),
        hook_name: "Rules-Check".to_owned(),
        scope: "project".to_owned(),
        target_project: new_proj.to_string_lossy().into_owned(),
        events: vec!["SessionStart".to_owned()],
        clients: vec!["claude".to_owned()],
        timeout: None,
        profile: String::new(),
        config_path: String::new(),
        result_path: None,
        batch_backup_stamp: "w5r".to_owned(),
        skip_registry_write: true,
    });
    assert!(inst.error.is_none(), "{:?}", inst.error);
    let mut old_rec = inst.record.unwrap();
    old_rec.target_project_root = old_proj.to_string_lossy().into_owned();

    old_rec.id = nhm_manager::registry::model::derive_install_record_id(
        &old_rec.friendly_name,
        &old_rec.target_project_root,
        &old_rec.profile,
    );

    // Put matching runtime metadata so Tier 1 proves NewName == OldName.
    let meta_dir = new_proj.join(".claude/hooks/Numera-Hook-Maker/Rules-Check");
    fs::create_dir_all(&meta_dir).unwrap();
    fs::write(
        meta_dir.join(".hookmaker-runtime.json"),
        json!({"recordId": old_rec.id}).to_string(),
    )
    .unwrap();

    let mut reg = InstallRegistry::default();
    reg.installs.push(RegistryRecord::Managed(old_rec.clone()));
    save_install_registry(&tool, &reg).unwrap();

    // Direct batch relocation test.
    let out = invoke_project_relocation(
        &old_rec.target_project_root,
        &new_proj.to_string_lossy(),
        &[old_rec.clone()],
        &tool,
        &cfg,
        false,
    );
    assert_eq!(out.install_failed, 0);
    assert!(out.installed >= 1);

    // Reset registry to test wizard Enter=accept on the single guess.
    let mut reg2 = InstallRegistry::default();
    reg2.installs.push(RegistryRecord::Managed(old_rec.clone()));
    save_install_registry(&tool, &reg2).unwrap();
    let mut input = std::io::Cursor::new(b"\n\n".as_slice());
    let mut output = Vec::new();
    let res = run_fix_relocated_projects(&mut input, &mut output, &tool, &cfg);
    assert!(res.is_ok(), "{res:?}");

    // Reset registry to test double-quoted path input accepted cleanly.
    let mut reg3 = InstallRegistry::default();
    reg3.installs.push(RegistryRecord::Managed(old_rec));
    save_install_registry(&tool, &reg3).unwrap();
    let quoted_bytes = format!("\n\"{}\"\n", new_proj.display()).into_bytes();
    let mut input_q = std::io::Cursor::new(quoted_bytes.as_slice());
    let mut output_q = Vec::new();
    let res_q = run_fix_relocated_projects(&mut input_q, &mut output_q, &tool, &cfg);
    assert!(res_q.is_ok(), "{res_q:?}");
    let text_q = String::from_utf8_lossy(&output_q);
    assert!(
        !text_q.contains("Directory does not exist"),
        "quoted path rejected: {text_q}"
    );
}
