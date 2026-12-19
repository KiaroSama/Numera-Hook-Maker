use std::{fs, path::Path};

use nhm_core::{git_meta::RepositoryStateEvidence, hash::sha256_hex};
use nhm_hooks::test_completion_check::audit::export_completion_evidence_audit;
use serde_json::{Value, json};
use tempfile::tempdir;

fn evidence(root: &Path) -> RepositoryStateEvidence {
    RepositoryStateEvidence {
        project_key: "fixture".into(),
        repository_state_fingerprint: "tree".into(),
        state: "available".into(),
        binding_fingerprint: "tree".into(),
        diagnosis: String::new(),
        repository_root: root.to_string_lossy().into_owned(),
        git_environment: Default::default(),
    }
}

#[test]
fn audit_pairs_matching_receipts_and_keeps_malformed_and_unpaired_runs_advisory() {
    let dir = tempdir().unwrap();
    let state = dir.path();
    let result_kind = "TestRunGuard-result-fixture-receipt.json";
    let receipt = json!({
        "runId":"paired", "overall":"ok", "commandFingerprint":"test", "projectFingerprint":"tree",
        "startedUtc":"2026-01-03T11:00:01Z", "endedUtc":"2026-01-03T11:00:20Z",
    });
    let obs = |run: &str| {
        json!({
            "runId":run, "commandFingerprint":"test", "projectFingerprint":"tree",
            "observedUtc":"2026-01-03T11:00:00Z", "runIdControlled":true,
        })
    };
    let originals = [
        (result_kind, receipt.to_string()),
        (
            "TestRunGuard-observed-fixture-paired.json",
            obs("paired").to_string(),
        ),
        (
            "TestRunGuard-observed-fixture-unpaired.json",
            obs("unpaired").to_string(),
        ),
        (
            "TestRunGuard-active-fixture-broken.json",
            "{not-json".into(),
        ),
    ];
    for (name, data) in &originals {
        fs::write(state.join(name), data).unwrap();
    }
    fs::write(state.join("TestRunGuard-result-other.json"), "{}").unwrap();
    let output = state.join("audit.json");
    export_completion_evidence_audit(&output, state, "fixture", 24, &evidence(state)).unwrap();

    let report: Value = serde_json::from_slice(&fs::read(output).unwrap()).unwrap();
    assert_eq!(report["projectKey"], "fixture");
    assert_eq!(report["repositoryStateFingerprint"], "tree");
    assert_eq!(report["gateWaived"], false);
    let snapshots = report["originals"].as_array().unwrap();
    assert_eq!(snapshots.len(), originals.len());
    for (name, data) in &originals {
        let snapshot = snapshots
            .iter()
            .find(|row| row["path"].as_str().unwrap().ends_with(name))
            .unwrap();
        assert_eq!(snapshot["sha256"], sha256_hex(data.as_bytes()));
        assert_eq!(fs::read(state.join(name)).unwrap(), data.as_bytes());
    }
    let rows = report["observations"].as_array().unwrap();
    let find_run = |run: &str| rows.iter().find(|row| row["runId"] == run).unwrap();
    let paired = find_run("paired");
    assert_eq!(paired["pairStatus"], "PAIRED");
    assert_eq!(paired["candidateOverall"], "ok");
    assert_eq!(
        paired["pairedResultHash"],
        sha256_hex(receipt.to_string().as_bytes())
    );
    let unpaired = find_run("unpaired");
    assert_eq!(unpaired["pairStatus"], "UNPAIRED");
    assert_eq!(unpaired["failedField"], "resultDocument:missing");
    assert_eq!(
        find_run("TestRunGuard-active-fixture-broken")["failedField"],
        "evidenceDocument:malformed"
    );
    assert!(
        rows.iter()
            .all(|row| row["verdict"] == "UNKNOWN" && row["gateWaived"] == false)
    );
}

#[test]
fn audit_preserves_existing_destination_and_rejects_missing_parent_or_oversized_input() {
    let dir = tempdir().unwrap();
    let state = dir.path();
    let repo = evidence(state);
    let output = state.join("audit.json");
    fs::write(&output, "original report").unwrap();
    let export = |path: &Path| export_completion_evidence_audit(path, state, "fixture", 24, &repo);
    assert!(export(&output).unwrap_err().contains("Original untouched"));
    assert_eq!(fs::read_to_string(&output).unwrap(), "original report");
    let missing_parent = state.join("not-created").join("audit.json");
    assert!(
        export(&missing_parent)
            .unwrap_err()
            .contains("directory must already exist")
    );
    assert!(!missing_parent.parent().unwrap().exists());

    let oversized = state.join("TestRunGuard-result-fixture-large.json");
    fs::File::create(&oversized)
        .unwrap()
        .set_len(1_048_577)
        .unwrap();
    let fresh = state.join("new-audit.json");
    assert!(export(&fresh).unwrap_err().contains("<=1 MiB"));
    assert!(!fresh.exists());
    assert_eq!(fs::metadata(oversized).unwrap().len(), 1_048_577);
}
