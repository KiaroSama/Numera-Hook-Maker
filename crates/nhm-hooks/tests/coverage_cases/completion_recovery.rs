use super::{
    ledger::CompletionLedger,
    recovery::{set_verified_incident_recovery, test_recovery_receipt_retained},
};
use nhm_core::hash::{sha256_hex, short_hash};
use serde_json::json;
use std::{fs, process::Command};

#[test]
fn recovery_links_exact_original_bytes_and_rejects_replacement() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(root)
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{args:?}: {out:?}");
    };
    git(&["init"]);
    fs::write(root.join("README.md"), "# Fixture\n").unwrap();
    git(&["add", "README.md"]);
    git(&[
        "-c",
        "user.name=Fixture",
        "-c",
        "user.email=fixture@example.invalid",
        "-c",
        "commit.gpgsign=false",
        "commit",
        "-m",
        "seed",
    ]);
    let state = root.join("state");
    fs::create_dir(&state).unwrap();
    let pk = "fixture";
    let key = short_hash("suite-id|fail||");
    let make = |id: &str, success: bool| {
        let path = state.join(format!("TestRunGuard-result-{pk}-{id}.json"));
        let doc = json!({
            "runId": id, "commandFingerprint": "suite-id",
            "projectFingerprint": "test-fixture", "workingDirectory": root,
            "startedUtc": if success {"2020-01-01T10:31:00Z"} else {"2020-01-01T10:00:00Z"},
            "endedUtc": if success {"2020-01-01T10:35:00Z"} else {"2020-01-01T10:30:00Z"},
            "overall": if success {"ok"} else {"fail"},
            "exitCode": if success {0} else {1},
            "terminated": false, "leakedProcessIds": [],
        });
        fs::write(&path, serde_json::to_vec(&doc).unwrap()).unwrap();
        path
    };
    let a = make("original-a", false);
    let z = make("original-z", false);
    let rec = make("recovery", true);
    let before = [&a, &z, &rec].map(|p| fs::read(p).unwrap());
    let mut ledger = CompletionLedger::load(&state, root.to_str().unwrap(), pk, 12);
    let reason = "The same integration suite was rerun on this disposable project after correcting its fixture and completed successfully.";
    assert!(!test_recovery_receipt_retained(&ledger, "recovery"));
    set_verified_incident_recovery(&mut ledger, &key, "recovery", reason).unwrap();
    let pin = ledger.recovery_associations[&key].clone();
    assert_eq!(pin["incidentKey"], key);
    assert_eq!(pin["negativeReceipts"].as_array().unwrap().len(), 2);
    for (i, id) in ["original-a", "original-z"].into_iter().enumerate() {
        assert_eq!(pin["negativeReceipts"][i]["runId"], id);
        assert_eq!(
            pin["negativeReceipts"][i]["receiptSha256"],
            sha256_hex(&before[i])
        );
        assert!(test_recovery_receipt_retained(&ledger, id));
    }
    assert_eq!(pin["recoveryReceiptSha256"], sha256_hex(&before[2]));
    assert!(test_recovery_receipt_retained(&ledger, "recovery"));
    assert!(!test_recovery_receipt_retained(&ledger, ""));
    assert_eq!(
        ledger.resolved_incidents.as_slice(),
        std::slice::from_ref(&key)
    );
    set_verified_incident_recovery(&mut ledger, &key, "recovery", reason).unwrap();
    assert_eq!(ledger.recovery_associations[&key], pin);
    make("second-recovery", true);
    let err =
        set_verified_incident_recovery(&mut ledger, &key, "second-recovery", reason).unwrap_err();
    assert!(err.contains("Different recovery already pinned"), "{err}");
    assert_eq!(ledger.recovery_associations[&key], pin);
    assert_eq!([&a, &z, &rec].map(|p| fs::read(p).unwrap()), before);
}
