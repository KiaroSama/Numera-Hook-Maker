use std::fs;

use nhm_core::clock::{Duration, Utc};
use nhm_core::hash::sha256_hex;
use nhm_core::paths::normalize_path;
use serde_json::json;
use tempfile::TempDir;

use super::{
    get_deployment_ack_path, get_deployment_configuration_path, get_deployment_cooldown_path,
    has_tz_suffix, invoke_deployment_acknowledgment, is_full_commit_sha, read_deployment_evidence,
    read_deployment_evidence_config, test_deployment_acknowledgment,
    test_deployment_evidence_document,
};

const SHA40: &str = "0123456789abcdef0123456789abcdef01234567";
const SHA64: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[test]
fn config_path_priority_sha_and_tz_suffix_checks() {
    let dir = TempDir::new().unwrap();
    assert!(get_deployment_configuration_path(dir.path()).is_none());

    let j = dir.path().join("wrangler.json");
    let jc = dir.path().join("wrangler.jsonc");
    let t = dir.path().join("wrangler.toml");
    fs::write(&j, "{}").unwrap();
    assert_eq!(get_deployment_configuration_path(dir.path()), Some(j));
    fs::write(&jc, "{}").unwrap();
    assert_eq!(get_deployment_configuration_path(dir.path()), Some(jc));
    fs::write(&t, "name = \"x\"\n").unwrap();
    assert_eq!(get_deployment_configuration_path(dir.path()), Some(t));

    assert!(is_full_commit_sha(SHA40));
    assert!(is_full_commit_sha(SHA64));
    assert!(!is_full_commit_sha(&SHA40.to_ascii_uppercase()));
    assert!(!is_full_commit_sha("abc123"));

    assert!(has_tz_suffix("2026-01-01T00:00:00Z"));
    assert!(has_tz_suffix("2026-01-01T00:00:00z"));
    assert!(has_tz_suffix("2026-01-01T00:00:00+03:30"));
    assert!(has_tz_suffix("2026-01-01 00:00:00-0400"));
    assert!(!has_tz_suffix("2026-01-01T00:00:00"));
    assert!(!has_tz_suffix("2026-01-01+ab:cd"));
}

#[test]
fn read_evidence_and_config_handle_bom_size_limits_and_invalid_inputs() {
    let dir = TempDir::new().unwrap();
    assert!(read_deployment_evidence(&dir.path().join("missing.json")).is_err());
    assert!(read_deployment_evidence(dir.path()).is_err());

    let ev = dir.path().join("ev.json");
    let payload = format!("\u{feff}{}", json!({"schema": 1}));
    fs::write(&ev, payload.as_bytes()).unwrap();
    let parsed = read_deployment_evidence(&ev).unwrap();
    assert_eq!(parsed.document["schema"], 1);
    assert_eq!(parsed.hash, sha256_hex(payload.as_bytes()));

    let big = dir.path().join("big.json");
    fs::write(&big, vec![b' '; 65_537]).unwrap();
    assert!(read_deployment_evidence(&big).is_err());

    let bad_utf8 = dir.path().join("bad.json");
    fs::write(&bad_utf8, [0xffu8, 0xfe]).unwrap();
    assert!(read_deployment_evidence(&bad_utf8).is_err());

    let cfg = dir.path().join("wrangler.toml");
    fs::write(&cfg, b"name = \"app\"\n").unwrap();
    assert_eq!(
        read_deployment_evidence_config(&cfg).unwrap(),
        sha256_hex(b"name = \"app\"\n")
    );
    assert!(read_deployment_evidence_config(dir.path()).is_err());
}

#[test]
fn evidence_document_and_acknowledgment_verification_round_trip() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().to_string_lossy().into_owned();
    let state = dir.path().join("state");
    fs::create_dir_all(&state).unwrap();
    let cfg = dir.path().join("wrangler.toml");
    fs::write(&cfg, "name = \"worker\"\n").unwrap();

    assert!(get_deployment_ack_path(&root, "other", SHA40, &state).is_err());
    assert!(get_deployment_ack_path(&root, "claude", "bad", &state).is_err());
    let ack_path = get_deployment_ack_path(&root, "claude", SHA40, &state).unwrap();
    assert_eq!(
        ack_path,
        get_deployment_ack_path(&root.to_ascii_uppercase(), "claude", SHA40, &state).unwrap()
    );
    let cooldown = get_deployment_cooldown_path(&root, "claude", SHA40, &cfg, &state).unwrap();
    assert!(
        cooldown
            .to_string_lossy()
            .contains("CloudflareDeploy-cooldown-")
    );

    let now = (Utc::now() - Duration::from_secs(5)).to_rfc3339();
    let deployed = json!({
        "schema": 1,
        "projectRoot": normalize_path(&root),
        "client": "claude",
        "commit": SHA40,
        "result": "deployed",
        "reason": "Release shipped",
        "environment": "prod",
        "service": "worker",
        "version": "1.0.0",
        "postcheck": "health 200 OK",
        "verifiedUtc": now
    });
    assert!(test_deployment_evidence_document(
        &deployed, &root, "claude", SHA40
    ));

    let no_ship = json!({
        "schema": 1,
        "projectRoot": normalize_path(&root),
        "client": "codex",
        "commit": SHA64,
        "result": "no-ship",
        "reason": "Docs only"
    });
    assert!(test_deployment_evidence_document(
        &no_ship, &root, "codex", SHA64
    ));

    let future = (Utc::now() + Duration::from_mins(5)).to_rfc3339();
    for (k, v) in [
        ("schema", json!(2)),
        ("client", json!("codex")),
        ("commit", json!(SHA64)),
        ("projectRoot", json!("/other")),
        ("result", json!("pending")),
        ("reason", json!(" ")),
        ("extra", json!("nope")),
        ("version", json!(123)),
        ("postcheck", json!("")),
        ("verifiedUtc", json!("2026-01-01T00:00:00")),
        ("verifiedUtc", json!(future)),
    ] {
        let mut bad = deployed.clone();
        bad[k] = v;
        assert!(
            !test_deployment_evidence_document(&bad, &root, "claude", SHA40),
            "{k}"
        );
    }

    // Write valid evidence + matching ack record and verify end-to-end
    let ev_path = dir.path().join("evidence.json");
    let ev_bytes = deployed.to_string().into_bytes();
    fs::write(&ev_path, &ev_bytes).unwrap();
    let cfg_hash = read_deployment_evidence_config(&cfg).unwrap();
    let ack_rec = json!({
        "schema": 1,
        "projectRoot": normalize_path(&root),
        "client": "claude",
        "commit": SHA40,
        "configHash": cfg_hash,
        "result": "deployed",
        "evidencePath": normalize_path(&ev_path.to_string_lossy()),
        "evidenceHash": sha256_hex(&ev_bytes)
    });
    fs::write(&ack_path, ack_rec.to_string()).unwrap();
    assert!(test_deployment_acknowledgment(
        &root, "claude", SHA40, &cfg, &state
    ));

    // Tampering evidence invalidates ack
    fs::write(&ev_path, format!("{} ", deployed)).unwrap();
    assert!(!test_deployment_acknowledgment(
        &root, "claude", SHA40, &cfg, &state
    ));

    // invoke_deployment_acknowledgment fails closed on unconfirmed review / non-git root
    assert_eq!(
        invoke_deployment_acknowledgment(&root, "claude", SHA40, &ev_path, false),
        1
    );
    assert_eq!(
        invoke_deployment_acknowledgment(&root, "claude", SHA40, &ev_path, true),
        1
    );
}
