use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_manager::capability::{
    client_ids, client_selection_values, get_client_capability, logical_events, resolve_client_set,
    resolve_event_plan, resolve_logical_event, test_event_blocking, test_event_matcher,
};
use nhm_manager::ci_tools::{
    TrustAction, run_repository_trust, validate_sync_config_file, validate_sync_config_value,
};
use nhm_manager::registry::model::{
    ClientSubrecord, InstallRecord, MANAGED_RECORD_SCHEMA_VERSION, ManifestEntry,
    NativeGitSubrecord,
};
use nhm_manager::registry::validate::{
    ValidationVerdict, get_canonical_client_settings_path, get_canonical_path_or_null,
    is_valid_sha256_hex, validate_managed_record,
};
use serde_json::json;
use tempfile::tempdir;

const VALID_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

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
        .env("XDG_STATE_HOME", root.join("xdgstate"))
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

fn base_managed_record(root: &str) -> InstallRecord {
    InstallRecord {
        id: "abcdef1234".to_owned(),
        schema: MANAGED_RECORD_SCHEMA_VERSION,
        friendly_name: "Rules-Check".to_owned(),
        internal_name: "Rules-Check".to_owned(),
        scope: "project".to_owned(),
        target_project_root: root.to_owned(),
        record_type: "managed".to_owned(),
        ..InstallRecord::default()
    }
}

#[test]
fn validate_managed_record_and_path_helpers_cover_all_branches() {
    let dir = tempdir().unwrap();
    let root = dunce::canonicalize(dir.path()).unwrap();
    let root_s = root.to_string_lossy().into_owned();
    let settings = root
        .join(".claude/settings.local.json")
        .to_string_lossy()
        .into_owned();
    let hook_bin = root
        .join(".git/hooks/pre-push")
        .to_string_lossy()
        .into_owned();

    assert_eq!(ValidationVerdict::ok().reason, "");
    assert!(!ValidationVerdict::fail("bad").ok);
    assert_eq!(get_canonical_path_or_null(""), None);
    assert_eq!(get_canonical_path_or_null("   "), None);
    assert_eq!(get_canonical_path_or_null("bad\0path"), None);
    assert!(get_canonical_path_or_null(&format!("  {root_s}/  ")).is_some());

    assert_eq!(
        get_canonical_client_settings_path("nope", "project", &root_s),
        None
    );
    assert_eq!(
        get_canonical_client_settings_path("claude", "project", "  "),
        None
    );
    assert_eq!(
        get_canonical_client_settings_path("claude", "workspace", &root_s),
        None
    );
    for (cid, tail) in [
        ("claude", "settings.local.json"),
        ("codex", "hooks.json"),
        ("antigravity", "numera-hooks.json"),
        ("opencode", "numera-hooks.json"),
    ] {
        assert!(
            get_canonical_client_settings_path(cid, "project", &root_s)
                .unwrap()
                .ends_with(tail)
        );
    }
    if dirs::home_dir().is_some() {
        assert!(
            get_canonical_client_settings_path("claude", "global", "")
                .unwrap()
                .ends_with("settings.json")
        );
    }

    assert!(is_valid_sha256_hex(VALID_HEX));
    assert!(is_valid_sha256_hex(&format!(
        "  {}  ",
        VALID_HEX.to_ascii_uppercase()
    )));
    assert!(!is_valid_sha256_hex(&VALID_HEX[..63]));
    assert!(!is_valid_sha256_hex(&format!("{VALID_HEX}0")));
    assert!(!is_valid_sha256_hex(&format!("g{}", &VALID_HEX[1..])));

    type RecordMut = fn(&mut InstallRecord, &str, &str);
    let failures: [(&str, RecordMut); 13] = [
        ("discovered record", |r, _, _| {
            r.record_type = "discovered".to_owned()
        }),
        ("unsupported schema version", |r, _, _| {
            r.schema = MANAGED_RECORD_SCHEMA_VERSION + 1
        }),
        ("needs migration", |r, _, _| {
            r.schema = MANAGED_RECORD_SCHEMA_VERSION - 1
        }),
        ("missing id", |r, _, _| r.id = "  ".to_owned()),
        ("missing friendlyName", |r, _, _| r.friendly_name.clear()),
        ("invalid scope", |r, _, _| r.scope = "workspace".to_owned()),
        ("missing targetProjectRoot", |r, _, _| {
            r.target_project_root = "   ".to_owned()
        }),
        ("invalid settingsPath", |r, _, _| {
            r.clients.insert(
                "claude".to_owned(),
                Some(ClientSubrecord {
                    installed: true,
                    events: vec!["SessionStart".to_owned()],
                    ..Default::default()
                }),
            );
        }),
        ("empty events array", |r, s, _| {
            r.clients.insert(
                "claude".to_owned(),
                Some(ClientSubrecord {
                    installed: true,
                    settings_path: s.to_owned(),
                    ..Default::default()
                }),
            );
        }),
        ("malformed manifest entry", |r, s, _| {
            r.clients.insert(
                "claude".to_owned(),
                Some(ClientSubrecord {
                    installed: true,
                    settings_path: s.to_owned(),
                    events: vec!["SessionStart".to_owned()],
                    installed_manifest: vec![ManifestEntry {
                        path: String::new(),
                        hash: VALID_HEX.to_owned(),
                    }],
                    ..Default::default()
                }),
            );
        }),
        ("malformed manifest entry", |r, s, _| {
            r.clients.insert(
                "claude".to_owned(),
                Some(ClientSubrecord {
                    installed: true,
                    settings_path: s.to_owned(),
                    events: vec!["SessionStart".to_owned()],
                    installed_manifest: vec![ManifestEntry {
                        path: "hook.exe".to_owned(),
                        hash: "not-hex".to_owned(),
                    }],
                    ..Default::default()
                }),
            );
        }),
        ("missing wrapperPath", |r, _, _| {
            r.native_git = Some(NativeGitSubrecord {
                installed: true,
                expected_stages: vec!["pre-push".to_owned()],
                ..Default::default()
            });
        }),
        ("expectedStages has empty entry", |r, _, h| {
            r.native_git = Some(NativeGitSubrecord {
                installed: true,
                wrapper_path: h.to_owned(),
                expected_stages: vec!["  ".to_owned()],
                ..Default::default()
            });
        }),
    ];
    for (needle, mutate) in failures {
        let mut rec = base_managed_record(&root_s);
        mutate(&mut rec, &settings, &hook_bin);
        let v = validate_managed_record(&rec);
        assert!(
            !v.ok && v.reason.contains(needle),
            "expected '{needle}', got '{}'",
            v.reason
        );
    }

    let mut valid = base_managed_record("   ");
    valid.scope = "global".to_owned();
    valid.clients.insert("empty".to_owned(), None);
    valid.clients.insert(
        "codex".to_owned(),
        Some(ClientSubrecord {
            installed: false,
            ..Default::default()
        }),
    );
    valid.clients.insert(
        "claude".to_owned(),
        Some(ClientSubrecord {
            installed: true,
            settings_path: settings,
            events: vec!["SessionStart".to_owned()],
            installed_manifest: vec![ManifestEntry {
                path: "hook.exe".to_owned(),
                hash: VALID_HEX.to_owned(),
            }],
            ..Default::default()
        }),
    );
    valid.native_git = Some(NativeGitSubrecord {
        installed: true,
        wrapper_path: hook_bin,
        expected_stages: vec!["pre-push".to_owned()],
        ..Default::default()
    });
    assert!(validate_managed_record(&valid).ok);
}

#[test]
fn validate_sync_config_covers_every_error_and_valid_file() {
    let cases = [
        (json!([]), "profiles array"),
        (json!({}), "profiles array"),
        (json!({"profiles": null}), "profiles array"),
        (json!({"profiles": "bad"}), "must be an array"),
        (
            json!({"profiles": [{"name": "A", "routes": []}]}),
            "non-empty id",
        ),
        (
            json!({"profiles": [{"id": "p1", "name": "A", "routes": []}, {"id": "p1", "name": "B", "routes": []}]}),
            "duplicate profile id",
        ),
        (
            json!({"profiles": [{"id": "p1", "name": "  ", "routes": []}]}),
            "non-empty name",
        ),
        (
            json!({"profiles": [{"id": "p1", "name": "A"}]}),
            "routes array",
        ),
        (
            json!({"profiles": [{"id": "p1", "name": "A", "routes": null}]}),
            "null routes value",
        ),
        (
            json!({"profiles": [{"id": "p1", "name": "A", "routes": 42}]}),
            "not an array",
        ),
        (
            json!({"profiles": [{"id": "p1", "name": "A", "routes": [{}]}]}),
            "non-empty id",
        ),
        (
            json!({"profiles": [{"id": "p1", "name": "A", "routes": [
                {"id": "r1", "source": {"root": "a", "name": "A"}, "destination": {"root": "b", "name": "B"}},
                {"id": "r1", "source": {"root": "a", "name": "A"}, "destination": {"root": "b", "name": "B"}}
            ]}]}),
            "duplicate route id",
        ),
        (
            json!({"profiles": [{"id": "p1", "name": "A", "routes": [{"id": "r1"}]}]}),
            "source.root",
        ),
        (
            json!({"profiles": [{"id": "p1", "name": "A", "routes": [{"id": "r1", "source": {"root": "  ", "name": "S"}}]}]}),
            "source.root",
        ),
        (
            json!({"profiles": [{"id": "p1", "name": "A", "routes": [{"id": "r1", "source": {"root": "a", "name": ""}}]}]}),
            "source.name",
        ),
        (
            json!({"profiles": [{"id": "p1", "name": "A", "routes": [{"id": "r1", "source": {"root": "a", "name": "S"}}]}]}),
            "destination.root",
        ),
        (
            json!({"profiles": [{"id": "p1", "name": "A", "routes": [{"id": "r1", "source": {"root": "a", "name": "S"}, "destination": {"root": ""}}]}]}),
            "destination.root",
        ),
        (
            json!({"profiles": [{"id": "p1", "name": "A", "routes": [{"id": "r1", "source": {"root": "a", "name": "S"}, "destination": {"root": "b", "name": " "}}]}]}),
            "destination.name",
        ),
    ];
    for (val, expected) in cases {
        let res = validate_sync_config_value(&val);
        assert!(
            !res.ok && res.reason.contains(expected),
            "got '{}' for {val}",
            res.reason
        );
    }
    let valid = json!({"profiles": [{"id": "p1", "name": "Team", "routes": [{"id": "r1", "source": {"root": "a", "name": "A"}, "destination": {"root": "b", "name": "B"}}]}]});
    assert!(validate_sync_config_value(&valid).ok);

    let dir = tempdir().unwrap();
    assert!(
        validate_sync_config_file(&dir.path().join("missing.json"))
            .unwrap_err()
            .contains("Failed reading")
    );
    let bad_json = dir.path().join("bad.json");
    fs::write(&bad_json, "{not-json").unwrap();
    assert!(
        validate_sync_config_file(&bad_json)
            .unwrap_err()
            .contains("Invalid JSON")
    );
    let bad_struct = dir.path().join("struct.json");
    fs::write(&bad_struct, "{}").unwrap();
    let err = validate_sync_config_file(&bad_struct).unwrap_err();
    assert!(
        err.starts_with("The config") && err.ends_with('.'),
        "err={err}"
    );
    let bom_valid = dir.path().join("bom.json");
    fs::write(&bom_valid, format!("\u{feff}{valid}")).unwrap();
    assert_eq!(
        validate_sync_config_file(&bom_valid).unwrap(),
        "Configuration is valid."
    );
}

#[test]
fn capability_covers_all_clients_events_and_errors() {
    assert_eq!(
        client_ids(),
        &["claude", "codex", "antigravity", "opencode"]
    );
    assert_eq!(logical_events().len(), 12);
    assert_eq!(
        client_selection_values(),
        &["All", "Claude", "Codex", "Antigravity", "OpenCode"]
    );

    assert_eq!(resolve_logical_event(""), None);
    assert_eq!(resolve_logical_event("  "), None);
    assert_eq!(resolve_logical_event("pretooluse"), Some("PreToolUse"));
    assert_eq!(resolve_logical_event("postcompact"), Some("PostCompact"));
    assert_eq!(
        resolve_logical_event("subagentstart"),
        Some("SubagentStart")
    );
    assert_eq!(resolve_logical_event("nope"), None);

    assert_eq!(get_client_capability("claude").unwrap().id, "claude");
    assert_eq!(get_client_capability("CODEX").unwrap().id, "codex");
    assert_eq!(
        get_client_capability("antigravity").unwrap().id,
        "antigravity"
    );
    assert_eq!(get_client_capability("agy").unwrap().id, "antigravity");
    assert_eq!(get_client_capability("OpenCode").unwrap().id, "opencode");
    assert!(get_client_capability("unknown-client").is_err());

    assert!(resolve_client_set("").is_err());
    assert!(resolve_client_set("claude, ,codex").is_err());
    assert!(resolve_client_set("claude,bogus").is_err());
    assert_eq!(
        resolve_client_set("agy,claude,claude").unwrap(),
        vec!["antigravity", "claude"]
    );
    assert_eq!(resolve_client_set("both").unwrap(), vec!["claude", "codex"]);
    assert_eq!(
        resolve_client_set("all").unwrap(),
        vec!["claude", "codex", "antigravity", "opencode"]
    );

    let events = vec!["SessionStart".to_owned(), "PreToolUse".to_owned()];
    let all_clients: Vec<String> = client_ids().iter().map(|s| (*s).to_owned()).collect();
    let plan = resolve_event_plan(&events, &all_clients).unwrap();
    assert!(!plan.degraded && plan.per_client.len() == 4 && plan.per_client[0].physical.len() == 2);
    let degraded =
        resolve_event_plan(&["UnknownEvent".to_owned()], &["claude".to_owned()]).unwrap();
    assert!(degraded.degraded && degraded.per_client[0].unsupported == vec!["UnknownEvent"]);
    assert!(resolve_event_plan(&events, &["nope".to_owned()]).is_err());

    assert_eq!(test_event_matcher("claude", "PreToolUse"), Ok(true));
    assert_eq!(test_event_matcher("claude", "UnknownEvent"), Ok(false));
    assert!(test_event_matcher("nope", "PreToolUse").is_err());
    assert_eq!(test_event_blocking("claude", "PermissionRequest"), Ok(true));
    assert_eq!(test_event_blocking("codex", "PermissionRequest"), Ok(false));
    assert_eq!(test_event_blocking("antigravity", "PostToolUse"), Ok(true));
    assert_eq!(test_event_blocking("opencode", "PreToolUse"), Ok(true));
    assert_eq!(test_event_blocking("opencode", "PostToolUse"), Ok(false));
    assert!(test_event_blocking("nope", "PreToolUse").is_err());
}

#[test]
fn repository_trust_covers_status_approve_revoke_and_non_repo_error() {
    const CHILD: &str = "NHM_W6_TRUST";
    if let Some(sb) = child_root::resolve(CHILD) {
        let root = Path::new(&sb);
        let tool = root.join("tool");
        let plain = root.join("plain");
        let repo = root.join("repo");
        fs::create_dir_all(&tool).unwrap();
        fs::create_dir_all(&plain).unwrap();
        fs::create_dir_all(repo.join(".git")).unwrap();

        let err =
            run_repository_trust(&tool, &plain.to_string_lossy(), TrustAction::Status).unwrap_err();
        assert_eq!(err.0, 3);
        let repo_s = repo.to_string_lossy().into_owned();
        assert!(
            run_repository_trust(&tool, &repo_s, TrustAction::Status)
                .unwrap()
                .contains("not-approved")
        );
        assert_eq!(
            run_repository_trust(
                &tool,
                &repo_s,
                TrustAction::Approve {
                    owner_confirmed: false
                }
            )
            .unwrap_err()
            .0,
            3
        );
        assert!(
            run_repository_trust(
                &tool,
                &repo_s,
                TrustAction::Approve {
                    owner_confirmed: true
                }
            )
            .unwrap()
            .contains("approved")
        );
        assert!(
            run_repository_trust(&tool, &repo_s, TrustAction::Status)
                .unwrap()
                .contains("approved")
        );
        assert!(
            run_repository_trust(&tool, &repo_s, TrustAction::Revoke)
                .unwrap()
                .contains("revoked")
        );
        assert!(
            run_repository_trust(&tool, &repo_s, TrustAction::Status)
                .unwrap()
                .contains("not-approved")
        );
        return;
    }
    let dir = tempdir().unwrap();
    run_isolated(
        "repository_trust_covers_status_approve_revoke_and_non_repo_error",
        CHILD,
        dir.path(),
    );
}

#[path = "../../nhm-core/tests/support/child_root.rs"]
mod child_root;
