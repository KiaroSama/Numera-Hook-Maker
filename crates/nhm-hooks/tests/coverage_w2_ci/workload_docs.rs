use std::fs;

use nhm_core::clock::{Duration, Utc};
use nhm_core::repo_trust::get_repository_physical_root;
use nhm_hooks::ci_status_check::{
    api::repo_identity_hash,
    docs_carryover::{
        get_docs_only_carryover, get_verified_green_base, test_docs_cargo_lock_data,
        test_no_required_status_checks,
    },
    literal::get_ci_literal_workflow,
    reviewed::{convert_from_ci_reviewed_policy, get_ci_reviewed_expectation},
    workload::get_ci_run_snapshot,
};
use serde_json::json;
use tempfile::TempDir;

use super::{BLOB, PARENT, REPO, SHA, authed_ctx, cache_api, cache_git, lines};

#[test]
fn docs_carryover_full_happy_and_negative_branches_cross_platform() {
    let dir = TempDir::new().unwrap();
    let state_path = dir.path().join("state.txt");
    let policy_path = dir.path().join("policy.json");
    let cwd = "repo";
    let ref_args = [
        "for-each-ref",
        "--format=%(refname:short)|%(upstream:remotename)|%(upstream:remoteref)|%(upstream:short)|%(objectname)",
        "refs/heads/main",
    ];
    let done_at = (Utc::now() - Duration::from_secs(60)).to_rfc3339();
    let wf_text = "name: CI\non: [workflow_dispatch]\njobs:\n  build:\n    name: Build\n    runs-on: ubuntu-24.04\n    steps:\n      - name: Run tests\n        run: echo ok";

    let setup_base_ctx = |sid: &str| {
        let mut c = authed_ctx(&dir, cwd, sid);
        cache_git(
            &mut c,
            cwd,
            &ref_args,
            &[&format!("main|origin|refs/heads/main|origin/main|{SHA}")],
        );
        cache_git(
            &mut c,
            cwd,
            &["remote", "get-url", "origin"],
            &["https://github.com/Acme/Fixture.git"],
        );
        cache_git(
            &mut c,
            cwd,
            &["log", "-1", "--format=%B", SHA],
            &["docs: update [skip ci]"],
        );
        cache_git(
            &mut c,
            cwd,
            &["rev-list", "--first-parent", "--max-count=9", SHA],
            &[SHA, PARENT],
        );
        cache_git(
            &mut c,
            cwd,
            &["rev-list", "--parents", "-n", "1", SHA],
            &[&format!("{SHA} {PARENT}")],
        );
        cache_git(
            &mut c,
            cwd,
            &["diff", "--name-only", "--no-renames", PARENT, SHA],
            &["README.md"],
        );
        cache_git(
            &mut c,
            cwd,
            &["ls-tree", "-r", "--name-only", SHA],
            &["README.md", "src/lib.rs"],
        );
        cache_git(
            &mut c,
            cwd,
            &[
                "grep",
                "--threads=1",
                "-I",
                "-l",
                "-i",
                "-F",
                "-e",
                "README.md",
                "-e",
                "README.md",
                SHA,
                "--",
            ],
            &[],
        );
        cache_git(
            &mut c,
            cwd,
            &[
                "grep",
                "--threads=1",
                "-I",
                "-l",
                "-i",
                "-E",
                "-e",
                r"readFile|read_text|read_bytes|ReadAllText|Get-Content|open[[:space:]]*\(|fopen|ifstream|File\.read|File\.Read|rglob[[:space:]]*\(|glob[[:space:]]*\(|include_str!|include_bytes!|read_dir|walkdir|os\.walk|readdir|ls-files|ls-tree|doctest|remark-extract|mdx|markdown-loader|md-loader|long_description|readme[[:space:]]*=|sphinx|mkdocs|docusaurus|mdbook|markdown|docs[/\\]|['\x22]docs['\x22]",
                SHA,
                "--",
            ],
            &[],
        );
        cache_git(
            &mut c,
            cwd,
            &["ls-tree", "-r", SHA],
            &[&format!("100644 blob {BLOB}\tREADME.md")],
        );
        cache_git(
            &mut c,
            cwd,
            &[
                "ls-tree",
                "-r",
                "--name-only",
                PARENT,
                "--",
                ".github/workflows",
            ],
            &[".github/workflows/ci.yml", ".github/workflows/gitleaks.yml"],
        );
        cache_git(
            &mut c,
            cwd,
            &["show", &format!("{PARENT}:.github/workflows/ci.yml")],
            &wf_text.lines().collect::<Vec<_>>(),
        );
        let scan_text = "name: Gitleaks\non: [push]\njobs:\n  scan:\n    name: Gitleaks secret scan\n    runs-on: ubuntu-24.04\n    steps:\n      - name: Scan\n        run: gitleaks detect";
        cache_git(
            &mut c,
            cwd,
            &["show", &format!("{PARENT}:.github/workflows/gitleaks.yml")],
            &scan_text.lines().collect::<Vec<_>>(),
        );
        cache_api(
            &mut c,
            &format!("repos/{REPO}/actions/runs?head_sha={SHA}&per_page=50"),
            json!({"total_count": 0, "workflow_runs": []}),
        );
        cache_api(
            &mut c,
            &format!("repos/{REPO}/commits/{SHA}/check-runs?filter=latest&per_page=100"),
            json!({"total_count": 0, "check_runs": []}),
        );
        cache_api(
            &mut c,
            &format!("repos/{REPO}/commits/{SHA}/status?per_page=100"),
            json!({"total_count": 0, "sha": SHA, "statuses": []}),
        );
        cache_api(
            &mut c,
            &format!("repos/{REPO}/branches/main"),
            json!({"name": "main", "protected": false}),
        );
        cache_api(
            &mut c,
            &format!("repos/{REPO}/rules/branches/main?per_page=100"),
            json!([]),
        );
        cache_api(
            &mut c,
            &format!("repos/{REPO}"),
            json!({"full_name": REPO, "private": false, "visibility": "public"}),
        );
        cache_api(
            &mut c,
            &format!("repos/{REPO}/actions/runs?head_sha={PARENT}&per_page=50"),
            json!({"total_count": 2, "workflow_runs": [{
                "id": 90, "workflow_id": 10, "run_attempt": 1, "name": "CI",
                "path": ".github/workflows/ci.yml", "event": "workflow_dispatch",
                "head_branch": "main", "head_sha": PARENT, "status": "completed", "conclusion": "success",
                "head_repository": {"full_name": REPO}, "repository": {"full_name": REPO}
            },{
                "id": 190, "workflow_id": 20, "run_attempt": 1, "name": "Gitleaks", "path": ".github/workflows/gitleaks.yml", "event": "push",
                "head_branch": "main", "head_sha": PARENT, "status": "completed", "conclusion": "success",
                "head_repository": {"full_name": REPO}, "repository": {"full_name": REPO}
            }]}),
        );
        cache_api(
            &mut c,
            &format!("repos/{REPO}/actions/runs/90/attempts/1/jobs?per_page=100"),
            json!({"total_count": 1, "jobs": [{
                "id": 91, "run_id": 90, "run_attempt": 1, "head_sha": PARENT,
                "name": "Build", "status": "completed", "conclusion": "success",
                "labels": ["ubuntu-24.04"],
                "check_run_url": format!("https://api.github.com/repos/{REPO}/check-runs/92"),
                "completed_at": done_at,
                "steps": [{"number": 1, "name": "Run tests", "status": "completed", "conclusion": "success", "completed_at": done_at}]
            }]}),
        );
        cache_api(
            &mut c,
            &format!("repos/{REPO}/actions/runs/190/attempts/1/jobs?per_page=100"),
            json!({"total_count": 1, "jobs": [{
                "id": 191, "run_id": 190, "run_attempt": 1, "head_sha": PARENT,
                "name": "Gitleaks secret scan", "status": "completed", "conclusion": "success", "labels":["ubuntu-24.04"],
                "check_run_url": format!("https://api.github.com/repos/{REPO}/check-runs/192"), "completed_at": done_at,
                "steps":[{"number":1,"name":"Scan","status":"completed","conclusion":"success","completed_at":done_at}]
            }]}),
        );
        cache_api(
            &mut c,
            &format!("repos/{REPO}/commits/{PARENT}/check-runs?filter=latest&per_page=100"),
            json!({"total_count": 2, "check_runs": [{
                "id": 92, "name": "Build", "head_sha": PARENT, "status": "completed", "conclusion": "success", "completed_at": done_at
            },{
                "id":192,"name":"Gitleaks secret scan","head_sha":PARENT,"status":"completed","conclusion":"success","completed_at":done_at
            }]}),
        );
        cache_api(
            &mut c,
            &format!("repos/{REPO}/commits/{PARENT}/status?per_page=100"),
            json!({"total_count": 0, "sha": PARENT, "statuses": []}),
        );
        c
    };

    // Full happy path.
    let mut ok = setup_base_ctx("sess-dc-ok");
    let (res, reason) =
        get_docs_only_carryover(&mut ok, cwd, SHA, "main", REPO, &state_path, &policy_path);
    assert!(reason.is_empty(), "unexpected reason: {reason}");
    let (base, files, tree_hash) = res.expect("carryover should succeed");
    assert_eq!(base, PARENT);
    assert_eq!(files, vec!["README.md".to_owned()]);
    assert_eq!(tree_hash.len(), 64);

    // An unreadable or failed intervening snapshot cannot fall through to an older green.
    // A separately proven empty snapshot can continue the immutable ancestor walk.
    let middle = "4444444444444444444444444444444444444444";
    let seed_middle = |ctx: &mut nhm_hooks::ci_status_check::api::CiRuntimeCtx, runs| {
        cache_git(
            ctx,
            cwd,
            &["rev-list", "--first-parent", "--max-count=9", SHA],
            &[SHA, middle, PARENT],
        );
        cache_git(
            ctx,
            cwd,
            &["rev-list", "--parents", "-n", "1", SHA],
            &[&format!("{SHA} {middle}")],
        );
        cache_git(
            ctx,
            cwd,
            &["rev-list", "--parents", "-n", "1", middle],
            &[&format!("{middle} {PARENT}")],
        );
        cache_git(
            ctx,
            cwd,
            &["diff", "--name-only", "--no-renames", middle, SHA],
            &["README.md"],
        );
        cache_git(
            ctx,
            cwd,
            &["diff", "--name-only", "--no-renames", PARENT, middle],
            &["README.md"],
        );
        cache_git(
            ctx,
            cwd,
            &[
                "ls-tree",
                "-r",
                "--name-only",
                middle,
                "--",
                ".github/workflows",
            ],
            &[],
        );
        cache_api(
            ctx,
            &format!("repos/{REPO}/actions/runs?head_sha={middle}&per_page=50"),
            runs,
        );
        cache_api(
            ctx,
            &format!("repos/{REPO}/commits/{middle}/check-runs?filter=latest&per_page=100"),
            json!({"total_count":0,"check_runs":[]}),
        );
        cache_api(
            ctx,
            &format!("repos/{REPO}/commits/{middle}/status?per_page=100"),
            json!({"total_count":0,"sha":middle,"statuses":[]}),
        );
    };
    let mut unknown = setup_base_ctx("sess-dc-middle-unknown");
    seed_middle(&mut unknown, json!(null));
    assert_eq!(
        get_docs_only_carryover(
            &mut unknown,
            cwd,
            SHA,
            "main",
            REPO,
            &state_path,
            &policy_path
        ),
        (None, "UNKNOWN intervening ancestor evidence".to_owned())
    );
    let mut empty = setup_base_ctx("sess-dc-middle-empty");
    seed_middle(&mut empty, json!({"total_count":0,"workflow_runs":[]}));
    assert_eq!(
        get_docs_only_carryover(
            &mut empty,
            cwd,
            SHA,
            "main",
            REPO,
            &state_path,
            &policy_path
        )
        .0
        .unwrap()
        .0,
        PARENT
    );
    let mut cancelled = setup_base_ctx("sess-dc-middle-cancelled");
    seed_middle(
        &mut cancelled,
        json!({"total_count":1,"workflow_runs":[{
            "id":123,"workflow_id":10,"run_attempt":1,"name":"CI","path":".github/workflows/ci.yml",
            "event":"workflow_dispatch","head_branch":"main","head_sha":middle,"status":"completed","conclusion":"cancelled",
            "repository":{"full_name":REPO},"head_repository":{"full_name":REPO}
        }]}),
    );
    assert!(
        get_docs_only_carryover(
            &mut cancelled,
            cwd,
            SHA,
            "main",
            REPO,
            &state_path,
            &policy_path
        )
        .1
        .contains("UNKNOWN/non-success")
    );

    // Non-skip commit returns empty reason.
    let mut noskip = setup_base_ctx("sess-dc-noskip");
    cache_git(
        &mut noskip,
        cwd,
        &["log", "-1", "--format=%B", SHA],
        &["docs: regular edit"],
    );
    assert_eq!(
        get_docs_only_carryover(
            &mut noskip,
            cwd,
            SHA,
            "main",
            REPO,
            &state_path,
            &policy_path
        ),
        (None, String::new())
    );

    // Required status checks blocks carryover.
    let mut req = setup_base_ctx("sess-dc-req");
    cache_api(
        &mut req,
        &format!("repos/{REPO}/rules/branches/main?per_page=100"),
        json!([{"type": "workflows"}]),
    );
    let (r2, rsn2) =
        get_docs_only_carryover(&mut req, cwd, SHA, "main", REPO, &state_path, &policy_path);
    assert!(
        r2.is_none() && rsn2.contains("required final-SHA checks"),
        "{rsn2}"
    );
    assert!(!test_no_required_status_checks(&mut req, REPO, "main"));

    // Non-doc file change breaks ancestry scan.
    let mut nondoc = setup_base_ctx("sess-dc-nondoc");
    cache_git(
        &mut nondoc,
        cwd,
        &["diff", "--name-only", "--no-renames", PARENT, SHA],
        &["src/lib.rs"],
    );
    let (r3, rsn3) = get_docs_only_carryover(
        &mut nondoc,
        cwd,
        SHA,
        "main",
        REPO,
        &state_path,
        &policy_path,
    );
    assert!(
        r3.is_none() && rsn3.contains("UNKNOWN skipped prose"),
        "{rsn3}"
    );

    // Cargo.lock edge cases.
    assert!(test_docs_cargo_lock_data(
        "Cargo.lock",
        &lines(
            "version = 4\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry\"\nreplace = \"b\"\n"
        )
    ));
    assert!(!test_docs_cargo_lock_data(
        "Cargo.lock",
        &lines(
            "version = 4\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\ndependencies = [\n\"b\"\n"
        )
    ));
    assert!(!test_docs_cargo_lock_data(
        "Cargo.lock",
        &lines(
            "version = 4\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\ndependencies = [\n\"b\",\n\"c\"\n\"d\"\n]\n"
        )
    ));
    assert!(!test_docs_cargo_lock_data(
        "Cargo.lock",
        &lines("version = 4\n[[package]]\nname = \"a\"\nname = \"b\"\nversion = \"1.0.0\"\n")
    ));

    fs::write(
        &state_path,
        format!(
            "{SHA}\nverified\n{}\nci-green\n{{}}\n",
            Utc::now().to_rfc3339()
        ),
    )
    .unwrap();
    assert!(get_verified_green_base(&state_path).is_empty());
}

#[test]
fn workload_private_dual_proof_reviewed_and_literal_edge_cases() {
    let dir = TempDir::new().unwrap();
    let repo_dir = dir.path().join("repo");
    fs::create_dir_all(&repo_dir).unwrap();
    let cwd = get_repository_physical_root(&repo_dir.to_string_lossy()).unwrap();
    let policy_path = dir.path().join("_ci-policy.json");
    let done_at = (Utc::now() - Duration::from_secs(60)).to_rfc3339();
    let ci_wf = ".github/workflows/ci.yml";
    let gl_wf = ".github/workflows/gitleaks.yml";
    let tree = format!("100644 blob {BLOB}\t{ci_wf}\n100644 blob {BLOB}\t{gl_wf}");
    let remote_url = format!("https://github.com/{REPO}.git");
    let merge_ref = "refs/heads/main";

    let mut policy = json!({
        "schema": 1,
        "repository": REPO,
        "rationale": "Private dual proof review",
        "sources": [
            {"path": ci_wf, "blob": BLOB},
            {"path": gl_wf, "blob": BLOB}
        ],
        "treeFingerprint": repo_identity_hash(&tree),
        "workflows": [
            {"path": ci_wf, "id": "10", "event": "push", "branch": "main", "jobs": [{"name": "linux-test", "steps": ["Test"]}]},
            {"path": gl_wf, "id": "11", "event": "push", "branch": "main", "jobs": [{"name": "Gitleaks secret scan", "steps": ["Scan"]}]}
        ],
        "privateWorkload": {
            "windowsContext": "ci/circleci: windows-test",
            "windowsAppId": "12345",
            "linuxWorkflow": ci_wf,
            "linuxJob": "linux-test",
            "linuxRunnerGroup": "Default",
            "linuxLabels": ["self-hosted", "sengi-ubuntu-24.04"]
        }
    });
    let review_fp = repo_identity_hash(&serde_json::to_string(&policy).unwrap());
    policy.as_object_mut().unwrap().insert(
        "enrollment".to_owned(),
        json!({
            "version": 1,
            "root": cwd,
            "repository": REPO,
            "commit": SHA,
            "branch": "main",
            "remote": "origin",
            "remoteFingerprint": repo_identity_hash(&format!("{remote_url}|{merge_ref}")),
            "reviewFingerprint": review_fp
        }),
    );
    fs::write(&policy_path, policy.to_string()).unwrap();

    let mut c = authed_ctx(&dir, &cwd, "sess-priv-dual");
    cache_git(
        &mut c,
        &cwd,
        &[
            "rev-parse",
            "--show-toplevel",
            "HEAD",
            "--abbrev-ref",
            "HEAD",
        ],
        &[&cwd, SHA, "main"],
    );
    cache_git(
        &mut c,
        &cwd,
        &["remote", "get-url", "origin"],
        &[&remote_url],
    );
    cache_git(
        &mut c,
        &cwd,
        &["config", "--get", "branch.main.remote"],
        &["origin"],
    );
    cache_git(
        &mut c,
        &cwd,
        &["config", "--get", "branch.main.merge"],
        &[merge_ref],
    );
    cache_git(
        &mut c,
        &cwd,
        &["ls-tree", "-r", SHA],
        &[
            &format!("100644 blob {BLOB}\t{ci_wf}"),
            &format!("100644 blob {BLOB}\t{gl_wf}"),
        ],
    );
    cache_git(
        &mut c,
        &cwd,
        &[
            "ls-tree",
            "-r",
            "--name-only",
            SHA,
            "--",
            ".github/workflows",
        ],
        &[ci_wf, gl_wf],
    );
    cache_api(
        &mut c,
        &format!("repos/{REPO}"),
        json!({"full_name": REPO, "private": true, "visibility": "private"}),
    );
    cache_api(
        &mut c,
        &format!("repos/{REPO}/branches/main"),
        json!({"commit": {"sha": SHA}}),
    );
    cache_api(
        &mut c,
        &format!("repos/{REPO}/actions/runs?head_sha={SHA}&per_page=50"),
        json!({"total_count": 2, "workflow_runs": [
            {
                "id": 301, "workflow_id": 10, "run_attempt": 1, "name": "CI",
                "path": ci_wf, "event": "push", "head_branch": "main", "head_sha": SHA,
                "status": "completed", "conclusion": "success",
                "head_repository": {"full_name": REPO}, "repository": {"full_name": REPO}
            },
            {
                "id": 302, "workflow_id": 11, "run_attempt": 1, "name": "Gitleaks",
                "path": gl_wf, "event": "push", "head_branch": "main", "head_sha": SHA,
                "status": "completed", "conclusion": "success",
                "head_repository": {"full_name": REPO}, "repository": {"full_name": REPO}
            }
        ]}),
    );
    cache_api(
        &mut c,
        &format!("repos/{REPO}/actions/runs/301/attempts/1/jobs?per_page=100"),
        json!({"total_count": 1, "jobs": [{
            "id": 401, "run_id": 301, "run_attempt": 1, "head_sha": SHA,
            "name": "linux-test", "status": "completed", "conclusion": "success",
            "runner_group_name": "Default", "labels": ["self-hosted", "sengi-ubuntu-24.04"],
            "check_run_url": format!("https://api.github.com/repos/{REPO}/check-runs/501"),
            "completed_at": done_at,
            "steps": [{"number": 1, "name": "Test", "status": "completed", "conclusion": "success", "completed_at": done_at}]
        }]}),
    );
    cache_api(
        &mut c,
        &format!("repos/{REPO}/actions/runs/302/attempts/1/jobs?per_page=100"),
        json!({"total_count": 1, "jobs": [{
            "id": 402, "run_id": 302, "run_attempt": 1, "head_sha": SHA,
            "name": "Gitleaks secret scan", "status": "completed", "conclusion": "success",
            "check_run_url": format!("https://api.github.com/repos/{REPO}/check-runs/502"),
            "completed_at": done_at,
            "steps": [{"number": 1, "name": "Scan", "status": "completed", "conclusion": "success", "completed_at": done_at}]
        }]}),
    );
    cache_api(
        &mut c,
        &format!("repos/{REPO}/commits/{SHA}/check-runs?filter=latest&per_page=100"),
        json!({"total_count": 3, "check_runs": [
            {"id": 501, "name": "linux-test", "head_sha": SHA, "status": "completed", "conclusion": "success", "completed_at": done_at},
            {"id": 502, "name": "Gitleaks secret scan", "head_sha": SHA, "status": "completed", "conclusion": "success", "completed_at": done_at},
            {"id": 503, "name": "ci/circleci: windows-test", "app": {"id": 12345}, "head_sha": SHA, "status": "completed", "conclusion": "success", "completed_at": done_at}
        ]}),
    );
    cache_api(
        &mut c,
        &format!("repos/{REPO}/commits/{SHA}/status?per_page=100"),
        json!({"total_count": 0, "sha": SHA, "statuses": []}),
    );

    let snap = get_ci_run_snapshot(&mut c, REPO, SHA, &cwd, "main", "main", &policy_path).unwrap();
    assert!(snap.all_success, "reason={}", snap.workload_reason);
    assert!(snap.private_dual_proof);
    assert!(snap.provenance.is_some());

    // Reviewed expectation rejects oversized file and `results` key.
    let big_path = dir.path().join("big.json");
    fs::write(&big_path, "x".repeat(70_000)).unwrap();
    let mut present = false;
    assert!(
        get_ci_reviewed_expectation(&mut c, &cwd, REPO, SHA, "main", &mut present, &big_path)
            .is_none()
    );
    assert!(present);
    assert!(
        convert_from_ci_reviewed_policy(
            &mut c,
            &"{}".repeat(40_000),
            &cwd,
            REPO,
            SHA,
            "main",
            true
        )
        .is_none()
    );
    assert!(
        convert_from_ci_reviewed_policy(
            &mut c,
            &json!({"schema": 1, "repository": REPO, "rationale": "x", "results": []}).to_string(),
            &cwd,
            REPO,
            SHA,
            "main",
            true
        )
        .is_none()
    );

    // Literal workflow edge cases: block-form on.workflow_dispatch, folded run script, env/with/shell/id/permissions.
    let rich_wf = r#"name: Rich
on:
  workflow_dispatch:
permissions:
  contents: read
concurrency:
  group: ${{ github.ref }}
  cancel-in-progress: true
jobs:
  build:
    runs-on: ubuntu-24.04
    timeout-minutes: 15
    env:
      CI: true
    permissions:
      contents: read
    steps:
      - uses: actions/checkout@0123456789abcdef0123456789abcdef01234567
        with:
          persist-credentials: false
          sparse-checkout: |-
            src
            tests
      - name: Folded step
        id: f1
        shell: bash
        working-directory: .
        timeout-minutes: 5
        env:
          FOO: bar
        run: >
          echo hello
          world
"#;
    let parsed =
        get_ci_literal_workflow(rich_wf, ci_wf, "main").expect("rich workflow should parse");
    assert_eq!(parsed["Jobs"][0]["Name"], "build");
    assert_eq!(parsed["Jobs"][0]["Steps"].as_array().unwrap().len(), 2);

    let bad_cases = [
        rich_wf.replace("      - name: Folded step\n", ""),
        rich_wf.replace("name: Folded step", "name: Post checkout"),
        rich_wf.replace("echo hello", "echo ${{ secrets.X }}"),
        rich_wf.replace("cancel-in-progress: true", "cancel-in-progress: maybe"),
        rich_wf.replace("sparse-checkout: |-", "sparse-checkout: ${{ env.X }}"),
        rich_wf.replace("echo hello", "echo \u{0007}bell"),
    ];
    for bad in bad_cases {
        assert!(get_ci_literal_workflow(&bad, ci_wf, "main").is_none());
    }
}
