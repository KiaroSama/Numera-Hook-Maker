use std::fs;
use std::path::Path;
use std::process::Command;

use nhm_core::clock::{Duration, Utc};
use nhm_hooks::ci_status_check::{
    api::repo_identity_hash, closure::get_docs_protected_projection,
    docs_carryover::get_docs_only_carryover,
};
use serde_json::{Value, json};
use tempfile::TempDir;

use super::{REPO, authed_ctx, cache_api, cache_git, write};

fn git(root: &Path, args: &[&str]) -> String {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args([
            "-c",
            "user.name=Fixture",
            "-c",
            "user.email=fixture@example.invalid",
            "-c",
            "commit.gpgsign=false",
            "-c",
            "core.autocrlf=false",
        ])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

fn seed_evidence(
    c: &mut nhm_hooks::ci_status_check::api::CiRuntimeCtx,
    cwd: &str,
    base: &str,
    sha: &str,
) {
    let done = (Utc::now() - Duration::from_secs(60)).to_rfc3339();
    cache_git(
        c,
        cwd,
        &[
            "for-each-ref",
            "--format=%(refname:short)|%(upstream:remotename)|%(upstream:remoteref)|%(upstream:short)|%(objectname)",
            "refs/heads/main",
        ],
        &[&format!("main|origin|refs/heads/main|origin/main|{sha}")],
    );
    cache_git(
        c,
        cwd,
        &["remote", "get-url", "origin"],
        &["https://github.com/Acme/Fixture.git"],
    );
    cache_api(
        c,
        &format!("repos/{REPO}"),
        json!({"full_name":REPO,"private":false,"visibility":"public"}),
    );
    cache_api(
        c,
        &format!("repos/{REPO}/branches/main"),
        json!({"name":"main","protected":false}),
    );
    cache_api(
        c,
        &format!("repos/{REPO}/rules/branches/main?per_page=100"),
        json!([]),
    );
    for commit in [base, sha] {
        cache_api(
            c,
            &format!("repos/{REPO}/commits/{commit}/status?per_page=100"),
            json!({"total_count":0,"sha":commit,"statuses":[]}),
        );
    }
    cache_api(
        c,
        &format!("repos/{REPO}/actions/runs?head_sha={sha}&per_page=50"),
        json!({"total_count":0,"workflow_runs":[]}),
    );
    cache_api(
        c,
        &format!("repos/{REPO}/commits/{sha}/check-runs?filter=latest&per_page=100"),
        json!({"total_count":0,"check_runs":[]}),
    );
    let mut runs = Vec::new();
    let mut checks = Vec::new();
    for (run_id, check_id, path, event, job, step) in [
        (
            10,
            100,
            ".github/workflows/ci.yml",
            "workflow_dispatch",
            "Build",
            "Test",
        ),
        (
            11,
            101,
            ".github/workflows/gitleaks.yml",
            "push",
            "Gitleaks secret scan",
            "Scan",
        ),
    ] {
        runs.push(json!({"id":run_id,"workflow_id":run_id,"run_attempt":1,"name":job,
            "path":path,"event":event,"head_sha":base,"head_branch":"main","status":"completed","conclusion":"success",
            "head_repository":{"full_name":REPO},"repository":{"full_name":REPO}}));
        cache_api(
            c,
            &format!("repos/{REPO}/actions/runs/{run_id}/attempts/1/jobs?per_page=100"),
            json!({"total_count":1,"jobs":[{"id":run_id+1000,"run_id":run_id,"run_attempt":1,"head_sha":base,
                "name":job,"status":"completed","conclusion":"success","labels":["ubuntu-24.04"],
                "check_run_url":format!("https://api.github.com/repos/{REPO}/check-runs/{check_id}"),"completed_at":done,
                "steps":[{"number":1,"name":step,"status":"completed","conclusion":"success","completed_at":done}]}]}),
        );
        checks.push(json!({"id":check_id,"name":job,"head_sha":base,"status":"completed","conclusion":"success",
            "completed_at":done,"app":{"slug":"github-actions","owner":{"login":"github"}}}));
    }
    cache_api(
        c,
        &format!("repos/{REPO}/actions/runs?head_sha={base}&per_page=50"),
        json!({"total_count":2,"workflow_runs":runs}),
    );
    cache_api(
        c,
        &format!("repos/{REPO}/commits/{base}/check-runs?filter=latest&per_page=100"),
        json!({"total_count":2,"check_runs":checks}),
    );
}

#[test]
fn regression_docs_review_accepts_only_complete_paged_reader_contracts() {
    let dir = TempDir::new().unwrap();
    let root = dir.path().join("repo");
    fs::create_dir(&root).unwrap();
    let cwd = root.to_str().unwrap();
    git(&root, &["init", "-b", "main", "--object-format=sha1"]);
    let before = "Original prose.\n\n```text\nKeep exact example\n```\n";
    let after = "Updated prose.\n\n```text\nKeep exact example\n```\n";
    write(&root, "README.md", before);
    write(
        &root,
        "scripts/reader.py",
        "print(Path('README.md').read_text())\n",
    );
    write(&root, "mkdocs.yml", "site_name: Fixture\n");
    write(
        &root,
        ".github/workflows/ci.yml",
        "name: CI\non: [workflow_dispatch]\njobs:\n  build:\n    name: Build\n    runs-on: ubuntu-24.04\n    steps:\n      - name: Test\n        run: echo ok\n",
    );
    write(
        &root,
        ".github/workflows/gitleaks.yml",
        "name: Gitleaks\non: [push]\njobs:\n  scan:\n    name: Gitleaks secret scan\n    runs-on: ubuntu-24.04\n    steps:\n      - name: Scan\n        run: gitleaks detect\n",
    );
    git(&root, &["add", "."]);
    git(&root, &["commit", "-m", "initial"]);
    let old = git(&root, &["rev-parse", "HEAD"]);
    git(
        &root,
        &["commit", "--allow-empty", "-m", "record test revision"],
    );
    let base = git(&root, &["rev-parse", "HEAD"]);
    let base_tree = git(&root, &["rev-parse", &format!("{base}^{{tree}}")]);
    write(&root, "README.md", after);
    git(&root, &["add", "README.md"]);
    git(&root, &["commit", "-m", "docs: reviewed update [skip ci]"]);
    let sha = git(&root, &["rev-parse", "HEAD"]);
    let prev_blob = git(&root, &["rev-parse", &format!("{base}:README.md")]);
    let cur_blob = git(&root, &["rev-parse", &format!("{sha}:README.md")]);
    let mut inventory = Vec::new();
    let mut candidates = Vec::new();
    for row in git(&root, &["ls-tree", "-r", "-l", &base]).lines() {
        let (meta, path) = row.split_once('\t').unwrap();
        if path == "README.md" {
            continue;
        }
        let fields: Vec<_> = meta.split_whitespace().collect();
        inventory.push(format!("{}|{}|{}|{path}", fields[0], fields[2], fields[3]));
        let ops = match path {
            "scripts/reader.py" => json!(["literal-reference", "reader"]),
            "mkdocs.yml" => json!(["docs-toolchain"]),
            _ => continue,
        };
        candidates.push(json!({"path":path,"blob":fields[2],"bytes":fields[3].parse::<u64>().unwrap(),"operations":ops}));
    }
    inventory.sort();
    let projection =
        get_docs_protected_projection(&before.lines().map(str::to_owned).collect::<Vec<_>>())
            .unwrap();
    let review = json!({"schema":3,"repository":REPO,"verdict":"non-semantic","rationale":"Fixture documentation QA is explicitly reviewed.",
        "baseline":{"sha":base,"tree":base_tree},"ancestor":{"sha":base,"tree":base_tree},
        "sourceBranches":["main"],"destinationBranches":["main"],"documents":["README.md"],
        "inventory":{"sha256":repo_identity_hash(&inventory.join("\n")),"count":inventory.len()},
        "documentContracts":[{"path":"README.md","sha256":projection,"beforeBlob":prev_blob,"afterBlob":cur_blob}],
        "candidatePages":[{"candidates":[candidates[0].clone()]},{"candidates":[candidates[1].clone()]}]});
    let policy = dir.path().join("_ci-policy.json");
    let docs = dir.path().join("_docs-policy.json");
    let check = || {
        let mut ctx = authed_ctx(&dir, cwd, "paged-fixture");
        seed_evidence(&mut ctx, cwd, &base, &sha);
        get_docs_only_carryover(
            &mut ctx,
            cwd,
            &sha,
            "main",
            REPO,
            &dir.path().join("state.txt"),
            &policy,
        )
    };

    let (res, reason) = check();
    assert!(
        res.is_none() && reason.contains("Semantic doc toolchain"),
        "{reason}"
    );
    fs::write(&docs, review.to_string()).unwrap();
    let (res, reason) = check();
    assert!(reason.is_empty(), "{reason}");
    assert_eq!(res.unwrap().0, base);

    let reject = |review: &Value, expected: &str| {
        fs::write(&docs, review.to_string()).unwrap();
        let (res, reason) = check();
        assert!(res.is_none() && reason.contains(expected), "{reason}");
    };
    let mut wrong = review.clone();
    wrong.as_object_mut().unwrap().remove("documentContracts");
    reject(&wrong, "Missing reviewed documentation contracts");
    wrong = review.clone();
    wrong["documentContracts"][0]["afterBlob"] = json!("f".repeat(40));
    reject(&wrong, "Final reviewed documentation blob mismatch");
    wrong = review.clone();
    wrong["candidatePages"][0]["candidates"][0]["operations"] = json!(["reader"]);
    reject(&wrong, "Stale or unsupported documentation review");
    wrong = review.clone();
    wrong["candidatePages"][0]["candidates"] = json!([]);
    reject(&wrong, "Stale or unsupported documentation review");
    wrong = review.clone();
    wrong["candidates"] = json!([]);
    reject(&wrong, "Stale or unsupported documentation review");
    wrong = review.clone();
    wrong["candidatePages"][1] = wrong["candidatePages"][0].clone();
    reject(&wrong, "Stale or unsupported documentation review");
    wrong = review.clone();
    wrong["ancestor"]["sha"] = json!(old);
    reject(&wrong, "Reviewed ancestor mismatch");
    fs::write(&docs, "{broken").unwrap();
    assert!(check().1.contains("Invalid installed documentation review"));
    fs::remove_file(&docs).unwrap();
    fs::create_dir(&docs).unwrap();
    assert!(check().1.contains("Invalid installed documentation review"));
}
