use nhm_hooks::ci_status_check::api::{CiRuntimeCtx, read_ci_workload_collection};
use nhm_protocol::client::HookInput;
use serde_json::{Value, json};

#[test]
fn workload_collection_reads_all_pages_and_rejects_duplicate_rows() {
    const ENDPOINT: &str = "repos/fixture/project/actions/runs?per_page=50";
    let mut ctx = CiRuntimeCtx::new(30, "", ".", "fixture/project", &HookInput::default());
    let first: Vec<Value> = (1..=50).map(|id| json!({"id": id})).collect();
    ctx.api_cache.insert(
        ENDPOINT.to_owned(),
        json!({"total_count": 51, "workflow_runs": first}),
    );
    let second = format!("{ENDPOINT}&page=2");
    ctx.api_cache.insert(
        second.clone(),
        json!({"total_count": 51, "workflow_runs": [{"id": 51}]}),
    );
    let actual = read_ci_workload_collection(&mut ctx, ENDPOINT, "workflow_runs", "id", "")
        .expect("valid complete cached workload");
    assert_eq!(actual["workflow_runs"].as_array().unwrap().len(), 51);
    assert_eq!(actual["workflow_runs"][50]["id"], 51);
    assert!(read_ci_workload_collection(&mut ctx, &second, "workflow_runs", "id", "").is_none());

    ctx.api_cache.insert(
        second,
        json!({"total_count": 51, "workflow_runs": [{"id": 50}]}),
    );
    assert!(read_ci_workload_collection(&mut ctx, ENDPOINT, "workflow_runs", "id", "").is_none());
}

#[test]
fn workload_collection_requires_an_exact_supported_page_size() {
    let mut ctx = CiRuntimeCtx::new(30, "", ".", "fixture/project", &HookInput::default());
    let prefix = "repos/fixture/project/actions/runners";
    let good = format!("{prefix}?per_page=100");
    let bad = format!("{prefix}?per_page=1000");
    let reply = json!({"total_count": 1, "runners": [{"id": 101}]});
    ctx.api_cache.insert(good.clone(), reply.clone());
    ctx.api_cache.insert(bad.clone(), reply);
    assert_eq!(
        read_ci_workload_collection(&mut ctx, &good, "runners", "id", "").unwrap()["runners"][0]["id"],
        101
    );
    assert!(read_ci_workload_collection(&mut ctx, &bad, "runners", "id", "").is_none());
}
