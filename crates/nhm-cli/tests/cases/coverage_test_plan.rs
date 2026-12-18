use crate::common::{IsolatedEnv, NhlOutput};
use serde_json::json;
use std::collections::BTreeMap;
use std::fs;

fn run(env: &IsolatedEnv, prompt: &str) -> NhlOutput {
    let extra = BTreeMap::from([("HOOKMAKER_ROOT", env.tool_root.to_str().expect("tool root"))]);
    env.run_with_env(
        &["hook", "Test-Plan-Check", "--client", "claude"],
        &json!({
            "session_id": "test-plan-fixture",
            "cwd": env.project,
            "hook_event_name": "UserPromptSubmit",
            "prompt": prompt,
        })
        .to_string(),
        None,
        &extra,
    )
}

fn config(env: &IsolatedEnv, contents: &str) {
    let directory = env.tool_root.join("hooks/Test-Plan-Check");
    fs::create_dir_all(&directory).expect("config directory");
    fs::write(directory.join(".env"), contents).expect("fixture config");
}

fn fixture(env: &IsolatedEnv, path: &str, content: &str) {
    let path = env.project.join(path);
    fs::create_dir_all(path.parent().expect("parent")).expect("fixture folder");
    fs::write(path, content).expect("fixture text");
}

#[test]
fn test_plan_observes_source_diagnostics_without_running_fixtures() {
    let env = IsolatedEnv::new();
    config(&env, "TEST_PLAN_MAX_BLIND_SLEEP_SECONDS=30\n");
    fixture(&env, "tests/test_worker.sh", "# sleep 99\nsleep 40\n");
    fixture(&env, "tests/test_worker.py", "while True:\n    pass\n");
    fixture(&env, "lib/not-a-fixture.md", "sleep 80\n");
    let r = run(&env, "Review the test suite");
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(r.stdout.contains("test_worker.sh:2"), "{}", r.stdout);
    assert!(r.stdout.contains("test_worker.py:1"), "{}", r.stdout);
    assert!(!r.stdout.contains("test_worker.sh:1"), "{}", r.stdout);
    assert!(!r.stdout.contains("not-a-fixture"), "{}", r.stdout);
    assert!(
        !run(&env, "Review the test suite")
            .stdout
            .contains("test_worker.sh:2")
    );
}

#[test]
fn test_plan_marks_limits_as_partial_and_surfaces_invalid_settings() {
    let env = IsolatedEnv::new();
    config(
        &env,
        "TEST_PLAN_MAX_DIRS=1\nTEST_PLAN_MAX_FILES=invalid\nTEST_PLAN_ALWAYS_REPORT=1\n",
    );
    fixture(&env, "tests/test_worker.sh", "sleep 50\n");
    let r = run(&env, "::deep-debug review");
    assert_eq!(r.code, 0, "{}", r.stderr);
    assert!(
        r.stdout.contains("directory ceiling 1 reached"),
        "{}",
        r.stdout
    );
    assert!(r.stdout.contains("TEST_PLAN_MAX_FILES"), "{}", r.stdout);
    assert!(r.stdout.contains("::deep-debug"), "{}", r.stdout);
    assert!(!r.stdout.contains("test_worker.sh"), "{}", r.stdout);
}
