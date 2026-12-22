use nhm_core::git_meta::get_repository_state_evidence;
use nhm_core::repo_trust::{get_repository_physical_root, set_repository_root_approval};
use std::fs;
use std::path::{Path, PathBuf};
#[path = "support/isolated.rs"]
mod isolated;

const CHILD_ENV: &str = "NHM_TEST_GIT_META_CHILD";
const OID_A: &str = "1111111111111111111111111111111111111111";

fn run_isolated(test_name: &str, envs: &[(&str, &str)]) {
    let root = envs
        .iter()
        .find(|(key, _)| *key == "NHM_TEST_ROOT")
        .expect("isolated root")
        .1;
    let mut cmd = isolated::command(test_name, CHILD_ENV, std::path::Path::new(root));
    cmd.env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_OBJECT_DIRECTORY")
        .env_remove("GIT_ALTERNATE_OBJECT_DIRECTORIES")
        .env_remove("GIT_CEILING_DIRECTORIES")
        .env_remove("GIT_CONFIG_PARAMETERS")
        .env_remove("GIT_CONFIG_COUNT")
        .env_remove("GIT_CONFIG_KEY_0")
        .env_remove("GIT_CONFIG_VALUE_0");
    isolated::run(cmd, envs);
}

fn setup_repo(root: &Path) {
    fs::create_dir_all(root.join(".git/refs/heads")).expect("refs");
    fs::write(root.join(".git/HEAD"), "ref: refs/heads/main\n").expect("HEAD");
    fs::write(root.join(".git/refs/heads/main"), format!("{OID_A}\n")).expect("main");
    fs::write(root.join(".git/config"), "[core]\n  bare = false\n").expect("config");
}

#[test]
fn git_meta_rejects_routing_override_env() {
    if std::env::var(CHILD_ENV).is_err() {
        let dir = tempfile::tempdir().expect("tempdir");
        run_isolated(
            "git_meta_rejects_routing_override_env",
            &[
                ("NHM_TEST_ROOT", dir.path().to_str().expect("utf8")),
                ("GIT_DIR", "/override/git"),
            ],
        );
        return;
    }
    let root =
        PathBuf::from(child_root::resolve("NHM_TEST_ROOT").expect("verified fixture directory"));
    setup_repo(&root);
    let ev = get_repository_state_evidence(&root.to_string_lossy());
    assert_eq!(ev.state, "unavailable");
    assert_eq!(ev.diagnosis, "repositoryRoutingOverride");
}

#[test]
fn git_meta_respects_ceiling_directories() {
    if std::env::var(CHILD_ENV).is_err() {
        let dir = tempfile::tempdir().expect("tempdir");
        let mid = dir.path().join("mid");
        let child = mid.join("child");
        fs::create_dir_all(&child).expect("child");
        let ceiling = get_repository_physical_root(mid.to_str().expect("mid")).expect("phys mid");
        #[cfg(windows)]
        let ceiling = format!("{}/", ceiling.replace('\\', "/"));
        run_isolated(
            "git_meta_respects_ceiling_directories",
            &[
                ("NHM_TEST_ROOT", dir.path().to_str().expect("utf8")),
                ("GIT_CEILING_DIRECTORIES", &ceiling),
            ],
        );
        return;
    }
    let root =
        PathBuf::from(child_root::resolve("NHM_TEST_ROOT").expect("verified fixture directory"));
    setup_repo(&root);
    let child = root.join("mid").join("child");
    let path = child.to_str().unwrap();
    assert_eq!(nhm_core::paths::find_git_project_root(path), path);
    let ev = get_repository_state_evidence(&child.to_string_lossy());
    assert_eq!(ev.state, "nonrepository");
    assert_eq!(ev.diagnosis, "nonrepository");
    let expected = if cfg!(windows) {
        nhm_core::hash::short_hash(&path.to_lowercase())
    } else {
        format!("v2-{}", nhm_core::hash::short_hash(path))
    };
    assert_eq!(ev.binding_fingerprint, expected);
    assert_eq!(ev.project_key, expected);
    #[cfg(unix)]
    {
        let sibling = root.join("mid").join("Child");
        fs::create_dir_all(&sibling).unwrap();
        let other = get_repository_state_evidence(sibling.to_str().unwrap());
        assert_eq!(other.state, "nonrepository");
        assert_ne!(ev.binding_fingerprint, other.binding_fingerprint);
    }
    setup_repo(&child);
    let nested = child.join("nested");
    fs::create_dir(&nested).unwrap();
    assert_eq!(
        Path::new(&nhm_core::paths::find_git_project_root(
            nested.to_str().unwrap()
        )),
        dunce::simplified(&child)
    );
}

#[test]
fn git_meta_approved_repo_handles_git_config_env_validation() {
    if std::env::var(CHILD_ENV).is_err() {
        let dir = tempfile::tempdir().expect("tempdir");
        let root_str = dir.path().to_str().expect("utf8");
        let state = dir.path().join("state");
        let state_str = state.to_str().expect("state");

        run_isolated(
            "git_meta_approved_repo_handles_git_config_env_validation",
            &[
                ("NHM_TEST_ROOT", root_str),
                ("HOOKMAKER_STATE_DIR", state_str),
                ("NHM_CASE", "params"),
                ("GIT_CONFIG_PARAMETERS", "'safe.directory=*'"),
            ],
        );
        run_isolated(
            "git_meta_approved_repo_handles_git_config_env_validation",
            &[
                ("NHM_TEST_ROOT", root_str),
                ("HOOKMAKER_STATE_DIR", state_str),
                ("NHM_CASE", "bad_count"),
                ("GIT_CONFIG_COUNT", "65"),
            ],
        );
        run_isolated(
            "git_meta_approved_repo_handles_git_config_env_validation",
            &[
                ("NHM_TEST_ROOT", root_str),
                ("HOOKMAKER_STATE_DIR", state_str),
                ("NHM_CASE", "incomplete"),
                ("GIT_CONFIG_COUNT", "1"),
                ("GIT_CONFIG_KEY_0", "user.name"),
            ],
        );
        run_isolated(
            "git_meta_approved_repo_handles_git_config_env_validation",
            &[
                ("NHM_TEST_ROOT", root_str),
                ("HOOKMAKER_STATE_DIR", state_str),
                ("NHM_CASE", "valid"),
                ("GIT_CONFIG_COUNT", "1"),
                ("GIT_CONFIG_KEY_0", "user.name"),
                ("GIT_CONFIG_VALUE_0", "KiaroSama"),
            ],
        );
        return;
    }

    let root =
        PathBuf::from(child_root::resolve("NHM_TEST_ROOT").expect("verified fixture directory"));
    let repo = root.join("repo");
    setup_repo(&repo);
    let repo_str = repo.to_string_lossy().into_owned();
    set_repository_root_approval(&repo_str, true, false, true).expect("approve repo");

    let ev = get_repository_state_evidence(&repo_str);
    match std::env::var("NHM_CASE").expect("case").as_str() {
        "valid" => {
            assert_eq!(ev.state, "available", "diagnosis={}", ev.diagnosis);
            assert_eq!(
                ev.git_environment
                    .get("GIT_CONFIG_COUNT")
                    .map(String::as_str),
                Some("3")
            );
            assert_eq!(
                ev.git_environment
                    .get("GIT_CONFIG_KEY_1")
                    .map(String::as_str),
                Some("safe.directory")
            );
            assert_eq!(
                ev.git_environment
                    .get("GIT_CONFIG_VALUE_1")
                    .map(String::as_str),
                Some("")
            );
            assert_eq!(
                ev.git_environment
                    .get("GIT_CONFIG_KEY_2")
                    .map(String::as_str),
                Some("safe.directory")
            );
        }
        _ => {
            assert_eq!(ev.state, "unavailable");
            assert_eq!(ev.diagnosis, "repositoryIdentityOrConfigurationInvalid");
        }
    }
}

#[path = "support/child_root.rs"]
mod child_root;
