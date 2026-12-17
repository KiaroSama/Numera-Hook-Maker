//! Install registry data models, storage, atomic transactions, and validation.

pub mod discovered;
pub mod model;
pub mod storage;
pub mod validate;

pub use discovered::{
    DiscoveredMergeAction, DiscoveredMergeOutcome, derive_discovered_record_id,
    merge_discovered_record, test_discovered_covered_by_managed, validate_discovered_record,
};
pub use model::{
    ClientSubrecord, ComponentOutcomeSummary, DISCOVERED_RECORD_SCHEMA_VERSION,
    DiscoveredClientEvidence, DiscoveredNativeEvidence, DiscoveredRecord,
    DiscoveredRuntimeArtifact, INSTALL_REGISTRY_SCHEMA_VERSION, InstallHistoryEntry, InstallRecord,
    InstallRegistry, InstallRegistryLoadState, MANAGED_RECORD_SCHEMA_VERSION, ManifestEntry,
    NativeGitSubrecord, RegistryRecord, RegistryUpdateOutcome, derive_install_record_id,
    normalize_utc_timestamp, repair_record_timestamps,
};
pub use storage::{
    complete_registry_generation, enter_install_lifecycle, get_install_record_by_id,
    get_install_registry_dir, get_install_registry_path, get_install_state_dir,
    is_record_id_reserved, is_record_id_safe, move_corrupt_record, move_corrupt_registry,
    read_install_registry, read_install_registry_state, repair_interrupted_generation,
    restore_registry_journal, save_install_registry, update_install_registry,
    with_install_registry_lock,
};
pub use validate::{
    get_canonical_client_settings_path, get_canonical_path_or_null, validate_managed_record,
};
