# Registry transactions and cross-project review state

## Registry

Each registration lives in `state/install-registry.d/<id>.json`. A normal
lookup checks the record ID against the filename. If the directory does not
exist, the reader can still use the legacy `state/install-registry.json`.
Batch updates leave unchanged records in place.

Verified writes also refresh `state/install-registry.cache.json` atomically
with the sorted `(name, len, mtime_nanos)` fingerprint of every `.json` file
in `state/install-registry.d/`. Read-only callers (`status`,
`update-fleet --what-if`, `read_install_registry_state`) use the cache only
when the fingerprint matches and reject symlink/reparse or oversized cache
files. When missing or stale, readers fall back to parallel parsing without
creating, modifying, or deleting the cache. Rollbacks and corrupt-registry
quarantines remove the cache file.

Before changing a batch, the writer validates the proposed IDs and the
registry version. It saves `state/install-registry.transaction.json` with the
old and intended file digests. Only changed or deleted files need their old
contents stored in that journal. This keeps an update to a few hooks from
copying thousands of unrelated records.

While the journal exists, readers reconstruct the last committed state.
The writer removes the journal only after verifying the intended file set,
contents and metadata. If an update stops early, recovery checks the previous
state before restoring it. The program can also read the older PowerShell
journal with a separate backup directory.

**If recovery fails**, keep the journal and the registry together. Preserve
any `install-registry-backup-*.d` and `install-registry-failed-*.d`
directories. Check the reported file or schema problem before retrying.
Do not delete a marker to force an update. A future schema, an unverifiable
backup or a legacy `_writing.json` without a verified snapshot requires review.

The journal protects the registry. Client settings, Git hooks and bridge
files can already have changed when a later step fails. Inspect the component
results and run a scoped comparison before repeating the operation.

## Sync review state

The engine atomically publishes a source snapshot fingerprint and one bounded review batch in a separate `.v3.json` file. Older engines keep using the unsuffixed `.json` file. It emits paths only after that write succeeds. A failed publish leaves the old state and can be retried. The route mutex covers scans and acknowledgement.

Acknowledgement verifies that the command binds the listed batch to a fresh source snapshot. It records only that batch and previously checked files. The engine checks ancestry and the opened source file handle before hashing. The v3 writer never changes old state or inbox bytes. It can read prior acknowledged file records; it does not trust old pending reviews. Complete uninstall retires only the exact owned v3 state and its regular scan stamp, without inspecting legacy state or inboxes.

## Regression evidence

The [CI workflow](../.github/workflows/ci.yml) runs the Rust workspace tests
on Windows and Linux. The [registry tests](../crates/nhm-manager/tests/coverage_cases/registry_storage.rs)
cover legacy migration, identity checks and preservation of unchanged files.
The [CLI tests](../crates/nhm-cli/tests/cases/manager_install_registry.rs)
exercise installation and recovery with temporary projects.
