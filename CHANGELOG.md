# Changelog

## [2.5.9] - 2026-12-28

### Fixed

- `Test-Run-Guard`: persist `::allow-local-ci "<abs root>" <test|build|ci|all>` directives from `UserPromptSubmit` / `PreInvocation` into conversation-scoped state (`TestRunGuard-consent-<hash>.json`) so `PreToolUse` honors them across separate turns, combined single-line submissions (including `,`, `;`, `&`, `&&`, `|`, `+`, `and`, and Persian `و`), slash/case/trailing-separator differences, and symlinks; keep in-project `--manifest-path` / `-C` / `--project-dir` values scoped for consent while keeping escaping/dynamic paths denied; emit secret-free `stderr` diagnostics on parse/lookup failures; clarify stale `projectFingerprint` messages (`files changed since test run (stale projectFingerprint)`).
- Fleet catalog: register `Test-Run-Guard` on `UserPromptSubmit` alongside `PreToolUse` and `PostToolUse` (migration v13).
- `Skills-Check`: allow internal `SKILL.md` symlinks strictly inside their plugin root (fixes `persian-writing@persian-writing skill unreadable`) while still rejecting escaping symlinks, and pass inferred plugin roots during index validation.
- Tests & CI: raise `installer::bridges::deadline_tests` cold `powershell.exe` timeout from `10s` to `30s` to stop Windows CI runner flakes; update `.github/scripts/test_release_contract.py` fixture versions to `1.101.0` / `1.100.1`; add `antigravity_consent_bridge` end-to-end CLI test plus unit tests for separate/combined/stale consent and internal symlinks.

### Performance

- `Skills-Check`: parallelize `read_skill_index` hash validation and `build_skill_index` cache/library scans via `rayon` and `std::thread::scope`.

## [2.5.8] - 2026-12-27

### Changed

- `Install-Location-Check`: align V115 `PROTECTED_SHARED_CACHES`, `PROTECTED_JUNCTIONS` (`C:\Users\mobin\.fast-anything` only), Windows Cargo `build-dir`/`config.toml` lookup, `CARGO_INCREMENTAL=1` and `npm cache clean` advisories, and approved-root guidance to the live `H:\` layout (`H:\Programming Languages\`, `H:\AI Tools\`, `H:\Program Files\`). `G:\Program Files\Hermes\config.yaml` and `G:\Program Files\Portable\Scripts` remain untouched on `G:`.
- `Test-Temp-Cleanup` & `Test-Run-Guard`: update shared-cache warning label from `shared G: caches` to `shared H: caches`.
- Toolchain & dependencies: align `Cargo.toml` `rust-version` (`1.101.0`) and README badges with `rust-toolchain.toml` (`1.101.0`); update `proc-macro2` `1.0.108 -> 1.0.112` and `syn` `3.0.10 -> 3.0.11` (skipping wasm-only `js-sys`/`wasm-bindgen*` which pull `tokio v1.55.0`).
- Docs: update `docs/HOOKS.md`, `docs/HOOKS-FA.md`, `README.md`, `README-FA.md`, and `.github/ISSUE_TEMPLATE/bug_report.yml` for V115 `H:\` paths, live `H:\AI Tools\jq\jq.exe`, Rust `1.101.0`, and `2.5.8`.

### Performance

- `Install-Location-Check`: skip duplicate `canonical_lex_cross_platform` and lowercase allocations in `is_protected_cache_or_junction` when `resolve_physical_path` returns an unchanged path.

## [2.5.7] - 2026-12-26

### Added

- `Skills-Check`: add direct V114 prompt routing for `avoid-ai-writing:avoid-ai-writing` and `ux-writing:ux-writing` (including pure-Persian UI prompts where ASCII token lists are empty), plus regression tests.

### Changed

- Dependencies: update `cc` `1.15.0 -> 1.16.0` (verified zero `tokio` added to `Cargo.lock`).
- Docs: update `docs/HOOKS.md`, `docs/HOOKS-FA.md`, `README.md`, `README-FA.md`, and `.github/ISSUE_TEMPLATE/bug_report.yml` for `2.5.7` and direct V114 writing-skill routing.

### Performance

- `Skills-Check`: hoist `RE_PERSIAN_PLUGIN`, `RE_COMIC_BUILD`, `RE_COMIC_COLOR`, and `RE_NVSF` from per-call `Regex::new` to module-level `LazyLock` statics in `matching_and_stop.rs`.

## [2.5.6] - 2026-12-26

### Added

- `Writing-Voice-Check`: enforce the V114 6-skill mandatory writing suite by adding `avoid-ai-writing:avoid-ai-writing` on all human-readable prose replies and `ux-writing:ux-writing` on UI/website/app/locale prompts and edits (`.tsx`, `.jsx`, `.vue`, `.svelte`, `.html`, `.htm`, `.slint`, `locales/*.json`, `en.json`, `fa.json`, `copy.ts`, `strings.xml`, `Localizable.strings`), while keeping pure backend/CLI turns free of false-positive `ux-writing` blocks. Both `Skill` calls and `SKILL.md` reads satisfy every key.
- `Writing-Voice-Check`: add `is_ui_copy_file` and `is_ui_prompt_or_project` helpers with word-bounded English/Persian UI keywords and O(1) root marker checks.

### Changed

- `Writing-Voice-Check`: sync `PERSIAN_FORMAT_NOTE` to V111 language-matched bold plain-prose status paragraphs (`**انجام شد: ...**` / `**باقی‌مانده: ...**` on Persian turns, never English `DONE:`/`REMAINING:` on Persian turns, never in a code fence).
- `Skills-Check`: update the roster banner from `Steering V107 ... 45 live plugins` to `Steering V114 ... 47 live plugins` (`avoid-ai-writing@conorbronsdon-skills` and `ux-writing@custom-skills-local` live discovery confirmed).
- Dependencies: update `proc-macro2` `1.0.107 -> 1.0.108` (`cc 1.16.0` intentionally skipped because it pulls in `tokio v1.55.0`).
- Docs: update `docs/HOOKS.md`, `docs/HOOKS-FA.md`, `README.md`, `README-FA.md`, and `.github/ISSUE_TEMPLATE/bug_report.yml` for V114 and `2.5.6`, and remove obsolete `"PowerShell help text"` phrasing.

### Fixed

- `nhm-core/src/json_io.rs`: retry transient `PermissionDenied` and Windows `ERROR_SHARING_VIOLATION` (`32`) errors in `acquire_file_lock` and `persist_json` to prevent intermittent concurrent route-update failures on Windows.

### Performance

- `Writing-Voice-Check`: replace dynamic `RegexBuilder::new` compilation in `contains_skill_token` with zero-allocation ASCII case-insensitive token-boundary matching.
- `nhm-protocol/src/scope.rs`: replace `WalkDir` in `get_project_env_files` with an iterative `std::fs::read_dir` stack reusing `entry.metadata()` + `is_reparse_metadata` on Windows (`#[cfg(windows)]`) and `entry.file_type()` on non-Windows (`#[cfg(not(windows))]`), preserving depth `32`, visited limit `50_000`, `10s` timeout, and reparse/excluded/marker pruning.
- `Ignore-Rules-Check`: run multi-batch `git check-ignore` calls concurrently via `std::thread::scope`.

## [2.5.5] - 2026-12-24

### Added

- `Install-Location-Check`: add offline `G:\Program Files\npm\cache` to `PROTECTED_SHARED_CACHES` (`protected-shared-cache-wipe`) while keeping project-local `.pytest_cache`, `.ruff_cache`, `.vitest-cache`, and `target/tmp` allowed.
- `Install-Location-Check`: flag `npm cache clean` (`npm-cache-clean`, advising `npm cache verify`) while allowing `npm cache verify` and `npm cache clean --help`, and include `npm-` in warning deduplication.

### Changed

- `Test-Temp-Cleanup` and `Test-Run-Guard`: align post-check cleanup reminders to V113 policy (clean only project-local temp/scratch files; leave `Rust Build Cache\windows` to `RustCacheSweepWeekly` >14d; scoped `cargo clean -p <pkg>` after `--dry-run` is optional/on-demand only).
- Cleaned obsolete PowerShell-era runtime descriptions and CLI flags across `docs/HOOKS.md`, `docs/HOOKS-FA.md`, `docs/OPERATIONS.md`, `docs/OPERATIONS-FA.md`, and `docs/TEST-HOOK-RECOVERY.md`.

### Performance

- `Test-Temp-Cleanup`: replace duplicate `symlink_metadata` + `is_reparse_or_symlink` syscalls per entry with a single `entry_dir_and_link` helper.
- `Large-File-Check`: reuse `entry.metadata()` (Windows) / `entry.file_type()` (Unix), filter extensions during directory iteration, and count lines with a fixed 64 KiB byte-chunk scanner.
- `nhm-protocol/src/scope.rs`: avoid extra Windows reparse syscalls in `get_project_env_files` using `is_reparse_metadata`.
- `nhm-hooks/src/common.rs`: use progressive backoff (`1, 2, 4, 8, 15ms`) in `run_cmd_bytes_bounded`.
- `Secrets-Check`: run read-only `git ls-files`, `git diff --cached`, and `git check-ignore` concurrently via `std::thread::scope`.

## [2.5.4] - 2026-12-24

### Added

- `Install-Location-Check`: protect shared reusable caches (`G:\Program Files\Rust\cargo\{registry,git}`, `sccache`, `uv\cache`, `pip\cache`, `pnpm\store`, `ms-playwright`, `%TEMP%\fast-anything-rust-profile*`) and the four `C: -> G:` NTFS junctions (`.cargo`, `.rustup`, `AppData\Local\rust-anything\target`, `.fast-anything`) against shell delete verbs and Python delete calls (`protected-shared-cache-wipe`), while keeping project-local `.pytest_cache`, `.ruff_cache`, and `target/tmp` cleanup allowed.
- `Install-Location-Check`: flag bare `uv cache clean` (`uv-cache-clean`, advising `uv cache prune`) and explicit `CARGO_INCREMENTAL=1` (`cargo-incremental-enabled`, advising `CARGO_INCREMENTAL=0` for `sccache`). Include `protected-` and `uv-` prefixes in session warning deduplication.

### Performance

- `status` scan: cache canonical path keys in a `HashMap` across `build_discovered_records` via `derive_discovered_record_id_with_keys`, read global gitconfig files in Rust before spawning `git config --global --get core.hooksPath`, hash `&(event, matcher, handler)` directly via `serde_json::to_vec` in `handler_fingerprint`, and borrow shared lookup sets across parallel directory inspection instead of cloning per directory.
- `Install-Location-Check`: hoist per-call regex compilation in `cargo_policy.rs` and `mod.rs` to `std::sync::LazyLock`.

### Changed

- Updated compatible Rust dependencies: `thiserror` / `thiserror-impl` (`2.0.21` -> `2.0.24`) and `uuid` (`1.29.3` -> `1.30.0`).
- Updated `docs/HOOKS.md` and `docs/HOOKS-FA.md` with V112 cache and junction protection details.

## [2.5.3] - 2026-12-23

### Fixed

- Global symlink/junction resolution across `nhm-core` and `nhm-hooks`: added `canonical_directory_candidates`, `same_directory_path`, and `is_path_inside_or_resolved` in `nhm_core::paths` and propagated raw + resolved matching across `mcp_disable.rs` (`~/.claude.json`, `project-policies.json` with longest-match prefix boundary, and `~/.codex/config.toml`), `cbm_transcript/config.rs`, `skills_check/{claude_discovery,codex_discovery}.rs`, `cross_project_sync/route_state.rs`, and `git_sync_check/mod.rs`.
- Companion shared Antigravity (`project-policy-enforcer.mjs`) and OpenCode (`index.js`) policy enforcer hooks resolve directory symlinks/junctions safely via `realpathSync` (never throwing on missing/virtual paths) while preserving local project overrides.

## [2.5.2] - 2026-12-23

### Fixed

- `Ignore-Rules-Check` / `pre-push: Ignore`: treat wildcard directory ignore rules such as `/.agents/*` or `/.agents/**` (unless cancelled by a later wholesale negation of `/dir/`, `/dir/*`, or `/dir/**`) as already satisfying `/dir/` in `.gitignore` and harvested rule advice, instead of appending a bare `/.agents/` line that dirties clean trees and overrides `!/.agents/...` negations.
- `Ignore-Rules-Check` / `pre-push: Ignore`: stop emitting false-positive `TRACKED, preserve/untrack` warnings for tracked files explicitly un-ignored by `!` negations (such as `.agents/plugins/marketplace.json`), while still flagging tracked private files inside `.agents/` matched by wildcard ignores without a matching negation.

## [2.5.1] - 2026-12-23

### Fixed

- Closed every remaining finding from the full `::deep-debug` audit across `nhm-core`, `nhm-protocol`, `nhm-hooks`, and `nhm-manager`:
  - `nhm-core`: dynamic retry buffer for long Windows command lines (`A-09`), kernel `sysconf(_SC_CLK_TCK)` on Linux (`A-10`), locked/checked carryover append and backwards clock-skew tolerance (`A-17`), symlink-rejecting workflow reads (`A-18`), Windows `parent_process_id` via `ProcessBasicInformation` (`A-28`), `/proc` snapshot race tolerance (`A-30`, `A-31`), quote-aware CSV scalar parsing in `mcp_disable.rs` (`A-33`), per-UID Unix temp fallback directory (`A-34`), and hoisted static regexes (`A-37`).
  - `nhm-protocol`: `sync_all()` before atomic state renames (`A-19`), normalized paths and OS-gated case folding in `evidence.rs` (`A-20`), fail-closed `is_reparse_or_symlink` on non-`NotFound` errors (`A-21`), preserving Rust generics like `Vec<String>` in `get_action_prompt_text` (`A-22`), bounded/symlink-safe `read_json_safe` (`A-23`), advisory terminology rewriting after client degradation (`A-24`), verified handle open + mtime check in `stop_ledger_closing.rs` (`A-35`), symlink checks on state files (`A-36`), hoisted static regexes (`A-37`), read-only stand-down checks (`A-39`), and avoiding redundant Unix `symlink_metadata` calls (`A-40`).
  - `nhm-hooks` & `nhm-manager`: OS-gated `:(icase)` and actual pathspec batching in `test_temp_cleanup/git_state.rs` (`B-07`), inline-comment/inline-array/indented-block parsing for `dependabot.yml` (`B-08`), unified bounded non-interactive subprocess capture across all `git`/`gh` hooks (`B-09`), cooldown gating before `gh` calls in `dependabot_check.rs` (`B-10`), early cooldown exit in `large_file_check.rs` (`B-14`), replaced per-call regex recompilation with string/glob matchers and `LazyLock` (`B-16`), streaming SHA-256 doc hashing (`B-19`), and escaping `$` and `` ` `` in POSIX `pre-push` wrappers (`C-10`).

### Changed

- Ponytail lean pass: unified `run_cmd_bytes_bounded` / `run_git_bytes_bounded` and `file_mtime_ticks` inside `nhm-hooks/src/common.rs`, and replaced duplicated `hookmaker_state_dir`, `dotnet_to_lower_invariant`, `silent_out`, and `is_reparse_point` helper definitions with shared re-exports from `nhm-core`, `nhm-protocol`, and `common.rs`. Extracted `mcp_disable` unit tests into `crates/nhm-core/tests/coverage_cases/mcp_disable.rs` to keep source files well below 800 lines.

## [2.5.0] - 2026-12-23

### Performance

- Added a read-only-safe validated snapshot cache (`state/install-registry.cache.json`) with single-pass directory fingerprinting and parallel `rayon` fallback reading, hashing, parsing, and serialization in `nhm-manager`. Read-only previews never create, modify, or delete the cache; writes refresh it atomically and rollbacks/quarantines remove it.
- Parallelized fleet move-root checks (`fleet/moves.rs`) and per-project evaluation (`fleet.rs`), cached per-run binary/wrapper snapshots (`installer/evaluate.rs`), and limited post-apply verification and bridge syncs to changed projects.
- Eliminated per-repo `git.exe` spawns during `status` scans via direct `.git/config` inspection, cached global setting keys and `core.hooksPath`, parallelized directory inspection (`status/scan.rs`), and avoided full process-env `HashMap` cloning in `expand_env_vars` when inputs contain no `%`.

### Fixed

- Hardened symlink/reparse, size-bound, and fail-closed checks across `nhm-core` (`verified_file`, `repo_trust`, `git_meta`, `paths`, `mcp_disable`, `json_io`, `cbm_transcript`, `process_tree`), `nhm-protocol` (`scope`, `evidence`, `client`, `bridge/opencode`, `receipts_discovery`), and `nhm-hooks` (`utf8_encoding_check`, `secrets_check`, `writing_voice_check`, `test_run_guard`, `rules_check`, `ignore_rules_check`).
- Atomic `secrets.md` writes (`0600` on Unix) and git leak scanning of shadowed duplicate `.env` secret entries (`Secrets-Check`).
- Fixed bridge write reporting (`installer/bridges.rs`) so unchanged Antigravity/OpenCode bridges report `false` instead of counting as synced, escaped `opencode_index` strings via JSON serialization, filtered blank workspace roots, and cleaned up Windows active markers on job attach/resume failure.
- Checked `Corrupt` registry state before `relocate` and `repair`, guarded Windows lock-contention retries (`fs2::lock_contended_error()`), gated case-insensitive path comparisons on Windows, and fixed `WaitForSingleObject` exited-process checks.

## [2.4.0] - 2026-12-22

### Changed

- Ordinary CI findings and cache residue are advisory by default. Verified unsafe cleanup or an active/leaked process remains subject to the safety gates.
- The fleet, registry, installation and recovery paths have stricter ownership, client binding, timeout and evidence validation. Sync reset preserves manual, unknown and ownership-ambiguous profiles.
- Release signing requires native CI, non-skipped Gitleaks and coverage of at least 90.01% on both Linux and Windows for the exact source revision. Tag versions are checked before the build matrix.
- Release ZIPs include the bilingual guides, use one package inventory and are checked after extraction. Windows packages must contain the expected icon and product version resources. Publication verifies all 16 assets on a draft before making it public.
- The validation and support guides now describe native CLI commands, four client choices, standalone bridges and source-bound workload review.

### Dependencies

- Replaced `chrono` with `jiff` 1.1.1 for date and timestamp handling.

## [2.3.0] - 2026-12-21

### Changed

- The installation wizard lists the selected hooks before asking how to configure them. Press Enter to share clients and projects, or choose `2` to set up each hook separately. At confirmation, `0` edits all shared targets or just the last hook’s targets.
- Fleet repair publishes client bridges once per project. Scoped updates, comparisons and move recovery preserve client-specific events, timeouts and sync profiles.
- New registrations avoid parsing unrelated records. Batch updates retain unchanged files and journal the previous contents of changed or deleted records for [interruption recovery](docs/STORAGE-TRANSACTIONS.md).
- `Session-Summary-Check` asks for two bold paragraphs in the conversation language. It recognizes English, Persian and Russian pairs and rejects joined labels, code blocks, quotes and tables.
- `Github-Baseline-Check` accepts GitHub Pages coverage badges, flags fixed workflow colors and warns about private raw coverage endpoints. Coverage is green above 85% and red at or below 85%. The release checks still require over 90% on both Windows and Linux.

### Fixed

- Repair and selective removal keep unrelated client settings, user hooks and other projects intact.
- The Git metadata reader bounds symbolic reference chains and rejects paths that leave the reference directory.
- Windows file and product versions now come from the Cargo workspace version.

### Dependencies

- Updated `block-buffer` to 0.12.3, `cc` to 1.15.0, `libc` to 0.2.192 and `smallvec` to 1.16.7.
- `chrono` remains at 0.4.46. [RustSec advisory RUSTSEC-2026-0543](https://rustsec.org/advisories/RUSTSEC-2026-0543.html) flags the crate as unmaintained across all versions.

## [2.2.0] - 2026-12-20

### Added
- **V110 steering rules synchronization across 5 hooks:**
  - **`Session-Summary-Check`:** require `DONE:` and `REMAINING:` on two separate lines in pre-task reminders and reject inline combined markers (`|`, `/`, `;`, with or without a colon after the second label) in `test_generation_summary_text`.
  - **`Github-Baseline-Check`:** validate Badge #1 live `CI` label (`label=CI`), Badge #2 live `coverage` label and numeric `%` (rejecting static `>85%`/`>90%` placeholders in URLs, alt text, and on-disk SVGs), live Badge #3 `Gitleaks`, and detect `.github/workflows/` directories missing `actionlint` or `zizmor`.
  - **`Rules-Check` (`linter_policy.rs`):** flag adding or keeping `eslint`/`prettier` packages or configs in JS/TS repos with mandatory migration guidance (`Oxlint` + `@cloudflare/oxlint-config` + `oxlint-config:migrate-oxlint-config` + `Oxfmt`), and flag Python lint/format alternatives (`flake8`/`black`/`isort`/`pylint`/`autopep8`/`yapf`) pointing to mandatory `Ruff`.
  - **`Skills-Check`:** route `eslint`, `prettier`, `oxfmt`, `@cloudflare/oxlint-config`, and JS/TS/JSX/TSX lint/format/migration prompts to `oxlint-config:migrate-oxlint-config` via a `LazyLock` matcher while respecting disabled plugin policies.
  - **`Test-Run-Guard` (`fast_checks.rs`):** extract fast-check helpers out of `local_build.rs` and allow `oxlint`, `oxfmt`, `vp lint`/`fmt`/`check`, `ruff`, `actionlint`, `zizmor`, `shellcheck`, `shfmt`, `hadolint`, `taplo`, `sqlfluff`, `markdownlint-cli2`, `typos`, `cargo-deny`, and safe wrapper invocations (`npx`, `pnpm`, `yarn`, `bunx`, `uv`, `uvx`, `python -m`) while keeping full suites, coverage harnesses, and release builds Cloud-CI only.
- **Own-repo V110 compliance:** aligned live Badge #1 (`CI`) and Badge #2 (`coverage`) in `README.md`, `README-FA.md`, and `.github/workflows/coverage.yml`, and added SHA-256-pinned `actionlint` (`v1.7.12`) and `zizmor` (`v1.33.1`) checks to `.github/workflows/ci.yml`.

## [2.1.1] - 2026-12-20

### Fixed
- **Test-Run-Guard `::allow-local-ci` consent parsing (`local_consent.rs`, `bridge/mod.rs`):** accept `::allow-local-ci` on its own line inside multi-line prompts alongside follow-up text, single- or double-quoted paths, case-insensitive scopes (`ALL`/`all`), and trailing `@[...]` attachments; match Windows drive letters case-insensitively, canonical/symlinked roots, and repo subdirectories while still rejecting drive/filesystem roots and mid-sentence prose; route Antigravity and OpenCode transcript records through the `USER_INPUT`/`user` consent path and unwrap `<USER_REQUEST>` even after leading `<CONTEXT_SUMMARY>` blocks; support multi-part Claude text content arrays without annotations.
- **Test-Run-Guard `cd` scoping & guarded targeted checks (`local_build.rs`):** keep `scoped = true` when `cd`/`pushd`/`Set-Location` stays inside the active project root (preserving `::allow-local-ci` for `cd "<same-project>"; cargo run` while still rejecting external `cd`), and unwrap `run-tests-guarded --file-path ... --arguments-json ...` so V109-allowed targeted `cargo test`, `cargo clippy`, and fast non-Rust checks are no longer blocked by the wrapper.
- **Large-File-Check low ceilings (PR #43, `#42`):** compute the pre-task reminder margin as signed `i64` so configured `LINE_THRESHOLD` values in `50..99` never underflow.

## [2.1.0] - 2026-12-20

### Added
- Synchronized **V107**, **V108**, and **V109** steering rules across the hook suite: fast targeted local checks with post-check cleanup in `Test-Run-Guard`, active project-folder rename/move blocking in `Install-Location-Check`, merged side-branch cleanup reminders in `Git-Sync-Check`, mandatory `Snyk` and `Semgrep` pre-push/review reminders, paired `reverse-skill` + `REA` + `apk-reverse` coverage, and live Gitleaks Badge #3 enforcement in `GitHub-Baseline-Check`.
- 3-tier automatic relocated-project target guessing (`relocate_guess.rs`: runtime `recordId`, settings reference to old root, and installed hook-name overlap) inside the interactive relocation wizard.
- Strict cross-platform `> 90.00%` CI line-coverage gate across both `ubuntu-24.04` and `windows-2025` with a live Shields coverage badge published from CI artifacts.

### Changed
- Batched and parallelized renamed-project relocation (`rayon`) with atomic single-write registry updates and cached process-snapshot auditing (`OnceLock`).
- Accepted surrounding single and double quotes (`"..."` / `'...'`) on user-entered paths across all interactive wizard prompts.
- Enforced strict single-step `back=0` wizard navigation across interactive flows and restored pre-rewrite parity features.

### Fixed
- Omitted absent `last_assistant_message` in `HookInput::to_value` so closing-text resolution falls back to the transcript instead of returning unknown.

## [2.0.3] - 2026-12-18

### Added
- First-class standalone **Antigravity** (`.agents/numera-hooks.json` + `.agents/hooks.json`) and **OpenCode** (`.opencode/numera-hooks.json` + `.opencode/plugins/numera-hook-maker-bridge/`) client support with normalized command deduplication when paired with Claude.
- Updated interactive wizard `Target AI clients` menu to `1. All`, `2. Claude`, `3. Codex`, `4. Antigravity`, `5. OpenCode` supporting single choices, comma lists (`2,4`), ranges (`2-5`), `All` default on Enter, and `0` to go back.

### Changed
- Expanded catalog-only legacy `Hook-Maker/` cleanup to remove obsolete runtime metadata (`.hookmaker-runtime.json`, `_ci-policy.json`, `sync-hooks.json`, `SYNC-PROJECTS.txt`) and byte-identical already-migrated `.env` duplicates so empty legacy `Hook-Maker/` directories disappear completely while keeping `Numera-Hook-Maker/` and non-catalog custom hooks intact.

## [2.0.2] - 2026-12-18

### Fixed
- Restricted `cleanup_project_legacy_hook_dirs` strictly to built-in `HOOK_CATALOG` subdirectories and top-level legacy helper files inside `Hook-Maker/` / `Numera-Hook-Maker/`, ensuring custom project-specific hooks placed under `Hook-Maker/` are never deleted during installs or `update-fleet` sweeps.
- Added explicit `--old-root --new-root` registry fallback in `relocate` CLI when the old directory still exists on disk as an empty/ghost folder.

## [2.0.1] - 2026-12-18

### Fixed
- Restored the original 24-bit + 256-color ANSI wizard palette, centered hot-pink `Numera Hook Maker` banner, `Logging to:` note line, sky-blue section headers, five distinct `[pre-task]`/`[post-task]`/`[pre+post-task]`/`[all]`/`[manage]` tag hues, pipe separators, and sequential `{back=0, quit=exit}` question prompts.
- Enforced `--idle-timeout-seconds`, `--heartbeat-seconds`, and `--max-memory-mb` in `run-tests-guarded` (Win32 Job Object memory caps + peak tracking, Linux `/proc/<pid>/status` RSS sampling, idle stdout/stderr stalls, and periodic heartbeat marker updates).
- Automatically cleaned up obsolete `.ps1`/`.cs` runtime script copies inside `.claude/hooks/Hook-Maker/`, `.codex/hooks/Hook-Maker/`, and `.claude/hooks/Numera-Hook-Maker/` across single-project installs and full `update-fleet` sweeps after migrating any `.env` files, while leaving custom sibling hooks untouched.

## [2.0.0] - 2026-12-17

### Changed
- Rewrote all 31 built-in hooks, the interactive wizard, installer, uninstaller, status scanner, repair tool, guarded test runner, config validator, and CI tools in pure Rust `1.100.1` (`edition = "2024"`).
- Rebranded the repository, binary, metadata, and documentation to **Numera Hook Maker** (`KiaroSama/Numera-Hook-Maker`).
- Consolidated runtime execution into one binary (`bin/Numera Hook Maker.exe` on Windows, `bin/Numera Hook Maker` on Linux) with thin `run.ps1` and `run.sh` launchers.
- Replaced sequential per-project fleet updates with `rayon`-parallel execution.

### Added
- Automatic upstream adapters for **Antigravity** (`.agents/hooks.json`) and **OpenCode** (`.opencode/plugins/numera-hook-maker-bridge/`) installed and maintained whenever a project carries active Claude hooks, with automatic cleanup when the last Claude hook is removed.
- Multi-select relocation support (`2,4`, `3-6`, and `All` default on Enter) with pre-validation rebasing for moved or renamed checkouts.
- Embedded project logo in compiled binaries (`.rsrc` icon + raw PNG asset) and `verify-binary` self-check command.
- Protected `numera-signing` GitHub Actions release pipeline shipping Authenticode-signed Windows binaries, RSA-3072 `.sig` detached signatures, `SHA256SUMS.sig`, and SLSA provenance attestations across 4x 64-bit targets (`windows-x64`, `windows-arm64`, `linux-x64`, `linux-arm64`).
- V106 cloud CI routing (`sengi.run` Linux + `circleci.com` Windows for private repos), exact-SHA delivery claims, and affirmative task+repo local execution consent.

### Removed
- Eliminated all legacy PowerShell/C# hook and manager scripts (`hooks/`, `scripts/`, legacy CI matrix files).

## [1.0.0] - 2026-07-13

- Initial release with 31 hooks, cross-project sync engine, and interactive wizard.
