# Changelog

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
