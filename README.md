<div align="center">

<img src="assets/logo.png" alt="Numera Hook Maker logo" width="240" />

# Numera Hook Maker

**Single-binary Rust tool to build, install, bridge, and manage agent hooks on Windows and Linux.**

[![CI](https://img.shields.io/github/actions/workflow/status/KiaroSama/Numera-Hook-Maker/ci.yml?branch=main&label=CI&style=flat-square)](https://github.com/KiaroSama/Numera-Hook-Maker/actions/workflows/ci.yml)
[![coverage](https://img.shields.io/endpoint?url=https://gist.githubusercontent.com/KiaroSama/bb7ed37c2b10e456d74adf58f6bc934a/raw/coverage.json&style=flat-square)](https://github.com/KiaroSama/Numera-Hook-Maker/actions/workflows/coverage.yml)
[![Gitleaks](https://img.shields.io/github/actions/workflow/status/KiaroSama/Numera-Hook-Maker/gitleaks.yml?branch=main&event=push&label=Gitleaks&style=flat-square)](https://github.com/KiaroSama/Numera-Hook-Maker/actions/workflows/gitleaks.yml)
[![Proprietary software license](https://img.shields.io/badge/license-Proprietary-2563eb)](LICENSE)
[![Latest Git tag](https://img.shields.io/github/v/tag/KiaroSama/Numera-Hook-Maker?style=flat-square&color=c2415b&label=tag)](#releases-and-tags)
[![Latest signed release](https://img.shields.io/github/v/release/KiaroSama/Numera-Hook-Maker?style=flat-square&color=e11d48&label=release)](https://github.com/KiaroSama/Numera-Hook-Maker/releases)
[![Built with Rust 1.100.1](https://img.shields.io/badge/Rust-1.100.1-8b5cf6)](rust-toolchain.toml)
[![64-bit Windows and Linux platforms](https://img.shields.io/badge/platform-Windows%20x64%2Farm64%20%7C%20Linux%20x64%2Farm64-0891b2)](.github/workflows/release.yml)
[![Install signed binary or launcher](https://img.shields.io/badge/install-Signed%20binary%20%2B%20launcher-4f46e5)](#quick-start)
[![Hook reference documentation](https://img.shields.io/badge/docs-Hook%20reference-0284c7)](docs/HOOKS.md)
[![Live repository size](https://img.shields.io/github/repo-size/KiaroSama/Numera-Hook-Maker?style=flat-square&color=ca8a04)](https://github.com/KiaroSama/Numera-Hook-Maker)
[![Supported AI coding clients](https://img.shields.io/badge/clients-Claude%20%7C%20Codex%20%7C%20Antigravity%20%7C%20OpenCode-b45309)](docs/HOOKS.md)
[![31 built-in hooks](https://img.shields.io/badge/hooks-31%20built--in-15803d)](docs/HOOKS.md)
[![Authenticode and RSA SHA-256 release signing](https://img.shields.io/badge/signing-Authenticode%20%2B%20SHA--256-475569)](docs/signing/publisher.json)
[![Support donations](https://img.shields.io/badge/Support-donations-d04a9a)](#donate)

[Hook reference](docs/HOOKS.md) · [Operator guide](docs/OPERATIONS.md) · [Changelog](CHANGELOG.md) · [راهنمای فارسی](README-FA.md)

</div>

## What Numera Hook Maker does

Numera Hook Maker compiles all 31 built-in hooks and the full management suite into one standalone Rust executable (`bin/Numera Hook Maker.exe` on Windows, `bin/Numera Hook Maker` on Linux). It installs and updates hooks for Claude Code and Codex CLI, automatically attaches upstream bridges for Antigravity and OpenCode wherever Claude hooks exist, and runs cross-project knowledge sync, safety gates, CI verification, and status auditing without requiring PowerShell scripts at hook runtime.

## Quick start

Download the signed archive for your 64-bit platform (`windows-x64`, `windows-arm64`, `linux-x64`, or `linux-arm64`) from [Releases](https://github.com/KiaroSama/Numera-Hook-Maker/releases) and extract it so the binary lives at `bin/Numera Hook Maker.exe` (Windows) or `bin/Numera Hook Maker` (Linux).

Or run the thin launcher from the folder root:

- **Windows:** `.\run.ps1`
- **Linux:** `./run.sh`

Both launchers check for `bin/Numera Hook Maker(.exe)` and forward straight to it (`wizard` when invoked with no arguments, or any CLI subcommand).

1. Choose `1` (**Create or install a hook**), then `1` (**Install an existing hook**).
2. Pick a single hook, `2` for a sync group, or `1` for the sync group plus all built-in hooks. Ranges and lists such as `3-8,20` work too. For multiple hooks, check the count and names. Press `Enter` to use each hook’s recommended events and choose clients and projects once. Choose `2` to configure each hook separately.
3. Pick target clients from the standalone 4-client selector: `1. All` (default), `2. Claude`, `3. Codex`, `4. Antigravity`, or `5. OpenCode` (comma lists and ranges such as `2,4` or `3-5` work too). Enter `0` (`back=0`) at any wizard step to go back strictly one step. When a project has Claude hooks active, Numera Hook Maker automatically adds the upstream Antigravity (`.agents/hooks.json`) and OpenCode (`.opencode/plugins/numera-hook-maker-bridge/`) bridges so all four clients share the same hook rules with zero double runs.
4. Restart the client. In Codex, approve the registered command in `/hooks` before first use.

## Antigravity & OpenCode upstream bridges

Instead of maintaining four separate copies of every hook rule, each project with active Claude hooks receives lightweight upstream adapters:

- **Antigravity:** `.agents/hooks.json` invokes `"<binary>" bridge antigravity`, translating Antigravity events into Claude hook calls and returning mapped decisions.
- **OpenCode:** `.opencode/plugins/numera-hook-maker-bridge/` invokes `"<binary>" bridge opencode`, forwarding OpenCode lifecycle hooks into the project's active hooks.

Global dispatchers stand aside per project whenever these local bridges exist, and uninstalling the last Claude hook removes the empty bridge files cleanly.

## CLI subcommands & fleet management

All wizard actions also run directly from the single binary (or via `.\run.ps1 <args>` / `./run.sh <args>`):

| Command | Purpose |
| --- | --- |
| `wizard` | Interactive TUI wizard (default when run with no arguments) |
| `hook <Name> [--client claude\|codex]` | Run one of the 31 built-in hooks directly on hook JSON stdin |
| `bridge antigravity\|opencode` | Upstream event translator for Antigravity / OpenCode |
| `install` / `uninstall` / `repair` | Scriptable project or global installation management |
| `update-fleet` | Preview updates and moves. Scope with `--only-project`, check with `--marker` and `--compare`, then add `--apply` ([details](docs/OPERATIONS.md)) |
| `relocate` | Rebase moved/renamed projects with comma/range/default-All selection (`2,4`, `3-6`, `All`) |
| `status` | Iterative read-only scanner for installed and third-party hooks |
| `validate-config` | Validate `sync-hooks.json` schema and routes |
| `report-cost` | Summarize Claude transcript `stop_hook_summary` hook durations |
| `run-tests-guarded` | Bounded test runner with wall/idle/memory caps and process-tree cleanup |
| `ci-evidence` / `ci-review` / `repo-trust` | Pre-analysis CI evidence, private workload review, and trust management |
| `verify-binary` | Verify 64-bit PE/ELF architecture, metadata, and embedded logo bytes |

## Performance benchmarks (PowerShell vs pure Rust)

Measured on Windows x64 (`Rust 1.100.1 --release` vs legacy `pwsh 7.6.11`, median of 5 runs after warmup, peak working set via Win32 `GetProcessMemoryInfo`):

| Workload | Legacy (`pwsh`) ms | Rust ms | Speedup | Peak RAM Change |
| --- | ---: | ---: | ---: | ---: |
| `Hook: Secrets-Check` | 3,173.3 | 1,968.0 | 1.61x faster | -94.3% (176.2 MB -> 10.1 MB) |
| `Hook: Writing-Voice-Check` | 1,236.8 | 65.1 | 19.00x faster | -90.5% (98.3 MB -> 9.4 MB) |
| `Hook: Ci-Status-Check` | 1,483.5 | 46.5 | 31.90x faster | -91.7% (107.0 MB -> 8.9 MB) |
| `CLI: Validate-Config` | 1,068.0 | 42.9 | 24.90x faster | -91.7% (97.9 MB -> 8.1 MB) |
| `CLI: Report-HookCost` | 1,075.7 | 53.2 | 20.22x faster | -91.0% (106.9 MB -> 9.7 MB) |
| `CLI: Status scan` | 9,207.0 | 94.0 | 97.95x faster | -96.3% (315.1 MB -> 11.8 MB) |
| `CLI: Update-Fleet` (10 projects) | 2,219.1 | 368.6 | 6.02x faster | -89.2% (181.8 MB -> 19.7 MB) |

- **Binary footprint:** replaces 460 runtime `.ps1`/`.cs` files (`6.87 MB`, requiring `pwsh 7`) with 1 self-contained binary (`11.45 MB` on Windows with embedded logo and zero PowerShell dependency) plus thin `run.ps1` / `run.sh` launchers.

## Releases and Tags

Release packages and checksums are built and signed in GitHub Actions inside the protected `numera-signing` environment for all four 64-bit targets (`windows-x64`, `windows-arm64`, `linux-x64`, `linux-arm64`). Windows binaries carry an RFC 3161 timestamped Authenticode signature, and every release archive carries a detached SHA-256 RSA-3072 signature plus build provenance attestation.

Verify any downloaded archive against [docs/signing/publisher.json](docs/signing/publisher.json) and the attached `publisher-key.pem` / `SHA256SUMS.sig`:

```sh
openssl dgst -sha256 -verify publisher-key.pem -signature SHA256SUMS.sig SHA256SUMS
sha256sum -c SHA256SUMS
```

See [Tags](https://github.com/KiaroSama/Numera-Hook-Maker/tags), [Releases](https://github.com/KiaroSama/Numera-Hook-Maker/releases), and [CHANGELOG.md](CHANGELOG.md).

## Troubleshooting and reference

- [Hook reference](docs/HOOKS.md): events, settings, and output contracts for all 31 hooks.
- [Operator guide](docs/OPERATIONS.md): fleet updates, relocation, removal contracts, logging, and storage layout.
- [Test recovery](docs/TEST-HOOK-RECOVERY.md), [CI input evidence](docs/ci-input-evidence.md), [Storage transactions](docs/STORAGE-TRANSACTIONS.md), and [Task continuation](docs/TASK-CONTINUATION-CONTRACT.md).

Management logs use UTF-8 under `logs/` with UTC timestamps. Review and redact local paths before sharing excerpts.

## Author

[KiaroSama](https://github.com/KiaroSama) ([Kiaro.Sama.Dev@gmail.com](mailto:Kiaro.Sama.Dev@gmail.com)).

## License

Copyright (c) 2026 KiaroSama. All rights reserved under the proprietary [LICENSE](LICENSE).

## Donate

| Currency | Network | Address |
| --- | --- | --- |
| Bitcoin (BTC) | Bitcoin | `bc1qmth5m03pu5hujw5xw5jmywam3jj3sqwqupesdt` |
| USDT, BNB, USDC, etc. | BEP20 | `0x0Bd0BA443a8B9cf15922bf7f0Bb0a4b495fD06Ef` |
| USDT, TRX, USDC, etc. | TRC20 | `TWBA3xFTqgZAeAYMxqo85xWnzvty3DcAhw` |
| Ethereum (ETH) | ERC20 | `0x0Bd0BA443a8B9cf15922bf7f0Bb0a4b495fD06Ef` |
| TON | TON | `UQCN8Umo_OfOWqImZetQsrNStPcmLkMAKajFyiCOhso23NDb` |
| Litecoin (LTC) | LTC | `ltc1qntqnnrunadurnw4cshv3qgspywrueyyeyngwuy` |
| Solana (SOL) | Solana | `7B2wkczUjmkDhETwQuknBL8sUsbuV7nErxc317TmQuwR` |
| Polygon (POL) | Polygon | `0x0Bd0BA443a8B9cf15922bf7f0Bb0a4b495fD06Ef` |
