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

Numera Hook Maker compiles all 31 built-in hooks and the full management suite into one standalone Rust executable (`bin/Numera Hook Maker.exe` on Windows, `bin/Numera Hook Maker` on Linux). It installs hooks for all four clients listed below and runs knowledge sync, safety gates, CI verification and status auditing without requiring PowerShell scripts at hook runtime.

## Quick start

Download the signed archive for your 64-bit platform (`windows-x64`, `windows-arm64`, `linux-x64`, or `linux-arm64`) from [Releases](https://github.com/KiaroSama/Numera-Hook-Maker/releases) and extract it so the binary lives at `bin/Numera Hook Maker.exe` (Windows) or `bin/Numera Hook Maker` (Linux).
On Linux, use `unzip` to preserve the executable permissions stored in the ZIP.

Or run the thin launcher from the folder root:

- **Windows:** `.\run.ps1`
- **Linux:** `./run.sh`

Both launchers check for `bin/Numera Hook Maker(.exe)` and forward straight to it (`wizard` when invoked with no arguments, or any CLI subcommand).

1. Choose `1` (**Create or install a hook**), then `1` (**Install an existing hook**).
2. Pick a single hook, `2` for a sync group, or `1` for the sync group plus all built-in hooks. Ranges and lists such as `3-8,20` work too. For multiple hooks, check the count and names. Press `Enter` to use each hook’s recommended events and choose clients and projects once. Choose `2` to configure each hook separately.
3. Pick target clients from the standalone 4-client selector: `1. All` (default), `2. Claude`, `3. Codex`, `4. Antigravity`, or `5. OpenCode` (comma lists and ranges such as `2,4` or `3-5` work too). Enter `0` (`back=0`) at any wizard step to go back strictly one step. When a project has Claude hooks active, Numera Hook Maker automatically adds the upstream Antigravity (`.agents/hooks.json`) and OpenCode (`.opencode/plugins/numera-hook-maker-bridge/`) bridges so all four clients share the same hook rules with zero double runs.
4. Restart the client. In Codex, approve the registered command in `/hooks` before first use.

## Client registration modes

| Client ID | Project registration | Global registration |
| --- | --- | --- |
| `claude` | `.claude/settings.local.json` (or existing managed `.claude/settings.json`) | `~/.claude/settings.json` |
| `codex` | `.codex/hooks.json` | `~/.codex/hooks.json` |
| `antigravity` | `.agents/numera-hooks.json` and `.agents/hooks.json` bridge | `~/.agents/numera-hooks.json` (configuration) |
| `opencode` | `.opencode/numera-hooks.json` and `.opencode/plugins/numera-hook-maker-bridge/` | `~/.opencode/numera-hooks.json` (configuration) |

The two upstream clients can also use project Claude hooks through their bridges. Standalone registrations use their own manifests and require no Claude settings. The bridge remains while either standalone or Claude registrations need it, and global dispatchers defer to local bridges. Global upstream manifest registration alone does not install a project bridge. Hermes is outside the four install targets.

## CLI subcommands & fleet management

All wizard actions also run directly from the single binary (or via `.\run.ps1 <args>` / `./run.sh <args>`):

| Command | Purpose |
| --- | --- |
| `wizard` | Interactive TUI wizard (default when run with no arguments) |
| `hook <Name> [--client claude\|codex\|antigravity\|opencode]` | Run one of the 31 built-in hooks directly on hook JSON stdin |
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

## Historical performance benchmarks (PowerShell vs pure Rust)

Historical measurements shown in the v2.3.0 README (`4ee898e`), on Windows x64 (`Rust 1.100.1 --release` vs legacy `pwsh 7.6.11`, median of 5 runs after warmup, peak working set via Win32 `GetProcessMemoryInfo`). The originating measurement revision and the exact historical MB unit convention were not recorded.

| Workload | Legacy (`pwsh`) ms | Rust ms | Speedup | Peak RAM Change |
| --- | ---: | ---: | ---: | ---: |
| `Hook: Secrets-Check` | 3,173.3 | 1,968.0 | 1.61x faster | -94.3% (176.2 MB -> 10.1 MB) |
| `Hook: Writing-Voice-Check` | 1,236.8 | 65.1 | 19.00x faster | -90.5% (98.3 MB -> 9.4 MB) |
| `Hook: Ci-Status-Check` | 1,483.5 | 46.5 | 31.90x faster | -91.7% (107.0 MB -> 8.9 MB) |
| `CLI: Validate-Config` | 1,068.0 | 42.9 | 24.90x faster | -91.7% (97.9 MB -> 8.1 MB) |
| `CLI: Report-HookCost` | 1,075.7 | 53.2 | 20.22x faster | -91.0% (106.9 MB -> 9.7 MB) |
| `CLI: Status scan` | 9,207.0 | 94.0 | 97.95x faster | -96.3% (315.1 MB -> 11.8 MB) |
| `CLI: Update-Fleet` (10 projects) | 2,219.1 | 368.6 | 6.02x faster | -89.2% (181.8 MB -> 19.7 MB) |

- The historical Windows binary footprint was reported as `11.45 MB`, compared with 460 legacy `.ps1`/`.cs` files reported as `6.87 MB`. The verified v2.3.0 Windows executable was 14,276,816 bytes (14.28 MB, 13.62 MiB). For a current authenticated download, `Get-Item 'bin/Numera Hook Maker.exe' | Select-Object Length` reports the byte count. On Linux use `wc -c 'bin/Numera Hook Maker'`. MB means 1,000,000 bytes and MiB means 1,048,576 bytes.

## Releases and Tags

Release packages and checksums are built and signed in GitHub Actions inside the protected `numera-signing` environment for all four 64-bit targets (`windows-x64`, `windows-arm64`, `linux-x64`, `linux-arm64`). Windows binaries carry an RFC 3161 timestamped Authenticode signature, and every release archive carries a detached SHA-256 RSA-3072 signature plus build provenance attestation.

For a single ZIP, download its `.sig` and `publisher-key.pem`. Obtain the trusted key hash independently from the repository's [publisher identity](docs/signing/publisher.json) at the trusted source revision. The SHA-256 of the DER public key is `28a0652dc4ec9d157d2ebb1f8a4b77fa2efc0bb77347d727011b6f8e389f1e77`.

```sh
openssl pkey -pubin -in publisher-key.pem -outform DER | openssl dgst -sha256
```

Compare the displayed hash with the trusted value. Stop if they differ or the command fails. Then check the selected ZIP (substitute the downloaded filename).

```sh
openssl dgst -sha256 -verify publisher-key.pem -signature numera-hook-maker-2.4.0-linux-x64.zip.sig numera-hook-maker-2.4.0-linux-x64.zip
```

If all four ZIPs are present along with `SHA256SUMS` and `SHA256SUMS.sig`, verify the signed manifest with that same trusted key and check all listed hashes.

```sh
openssl dgst -sha256 -verify publisher-key.pem -signature SHA256SUMS.sig SHA256SUMS
sha256sum -c SHA256SUMS
```

For the extracted Windows executable, use PowerShell to inspect Authenticode and compare its signer thumbprint with the trusted `F66903A2E7AAFF06A8ED3E2446849FB21CF3EE7F`.

```powershell
Get-AuthenticodeSignature -FilePath 'bin/Numera Hook Maker.exe' | Format-List Status,StatusMessage,SignerCertificate,TimeStamperCertificate
```

The publisher certificate is self-signed, so Windows may report an untrusted chain without local trust enrollment. A different signer, absent signature, invalid signature or archive verification failure requires investigation. The ZIP verification above works without installing a certificate.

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
