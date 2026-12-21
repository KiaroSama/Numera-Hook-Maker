# Rust rewrite functional parity audit

Comparison: final PowerShell tree `e28525431f324609e9124df6bc2f8223c83e367f` (parent of
rewrite `7922ce3`), Rust main `09dfe5236596bf60f218c13b075c50d41ce6cb58`.

| Surface | Evidence and result |
| --- | --- |
| Built-in hook inventory | All 31 old `hooks/*/.env.example` event defaults match the Rust catalog's ordered event lists. Runtime has named dispatch for all 31. This proves wiring and defaults, not every branch of every hook. |
| Guided custom hooks | PowerShell generates runnable templates and supports immediate or later install. The Rust baseline wrote unconsumed manifests. CLI regression failed with `Unknown built-in hook`; fixed registration and dispatch, wizard row ordering, immediate registration, and safe declarative template execution. |
| Template runtime | PowerShell 7.5.4 disposable fixtures: session context payload, literal case-insensitive prompt blocking, tool metadata without tool payload. Rust tests now verify the same outcomes; tool log uses structured line records. Git sync routes to the existing native hook; the empty skeleton is deliberately silent. |
| Config install | Old flow read operator-owned `EVENTS`, `CLIENTS`, `TARGET_PROJECTS`; Rust baseline asked for target paths instead and installed two hard-coded clients. Real wizard regression produced no target settings from the supplied config; repaired flow reads and validates the three fields before confirming. |
| Interactive install planning | The previous wizard supported recommended/custom events for one hook and a per-hook configuration mode in a selected batch. Rust had fixed defaults and one target/client settings set. A paired project fixture reproduced missing entries; fixed per-hook planning, confirmation before hook installs, and reuse of the sync group's targets/clients. |
| Sync group setup | PowerShell offered transitive group expansion and never re-enabled disabled directions. Rust created a separate overlapping group and did not prepare new knowledge directories. A disposable wizard fixture now verifies expanded confirmation, retained anchor ID and preexisting route IDs/disabled state, full mesh, and local `.ai` preparation. A separate planner test verifies declining expansion leaves prior groups unchanged. |
| Existing management and built-in runtime | Full Rust workspace tests cover installed/discovered removal, move/repair, bridge registration, CI evidence/provenance, sync state, tool-guard and other hook behaviors. Static tool correspondence and tests are not a complete differential proof. |
| External and OS-specific behavior | No real signed-in providers, release deployments, or host applications used. Linux shell exercised Rust and the old generated PowerShell templates. Real Windows GUI applications, PowerShell 5.1, and live macOS hook integrations were not exercised. |
| Legacy arbitrary custom script execution | Not reintroduced: the native binary only implements the five declarative templates. There is no general compatibility interpreter for hand-authored PowerShell or custom script bodies. |

Testing kept personal settings and projects untouched. All new tests install into temporary
project directories and use synthetic event payloads. Scope excludes code-coverage
threshold/workflow changes; those are independently reviewed.

### Stop-summary receipt discovery

The PowerShell baseline recognized the installed Stop commands for the
session-summary observer and its validation gates. Rust still recognized the
old script paths but returned an empty gate list for the executable commands
written by its own installer. That let the summary observer consider a
published wrap-up verified without seeing the expected same-task validation
receipts. Recognize both installed command formats, leaving receipt identity
and verdict ordering unchanged.

An isolated regression fixture checks the installer command format and the
resulting lifecycle: a sibling task's pass cannot finalize this task; replay
does not publish another summary; matching late evidence finalizes the original
publication while preserving its timestamp and first failure; a blocking
verdict still wins. The equivalent scenario passed with PowerShell 7.5.4 on
the pinned legacy revision. This validates stored completion bookkeeping,
not the last visible message in a live Claude or Codex session.

### Cost report duration compatibility

Legacy cost reports treated finite invariant numeric strings in synthetic
`durationMs` records as numbers. The Rust report counted those values as
missing, skewing the median and the other timing statistics. The CLI
regression fixture now checks both JSON numbers and numeric strings while
confirming that nonnumeric text still counts as missing. Relative project
lookup already worked in the Rust baseline and is unchanged. This test uses
synthetic records, not a live Claude transcript.

### Guarded test launcher lookup

Resolve an explicitly relative launcher under the guarded project first,
then under the caller directory, as the legacy runner did. Missing explicit
paths do not become bare PATH lookups. On Windows, search PATH using the
startable native and batch extensions from PATHEXT, so the bare command can
select a standard CMD launcher without generating custom shell command
text. The named launcher, argument vector and receipt fingerprint do not
change. Fixtures cover paths with spaces and non-ASCII text and a Windows
CMD shim that returns a deliberate nonzero status. Process-tree cleanup
and output-drain behavior are separate and unchanged.

### CI evidence pagination and timing thresholds

The Rust workload collector checked for a page parameter by substring,
so it confused the required page-size key with a caller-provided page
number and returned no evidence. The port now distinguishes the query
keys and accepts only the legacy sizes of 50 and 100. Cached synthetic
responses verify two complete pages, the 100-row page size, duplicate
rejection, and refusal to start in the middle of a collection. The pinned
PowerShell collector accepted the same two-page fixture.

Cost reports also accept finite positive numeric strings in installed hook
timeout fields, preserving the Stop registration's precedence and the
correct count at or beyond the threshold. In an isolated fixture the
legacy report used 0.2 seconds and counted one sample at or above it;
the previous Rust code incorrectly selected another event's 12-second limit.

### Docs-Freshness tracked-document ranking

With a one-item shortlist and tracked `a-notes.md`, `guides/ideas.md`, and
`z-other.md`, the pinned PowerShell 7.5.4 function recommends
`guides/ideas.md` for both `guides/module.rs` and `GUIDES/module.rs`; it
keeps `a-notes.md` first for an unrelated directory. Rust previously put
the unrelated root note first for the differently cased path. The native
test uses a disposable Git index and checks all three exact output lines.
Only ranking comparison keys are case-folded: tracked/displayed paths,
review scopes, acknowledgment validation, and other decisions are unchanged.

### Writing-Voice comments beginning with an exclamation

The pinned PowerShell helper treats a separated `# ! Important note for
readers.` as English prose but excludes an actual adjacent `#!` shebang.
Rust previously stripped the leading space before classifying the marker,
then discarded both lines as if they were shebangs. The regression checks
the extracted prose, detected language, and standalone shebang exclusion
using strings only; it does not execute either input.

## Fleet and registration follow-up

Compared the same PowerShell reference with Rust `90b3101`. The previous catalog
and wizard work is already present on that baseline. The follow-up focused on
observable management behavior.

| PowerShell behavior | Rust regression evidence |
| --- | --- |
| Project selection, markers, comparisons and update logs | `fleet_parity.rs` checks preview, isolation of a second project, literal matching, repair readback and exit status. Fleet unit tests check manifest hashes and path containment. |
| Moved project recovery | A copied registration must make discovery ambiguous. A unique move preserves different Claude and Codex events and timeouts. |
| Client repair and sync profile selection | CLI tests verify that a preview leaves both clients unchanged, apply repairs one, and an explicit config and profile control runtime routes. |
| CI review of managed installs | Manager tests exercise a native registration with a shared binary, per-client policy and registration validation. |

Rust Anything 6.3.0 analyzed the PowerShell tree. Dynamic execution blocked
automatic conversion of 34 units. An isolated PowerShell adapter for marker
parsing, project selection and missing-marker checks matched the Rust port on
451 recorded cases and 543 fresh cases (seed 514484328). The PowerShell gate
skips its built-in held-out step, so the fresh run was separate. The shipped
code uses native typed records and stricter file containment. The differential
counts apply to the isolated functions only. Full CLI behavior is tested
separately. Coverage cannot establish equivalence across every host and hook.

## Runtime and removal follow-up

Rust Anything 6.3.0 analyzed 34 dynamic units at `e285254`. They include the
31 built-in hook directories, shared hook sources, management scripts and the
regression directory. The automated whole-application conversion remains
unverified. Export and exception inventories include test infrastructure.

On Linux, a PowerShell 7.7.1 dispatcher invoked each original script with a
synthetic event in a disposable project containing `main.rs` and `.ai/memory.md`.
Rust Anything recorded the same fixture for Claude and Codex. The replay used
the native CLI, separate temporary state and normalized JSON key order.
The 62 cases cover one event per client and hook. They compare process output
and status. They do not measure every file effect, network operation or event.

| Comparison | Result |
| --- | --- |
| CLI output and exit status | 55 of 62 matched exactly after key normalization |
| Decision fields, event identity, presence of nonempty text, stderr presence and exit status | 62 of 62 matched |
| Different guidance text | Both clients for Mcp-Usage-Check, Test-Plan-Check and Test-Run-Guard, plus Codex Skills-Check. Kept the newer Rust policy messages. |
| Isolated PowerShell settings and memory excerpt adapters | 639 of 639 recorded cases, including 24 errors compared by class. A further 302 of 302 fresh cases matched with seed 614931. |

The differential adapters are separate from the shipping code. Native CLI tests
in `runtime_parity.rs` cover per-client configuration, repair, UTF-16 limits,
global settings on Unix, dry runs, record-only recovery, state retention,
profile-specific sync recovery and Git companion changes. Manager tests cover
all built-in state contracts, changed artifacts, command fields and menu
confirmation. Native operation keeps the shared binary and user-owned files.
There is no general interpreter for arbitrary user PowerShell, migration of
historical per-client script copies or crash-atomic transaction across files.

## Multi-hook wizard follow-up for 2.3.0

The final PowerShell source at `e285254` defines the batch prompt and
confirmation loop in `scripts/Setup-SyncGroupInstallFlows.ps1`. For all
31 built-in hooks, the Rust catalog matches the ordered events selected by
`Get-HookRecommendedEvents` using the presentation metadata, example
settings and fallback in that order. All 31 have native dispatch entries.

Rust Anything compared two isolated PowerShell adapters with their Rust
counterparts. Both gates passed without dropped cases or accepted differences.

| Behavior | Recorded matches | Fresh matches | Fresh seed |
| --- | ---: | ---: | ---: |
| Selection count, names, prompt and mode decisions | 214/214 | 99/99 | 514284328 |
| Confirmation, cancellation and target editing | 225/225 | 100/100 | 614932 |

The PowerShell adapters replace console I/O with recorded answers. Separate
CLI tests in `crates/nhm-cli/tests/custom_parity.rs` exercise the native
wizard against temporary projects. They check the 29-hook range `3-31`,
shared and individual target edits, and cancellation without registration.
The comparisons cover these decisions and text. They do not establish
identical terminal styling or equivalence of every dynamic PowerShell path.
