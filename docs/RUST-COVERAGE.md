# Rust workspace line coverage

The dedicated Coverage workflow instruments all five Rust workspace crates on
native Linux x64 and Windows x64. It runs the whole locked workspace test suite,
includes build scripts, and uploads LLVM's per-file JSON for the exact commit.
There are no project-specific filename exclusions. The two OS results are
separate because conditional compilation changes the set of executable lines.

## Gate and target

The target is **strictly over 90% line coverage**, not 90% after rounding.
The workflow summary says whether that target is met. On manual dispatch,
enable `require_target` to make the workflow fail unless both native jobs exceed
the target. Until the repository actually reaches it, ordinary CI enforces measured non-regression floors without turning every build red.
Do not interpret a green non-regression check as meeting the 90% target.
Neither line coverage nor passing tests measure branch coverage or functional
parity.

Baseline on Linux, `09dfe5236596bf60f218c13b075c50d41ce6cb58`, Rust 1.100.1,
cargo-llvm-cov 0.9.4: **15,219 / 50,758 (29.9835%)**, 97 passing tests. The
instrumented line count covers Rust code executable on that platform, not
physical source lines. On Linux, hooks contribute about two thirds of the
instrumented lines; reporting per file keeps the work to reach the target
visible rather than restricting the denominator to an already-tested crate.

With the coverage fixture suites, Linux locally measures **18,062 / 50,758
(35.5845%)**, with 135 passing tests: 38 new cases cover 2,843 additional
instrumented lines without changing the denominator. The ordinary Linux gate
uses 34.22%. The first hosted Windows result on commit `4d1bb0e6` measured
**17,485 / 50,939 (34.3254%)** before five further CLI tests, establishing the
34.32% Windows floor. The strict target remains unmet.

## Local reproduction

Install `llvm-tools-preview` for the pinned Rust toolchain and cargo-llvm-cov
0.9.4. Use the same command as the workflow:

```sh
cargo llvm-cov --locked --workspace --include-build-script --json --output-path coverage.json
python -I .github/scripts/check_line_coverage.py coverage.json
```

As a test-environment caveat, the exact ANSI palette unit test expects
`NO_COLOR` to be unset. That is also the normal hosted runner default. Do not
reinterpret a deliberately color-disabled local session as a coverage failure.
