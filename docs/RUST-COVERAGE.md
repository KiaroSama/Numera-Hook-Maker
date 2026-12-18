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
the target. Until the repository actually reaches it, ordinary Linux CI
enforces a measured non-regression floor without turning every build red.
Windows reports a result before a measured Windows floor is established.
Do not interpret a green non-regression check as meeting the 90% target.
Neither line coverage nor passing tests measure branch coverage or functional
parity.

Baseline on Linux, `09dfe5236596bf60f218c13b075c50d41ce6cb58`, Rust 1.100.1,
cargo-llvm-cov 0.9.4: **15,219 / 50,758 (29.9835%)**, 97 passing tests. The
instrumented line count covers Rust code executable on that platform, not
physical source lines. On Linux, hooks contribute about two thirds of the
instrumented lines; reporting per file keeps the work to reach the target
visible rather than restricting the denominator to an already-tested crate.

With the coverage fixture suites, Linux measures **17,370 / 50,758
(34.2212%)**, with 130 passing tests: 33 new cases cover 2,151 additional
instrumented lines without changing the denominator. The ordinary Linux gate
uses 34.22% as its initial floor. The strict target remains unmet.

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
