# Rust workspace line coverage

The dedicated Coverage workflow instruments all five Rust workspace crates on
native Linux x64 and Windows x64. It runs the whole locked workspace test suite,
includes build scripts, and uploads LLVM's per-file JSON for the exact commit.
There are no project-specific filename exclusions. The two OS results are
separate because conditional compilation changes the set of executable lines.

## Gate and live badge

Both operating systems must reach **90.01%**. The [workflow](../.github/workflows/coverage.yml)
sets a floor of 9,001 basis points and requires more than 90% on every run.
The [checker](../.github/scripts/check_line_coverage.py) compares integer line
counts before rounding. These checks measure executed lines. Functional parity
has [separate evidence](audits/2026-12-18-rust-functional-parity.md).

On a push to `main`, the badge job reads both summaries for the same commit.
It publishes the lower percentage to the coverage Gist for Shields to display
in both READMEs. The badge is green above 85% and red at or below 85%.
A green badge alone cannot establish that both jobs met the stricter CI floor.

## Verify a release

1. Open the [Coverage runs](https://github.com/KiaroSama/Numera-Hook-Maker/actions/workflows/coverage.yml)
   and match the push commit to the release.
2. Check both job summaries and the per-platform `coverage-summary.json`
   artifacts. Each contains the number of covered lines, total lines and percentage.
3. Compare the lower result rounded to two decimal places with the rendered
   coverage badge. Verify that the SVG contains the percentage and expected
   colour. If a summary is missing or a publisher fails, the last displayed
   value can be stale.
