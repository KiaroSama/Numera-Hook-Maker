"""Check an LLVM workspace export without rounding at the target boundary."""

import json
import os
import pathlib
import sys


def main():
    base_dir = pathlib.Path.cwd().resolve()
    target_path = (base_dir / sys.argv[1]).resolve()
    if not target_path.is_relative_to(base_dir):
        raise SystemExit("Coverage report path must stay inside the workspace")
    report = json.loads(target_path.read_text(encoding="utf-8"))
    mappings = report["data"]
    if len(mappings) != 1:
        raise SystemExit("Expected one aggregate workspace coverage mapping")
    lines = mappings[0]["totals"]["lines"]
    covered = lines["covered"]
    total = lines["count"]
    if (
        type(covered) is not int
        or type(total) is not int
        or not 0 <= covered <= total
        or total == 0
    ):
        raise SystemExit("Invalid or empty line coverage data")
    floor_bps = int(os.environ.get("COVERAGE_FLOOR_BPS", "0"))
    if not 0 <= floor_bps <= 10000:
        raise SystemExit("Coverage floor must be within 0..10000 basis points")
    above_target = 10 * covered > 9 * total
    percent = round(100 * covered / total, 4)
    if summary_path := os.environ.get("COVERAGE_SUMMARY_PATH"):
        pathlib.Path(summary_path).write_text(
            json.dumps(
                {
                    "covered": covered,
                    "total": total,
                    "percent": percent,
                    "revision": os.environ.get("NUMERA_SOURCE_REVISION", ""),
                },
                separators=(",", ":"),
            )
            + "\n",
            encoding="utf-8",
        )
    lines = [
        f"Rust line coverage: {covered:,}/{total:,} ({percent:.4f}%)",
        f"Strictly above 90% target: {'MET' if above_target else 'NOT MET'}",
        f"Measured floor: {floor_bps / 100:.2f}%"
        if floor_bps
        else "Measured floor: not yet set",
    ]
    text = "\n".join(lines)
    print(text)
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a", encoding="utf-8") as out:
            print(text, file=out)
    if 10000 * covered < floor_bps * total:
        raise SystemExit("Workspace line coverage fell below the measured floor")
    if os.environ.get("REQUIRE_COVERAGE_TARGET") == "true" and not above_target:
        raise SystemExit("Workspace line coverage must exceed 90%")


if __name__ == "__main__":
    main()
