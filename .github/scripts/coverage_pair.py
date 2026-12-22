"""Require both exact-revision coverage summaries and compute the live badge."""

import json
import subprocess
import os
import pathlib
import sys
from fractions import Fraction


def load_summary(path, revision):
    base_dir = pathlib.Path(os.environ.get("RUNNER_TEMP", pathlib.Path.cwd())).resolve()
    candidate = pathlib.Path(path)
    if not candidate.is_absolute() or candidate.is_symlink():
        raise ValueError("Expected an absolute regular coverage summary")
    summary = candidate.resolve()
    if (
        not summary.is_relative_to(base_dir)
        or not summary.is_file()
        or summary.stat().st_size > 65536
    ):
        raise ValueError(
            "Coverage summary path must stay inside the runner evidence directory"
        )
    data = json.loads(summary.read_text(encoding="utf-8"))
    covered, total = data["covered"], data["total"]
    if (
        type(covered) is not int
        or type(total) is not int
        or total <= 0
        or not 0 <= covered <= total
    ):
        raise ValueError(f"Invalid coverage counts in {path}")
    if data["revision"] != revision:
        raise ValueError(f"Coverage revision mismatch in {path}")
    return Fraction(covered, total)


def badge_payload(ratio):
    green = ratio > Fraction(85, 100)
    precision = 2
    shown = f"{float(ratio * 100):.{precision}f}"
    while green and Fraction(shown) <= 85:
        precision += 1
        # Integer rounding avoids float rounding to exactly 85 at high precision.
        scaled = round(ratio * 100 * 10**precision)
        shown = f"{scaled // 10**precision}.{scaled % 10**precision:0{precision}d}"
    return {
        "schemaVersion": 1,
        "label": "coverage",
        "message": shown + "%",
        "color": "16a34a" if green else "dc2626",
    }


def require_floor(ratio):
    if ratio < Fraction(9001, 10000):
        raise ValueError(
            "Both platform coverage summaries must meet 9,001 basis points"
        )


def main():
    mode, revision = sys.argv[1:]
    # Require one independent artifact per OS. Callers cannot reuse a summary for both.
    linux = pathlib.Path.cwd() / "cov-linux" / "coverage-summary.json"
    windows = pathlib.Path.cwd() / "cov-windows" / "coverage-summary.json"
    if linux.samefile(windows):
        raise ValueError("Expected distinct platform evidence")
    chosen = min(load_summary(linux, revision), load_summary(windows, revision))
    if mode == "gate":
        require_floor(chosen)
        print(f"Coverage accepted for {revision}: {float(chosen * 100):.4f}%")
        return
    if mode != "badge":
        raise ValueError(f"Unknown coverage pair mode: {mode}")
    payload = badge_payload(chosen)
    token = os.environ["GIST_TOKEN"].strip()
    if not token:
        raise SystemExit("GIST_TOKEN must be non-empty")
    payload_text = json.dumps(payload, separators=(",", ":")) + "\n"
    body = json.dumps({"files": {"coverage.json": {"content": payload_text}}}).encode(
        "utf-8"
    )
    subprocess.run(
        [
            "gh",
            "api",
            "--hostname",
            "github.com",
            "--method",
            "PATCH",
            "gists/bb7ed37c2b10e456d74adf58f6bc934a",
            "--input",
            "-",
            "--silent",
        ],
        input=body,
        timeout=30,
        check=True,
        env=os.environ | {"GH_TOKEN": token},
    )
    print(f"Updated coverage Gist with payload {json.dumps(payload)}")


if __name__ == "__main__":
    main()
