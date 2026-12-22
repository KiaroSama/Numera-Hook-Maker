"""Compare the retired clock with the shipping formatter on native CI runners."""

import shutil
import subprocess
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
OLD_CHECKSUM = "5431821880927e54cba8ee9780c01a498b96e7ae3e8fc9916bdd85c073c1e8cb"
MANIFEST = """
[workspace]
[package]
name = "clock-comparison"
version = "0.0.0"
edition = "2024"
publish = false

[profile.dev]
opt-level = 2
debug = 0

[dependencies]
chrono = { version = "=0.4.46", default-features = false, features = ["std"] }
jiff = { version = "=1.1.1", default-features = false, features = ["std", "serde"] }
serde = { version = "=1.0.230", features = ["derive"] }
"""
TRIAL = r"""
pub mod clock;
use std::{hint::black_box, time::Instant};

const INPUTS: [&str; 3] = [
    "2024-02-29T00:00:00Z",
    "2024-03-01T01:23:45.123+03:30",
    "1969-12-31T23:59:59.999999999Z",
];

fn legacy(text: &str) -> String {
    chrono::DateTime::parse_from_rfc3339(text)
        .unwrap()
        .with_timezone(&chrono::Utc)
        .to_rfc3339_opts(chrono::SecondsFormat::AutoSi, true)
}

fn current(text: &str) -> String {
    clock::Utc::parse_from_rfc3339(text).unwrap().utc_text()
}

fn measure(format: fn(&str) -> String) -> u128 {
    let start = Instant::now();
    for _ in 0..3000 {
        for text in INPUTS {
            black_box(format(black_box(text)));
        }
    }
    start.elapsed().as_micros()
}

fn main() {
    for text in INPUTS {
        assert_eq!(legacy(text), current(text));
    }
    let mut samples = [vec![], vec![]];
    for i in 0..10 {
        for j in [i % 2, 1 - i % 2] {
            let elapsed = measure(if j == 0 { legacy } else { current });
            if i > 0 {
                samples[j].push(elapsed);
            }
        }
    }
    for (name, mut values) in ["chrono", "Jiff"].into_iter().zip(samples) {
        println!("{name} samples (microseconds per 9000 operations): {values:?}");
        values.sort_unstable();
        println!("{name} median={} max={}", values[4], values[8]);
    }
}
"""


def main() -> None:
    # The comparison lives outside the workspace graph and never enters a release.
    with tempfile.TemporaryDirectory(dir=ROOT) as tmp:
        work = Path(tmp)
        (work / "src").mkdir()
        (work / "Cargo.toml").write_text(MANIFEST, encoding="utf-8")
        (work / "src/main.rs").write_text(TRIAL, encoding="utf-8")
        shutil.copyfile(ROOT / "crates/nhm-core/src/clock.rs", work / "src/clock.rs")
        shutil.copyfile(ROOT / "Cargo.lock", work / "Cargo.lock")
        subprocess.run(
            ["cargo", "metadata", "--format-version", "1"],
            cwd=work,
            check=True,
            stdout=subprocess.DEVNULL,
        )
        lock = tomllib.loads((work / "Cargo.lock").read_text(encoding="utf-8"))
        old = [p["checksum"] for p in lock["package"] if p["name"] == "chrono"]
        if old != [OLD_CHECKSUM]:
            raise ValueError("Historical clock dependency differs from the 2.3.0 lock")
        subprocess.run(["cargo", "run", "--locked", "--quiet"], check=True, cwd=work)


if __name__ == "__main__":
    main()
