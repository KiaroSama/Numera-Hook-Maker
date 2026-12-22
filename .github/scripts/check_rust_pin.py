"""Check the single Rust toolchain and workspace MSRV before installing it."""

import pathlib
import tomllib


def main():
    with pathlib.Path("rust-toolchain.toml").open("rb") as stream:
        channel = tomllib.load(stream)["toolchain"]["channel"]
    with pathlib.Path("Cargo.toml").open("rb") as stream:
        version = tomllib.load(stream)["workspace"]["package"]["rust-version"]
    if channel != version:
        raise SystemExit(
            f"Rust toolchain {channel} differs from workspace rust-version {version}"
        )
    print(channel)


if __name__ == "__main__":
    main()
