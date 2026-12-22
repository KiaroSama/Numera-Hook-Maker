"""Bind package metadata to the checked-out source before starting any matrix job."""

import os
import pathlib
import re
import subprocess
import tomllib


def version_for_ref(manifest, ref):
    version = manifest["workspace"]["package"]["version"]
    if not re.fullmatch(
        r"\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?", version
    ):
        raise ValueError(f"Invalid workspace release version: {version}")
    if ref.startswith("refs/tags/v") and ref != f"refs/tags/v{version}":
        raise ValueError(f"Tag {ref} does not match workspace version {version}")
    return version


def main():
    revision = subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    if revision != os.environ["NUMERA_SOURCE_REVISION"]:
        raise SystemExit("Release preflight checked out the wrong source revision")
    with pathlib.Path("Cargo.toml").open("rb") as stream:
        version = version_for_ref(tomllib.load(stream), os.environ["GITHUB_REF"])
    with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as stream:
        print(f"version={version}", file=stream)


if __name__ == "__main__":
    main()
