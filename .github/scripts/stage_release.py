"""Build the portable ZIP from the same explicit inventory before and after signing."""

import pathlib
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import zipfile


PAYLOAD = (
    "run.ps1",
    "run.sh",
    "sync-hooks.example.json",
    "LICENSE",
    "README.md",
    "README-FA.md",
    "CHANGELOG.md",
    "assets/logo.png",
    "docs/signing/publisher.json",
    "docs/HOOKS.md",
    "docs/HOOKS-FA.md",
    "docs/OPERATIONS.md",
    "docs/OPERATIONS-FA.md",
    "docs/TEST-HOOK-RECOVERY.md",
    "docs/TASK-CONTINUATION-CONTRACT.md",
    "docs/ci-input-evidence.md",
    "docs/STORAGE-TRANSACTIONS.md",
    "docs/research-operation-reminders.md",
    "docs/adr/0001-supersede-by-project-not-tree-state.md",
)


def rewrite_links(text, member, revision):
    def resolve(match):
        target = match.group(1)
        path, separator, fragment = target.partition("#")
        if not path or ":" in path:
            return match.group(0)
        local = (pathlib.Path(member).parent / path).resolve()
        rel = local.relative_to(pathlib.Path.cwd().resolve()).as_posix()
        if rel in PAYLOAD:
            return match.group(0)
        if not local.exists():
            raise ValueError(f"Missing documentation link target {rel} in {member}")
        return f"](https://github.com/KiaroSama/Numera-Hook-Maker/blob/{revision}/{rel}{separator}{fragment})"

    return re.sub(r"\]\(([^()\s]+)\)", resolve, text)


def archive_members(executable):
    return set(PAYLOAD) | {f"bin/{executable.name}"}


def workspace_path(path):
    base_dir = pathlib.Path.cwd().resolve()
    resolved = (base_dir / path).resolve()
    if not resolved.is_relative_to(base_dir):
        raise ValueError("Package paths must stay inside the workspace")
    return resolved


def verify_members(package, executable):
    entries = package.infolist()
    names = [entry.filename for entry in entries]
    if len(names) != len(set(names)) or set(names) != archive_members(executable):
        raise ValueError(f"Unexpected ZIP members in {package.filename}")
    for entry in entries:
        kind = stat.S_IFMT(entry.external_attr >> 16)
        if entry.is_dir() or kind not in (0, stat.S_IFREG):
            raise ValueError(f"ZIP member is not a regular file: {entry.filename}")


def stage(executable, archive, revision):
    executable = workspace_path(executable)
    archive = workspace_path(archive)
    with zipfile.ZipFile(archive, "w", compression=zipfile.ZIP_DEFLATED) as output:
        for member in PAYLOAD:
            path = workspace_path(member)
            if path != pathlib.Path.cwd().resolve() / member or not path.is_file():
                raise ValueError(
                    f"Package payload is not a regular workspace file: {member}"
                )
            if path.suffix == ".md":
                output.writestr(
                    member,
                    rewrite_links(path.read_text(encoding="utf-8"), member, revision),
                )
            else:
                output.write(path, member)
        output.write(executable, f"bin/{executable.name}")


def compare_payloads(archive, unsigned, executable):
    archive = workspace_path(archive)
    unsigned = workspace_path(unsigned)
    with (
        zipfile.ZipFile(archive) as signed_zip,
        zipfile.ZipFile(unsigned) as unsigned_zip,
    ):
        for package in (signed_zip, unsigned_zip):
            verify_members(package, executable)
        for member in PAYLOAD:
            if signed_zip.read(member) != unsigned_zip.read(member):
                raise ValueError(f"Signed and unsigned payload differ at {member}")


def smoke(archive, executable, version):
    archive = workspace_path(archive)
    with tempfile.TemporaryDirectory(prefix="package smoke ", dir=".") as name:
        root = pathlib.Path(name).resolve()
        with zipfile.ZipFile(archive) as package:
            verify_members(package, executable)
            if executable.suffix == ".exe":
                for member in archive_members(executable):
                    destination = (root / member).resolve()
                    if not destination.is_relative_to(root):
                        raise ValueError("ZIP member escapes the extraction directory")
                    destination.parent.mkdir(parents=True, exist_ok=True)
                    with (
                        package.open(member) as source,
                        destination.open("xb") as target,
                    ):
                        shutil.copyfileobj(source, target)
        if executable.suffix == ".exe":
            launcher = ["pwsh", "-NoProfile", "-File", str(root / "run.ps1")]
        else:
            subprocess.run(
                ["unzip", "-q", str(archive.resolve()), "-d", str(root)], check=True
            )
            for path in (root / "run.sh", root / "bin" / executable.name):
                if not path.stat().st_mode & 0o111:
                    raise ValueError(f"Non-executable Linux archive member {path.name}")
            launcher = [str(root / "run.sh")]
        observed = subprocess.check_output(
            launcher + ["--version"], cwd=root, text=True
        ).strip()
        if f"Numera Hook Maker {version}" not in observed:
            raise ValueError(f"Unexpected archive executable version: {observed}")
        subprocess.run(
            launcher + ["validate-config", "--config-path", "sync-hooks.example.json"],
            cwd=root,
            check=True,
        )


def main():
    source, version, platform, revision, *unsigned = sys.argv[1:]
    if platform not in ("linux-x64", "linux-arm64", "windows-x64", "windows-arm64"):
        raise ValueError("Unknown release platform")
    if not re.fullmatch(
        r"\d+\.\d+\.\d+(?:-[A-Za-z0-9.-]+)?(?:\+[A-Za-z0-9.-]+)?", version
    ):
        raise ValueError("Invalid release version")
    executable = workspace_path(source)
    expected = (
        "Numera Hook Maker.exe"
        if platform.startswith("windows-")
        else "Numera Hook Maker"
    )
    if executable != workspace_path(pathlib.Path("stage/bin") / expected):
        raise ValueError("Expected the canonical staged executable")
    archive = workspace_path(
        pathlib.Path("dist") / f"numera-hook-maker-{version}-{platform}.zip"
    )
    archive.parent.mkdir(exist_ok=True)
    # ZIP stores executable bits from the source filesystem on Linux.
    if platform.startswith("linux-"):
        executable.chmod(0o755)
        pathlib.Path("run.sh").chmod(0o755)
    stage(executable, archive, revision)
    if unsigned:
        reference = workspace_path(unsigned[0])
        if reference != workspace_path(pathlib.Path("unsigned") / archive.name):
            raise ValueError("Expected the matching unsigned package")
        compare_payloads(archive, reference, executable)
    smoke(archive, executable, version)


if __name__ == "__main__":
    main()
