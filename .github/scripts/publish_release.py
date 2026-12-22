"""Upload a verified 16-asset release to a draft, then publish exactly that draft."""

import hashlib
import json
import os
import pathlib
import subprocess
import urllib.parse


def gh(*args):
    return subprocess.check_output(["gh", *args], text=True)


def expected_assets(directory, version):
    names = {"SHA256SUMS", "SHA256SUMS.sig", "publisher-cert.pem", "publisher-key.pem"}
    for target in ("linux-x64", "linux-arm64", "windows-x64", "windows-arm64"):
        name = f"numera-hook-maker-{version}-{target}.zip"
        names.update((name, f"{name}.sha256", f"{name}.sig"))
    if {path.name for path in directory.iterdir()} != names:
        raise ValueError("Release directory must contain exactly the expected 16 files")
    result = {}
    for name in sorted(names):
        with (directory / name).open("rb") as stream:
            result[name] = "sha256:" + hashlib.file_digest(stream, "sha256").hexdigest()
    return result


def verify_tag(repo, tag, revision):
    encoded_tag = urllib.parse.quote(tag, safe="")
    obj = json.loads(gh("api", f"repos/{repo}/git/ref/tags/{encoded_tag}"))["object"]
    for _depth in range(8):
        if obj["type"] == "commit" and obj["sha"] == revision:
            return
        if obj["type"] != "tag":
            break
        obj = json.loads(gh("api", f"repos/{repo}/git/tags/{obj['sha']}"))["object"]
    raise ValueError("Remote release tag does not identify the tested source SHA")


def get_release(repo, tag):
    pages = json.loads(
        gh("api", "--paginate", "--slurp", f"repos/{repo}/releases?per_page=100")
    )
    matches = [
        release for page in pages for release in page if release["tag_name"] == tag
    ]
    if len(matches) > 1:
        raise ValueError("Ambiguous release tag")
    return matches[0] if matches else None


def check_remote_inventory(repo, release, expected):
    release_id = release["id"]
    pages = json.loads(
        gh(
            "api",
            "--paginate",
            "--slurp",
            f"repos/{repo}/releases/{release_id}/assets?per_page=100",
        )
    )
    remote = {}
    for page in pages:
        for asset in page:
            name = asset["name"]
            if (
                name in remote
                or name not in expected
                or expected[name] != asset.get("digest")
                or asset["state"] != "uploaded"
            ):
                raise ValueError(f"Conflicting or unverified remote asset: {name}")
            remote[name] = asset["digest"]
    return set(expected) - remote.keys()


def publish(repo, tag, revision, directory, expected):
    verify_tag(repo, tag, revision)
    release = get_release(repo, tag)
    if release is None:
        gh(
            "release",
            "create",
            tag,
            "--repo",
            repo,
            "--verify-tag",
            "--generate-notes",
            "--draft",
        )
        release = get_release(repo, tag)
        if release is None or not release["draft"]:
            raise ValueError("Expected a new draft release")
    missing = check_remote_inventory(repo, release, expected)
    if not release["draft"]:
        if missing:
            raise ValueError(
                "Published release is incomplete; leave its assets untouched"
            )
        print("Published release already has the complete verified asset set")
        return
    if missing:
        gh(
            "release",
            "upload",
            tag,
            *(str(directory / name) for name in sorted(missing)),
            "--repo",
            repo,
        )
    current = get_release(repo, tag)
    if current is None or current["id"] != release["id"] or not current["draft"]:
        raise ValueError("Release identity changed while uploading")
    if check_remote_inventory(repo, current, expected):
        raise ValueError("Draft asset upload is incomplete; release remains a draft")
    verify_tag(repo, tag, revision)
    gh(
        "api",
        "--method",
        "PATCH",
        f"repos/{repo}/releases/{release['id']}",
        "-F",
        "draft=false",
    )


def main():
    directory = pathlib.Path("dist")
    tag = os.environ["GITHUB_REF_NAME"]
    publish(
        os.environ["GITHUB_REPOSITORY"],
        tag,
        os.environ["GITHUB_SHA"],
        directory,
        expected_assets(directory, tag.removeprefix("v")),
    )


if __name__ == "__main__":
    main()
