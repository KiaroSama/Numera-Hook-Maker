"""Upload a verified 16-asset release to a draft, then publish exactly that draft."""

import hashlib
import json
import os
import pathlib
import subprocess
import time
import urllib.parse


def gh(*args):
    result = subprocess.run(
        ["gh", *args],
        check=False,
        text=True,
        capture_output=True,
    )
    if result.returncode != 0:
        raise subprocess.CalledProcessError(
            result.returncode,
            result.args,
            output=result.stdout,
            stderr=result.stderr,
        )
    return result.stdout


def _is_not_found_error(exc):
    detail = f"{exc.stderr or ''}\n{exc.output or ''}".lower()
    return (
        "release not found" in detail or "http 404" in detail or "not found" in detail
    )


def create_draft_release(repo, tag):
    release = json.loads(
        gh(
            "api",
            "--method",
            "POST",
            f"repos/{repo}/releases",
            "-f",
            f"tag_name={tag}",
            "-f",
            f"name={tag}",
            "-F",
            "draft=true",
            "-F",
            "prerelease=false",
            "-F",
            "generate_release_notes=true",
        )
    )
    if (
        not isinstance(release, dict)
        or not isinstance(release.get("id"), int)
        or release.get("tag_name") != tag
        or release.get("draft") is not True
    ):
        raise ValueError("Expected a new draft release")
    return release


def get_release_by_id(repo, release_id, retry_delays=(1, 2, 4)):
    for attempt in range(len(retry_delays) + 1):
        try:
            return json.loads(gh("api", f"repos/{repo}/releases/{release_id}"))
        except subprocess.CalledProcessError as exc:
            if _is_not_found_error(exc) and attempt < len(retry_delays):
                time.sleep(retry_delays[attempt])
                continue
            raise
    raise ValueError("Unable to retrieve release by id")


def upload_missing_assets(
    repo, tag, release, directory, expected, missing, retry_delays=(1, 2, 4, 8)
):
    remaining = set(missing)
    for attempt in range(len(retry_delays) + 1):
        try:
            gh(
                "release",
                "upload",
                tag,
                *(str(directory / name) for name in sorted(remaining)),
                "--repo",
                repo,
            )
            return
        except subprocess.CalledProcessError as exc:
            if _is_not_found_error(exc) and attempt < len(retry_delays):
                time.sleep(retry_delays[attempt])
                current = get_release_by_id(repo, release["id"])
                if (
                    not isinstance(current, dict)
                    or current.get("id") != release["id"]
                    or current.get("tag_name") != tag
                    or current.get("draft") is not True
                ):
                    raise ValueError(
                        "Release identity changed while uploading"
                    ) from exc
                remaining = check_remote_inventory(repo, current, expected)
                if not remaining:
                    return
                continue
            raise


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
    created_now = False
    if release is None:
        release = create_draft_release(repo, tag)
        created_now = True
    if created_now:
        if release.get("assets"):
            raise ValueError("Expected empty asset list on new draft release")
        missing = set(expected)
    else:
        missing = check_remote_inventory(repo, release, expected)
    if not release["draft"]:
        if missing:
            raise ValueError(
                "Published release is incomplete; leave its assets untouched"
            )
        print("Published release already has the complete verified asset set")
        return
    if missing:
        upload_missing_assets(repo, tag, release, directory, expected, missing)
    current = get_release_by_id(repo, release["id"])
    if (
        not isinstance(current, dict)
        or current.get("id") != release["id"]
        or current.get("tag_name") != tag
        or not current.get("draft")
    ):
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
