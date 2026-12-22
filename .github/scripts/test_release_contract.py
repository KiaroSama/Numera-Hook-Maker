"""Inert fixtures for coverage, archive layout, release preflight and draft promotion."""

import hashlib
import json
import os
import pathlib
import shutil
import subprocess
import sys
import tempfile
import tomllib
import unittest
from fractions import Fraction
from unittest.mock import patch
from zipfile import ZipFile, ZipInfo

import coverage_pair
import publish_release
import release_preflight
import stage_release


ROOT = pathlib.Path.cwd()
SCRIPTS = ROOT / ".github/scripts"


class CoverageTests(unittest.TestCase):
    def test_report_boundaries(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            root = pathlib.Path(directory)
            work = root / "work"
            work.mkdir()
            report = work / "report.json"
            summary = work / "summary.json"
            env = os.environ | {
                "COVERAGE_FLOOR_BPS": "9001",
                "REQUIRE_COVERAGE_TARGET": "true",
                "COVERAGE_SUMMARY_PATH": str(summary),
                "NUMERA_SOURCE_REVISION": "a" * 40,
            }
            env.pop("GITHUB_STEP_SUMMARY", None)
            for covered, total, mappings, ok, written in (
                (9000, 10000, 1, False, True),
                (9001, 10000, 1, True, True),
                (0, 0, 1, False, False),
                (True, 1, 1, False, False),
                (100, True, 1, False, False),
                (9001, 10000, 2, False, False),
            ):
                with self.subTest(covered=covered, total=total, mappings=mappings):
                    summary.unlink(missing_ok=True)
                    node = {"totals": {"lines": {"covered": covered, "count": total}}}
                    report.write_text(
                        json.dumps({"data": [node] * mappings}), encoding="utf-8"
                    )
                    result = subprocess.run(
                        [
                            sys.executable,
                            "-I",
                            str(SCRIPTS / "check_line_coverage.py"),
                            "report.json",
                        ],
                        cwd=work,
                        env=env,
                        capture_output=True,
                    )
                    self.assertEqual(result.returncode == 0, ok, result.stderr)
                    self.assertEqual(summary.exists(), written)
                    if written:
                        with patch.dict(os.environ, {"RUNNER_TEMP": str(work)}):
                            self.assertEqual(
                                coverage_pair.load_summary(summary, "a" * 40),
                                Fraction(covered, total),
                            )
            report.rename(root / "outside.json")
            for name in ("../outside.json", "missing.json"):
                result = subprocess.run(
                    [
                        sys.executable,
                        "-I",
                        str(SCRIPTS / "check_line_coverage.py"),
                        name,
                    ],
                    cwd=work,
                    env=env,
                    capture_output=True,
                )
                self.assertNotEqual(result.returncode, 0)
            with (
                patch.dict(os.environ, {"RUNNER_TEMP": str(work)}),
                self.assertRaises(ValueError),
            ):
                coverage_pair.load_summary(root / "outside.json", "a" * 40)

    def test_release_pair_rejects_missing_below_floor_and_wrong_revision(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            root = pathlib.Path(directory)
            paths = [
                root / name / "coverage-summary.json"
                for name in ("cov-linux", "cov-windows")
            ]
            for path in paths:
                path.parent.mkdir()
                path.write_text(
                    json.dumps({"covered": 9001, "total": 10000, "revision": "right"}),
                    encoding="utf-8",
                )
            gate = [
                sys.executable,
                "-I",
                str(SCRIPTS / "coverage_pair.py"),
                "gate",
                "right",
            ]
            env = os.environ | {"RUNNER_TEMP": str(root)}
            self.assertEqual(
                subprocess.run(gate, cwd=root, env=env, capture_output=True).returncode,
                0,
            )
            for row in (
                {"covered": 9000, "total": 10000, "revision": "right"},
                {"covered": 9001, "total": 10000, "revision": "wrong"},
            ):
                paths[1].write_text(json.dumps(row), encoding="utf-8")
                self.assertNotEqual(
                    subprocess.run(
                        gate, cwd=root, env=env, capture_output=True
                    ).returncode,
                    0,
                )
            paths[1].unlink()
            self.assertNotEqual(
                subprocess.run(gate, cwd=root, env=env, capture_output=True).returncode,
                0,
            )

    def test_badge_exact_threshold_in_both_orders(self):
        for covered in (84999, 85000, 85001):
            ratio = Fraction(covered, 100000)
            for pair in ((ratio, Fraction(1)), (Fraction(1), ratio)):
                payload = coverage_pair.badge_payload(min(pair))
                self.assertEqual(
                    payload["color"], "16a34a" if covered > 85000 else "dc2626"
                )
                self.assertEqual(
                    Fraction(payload["message"].rstrip("%")) > 85, covered > 85000
                )


class PreflightTests(unittest.TestCase):
    def test_workspace_version_and_ref(self):
        manifest = {"version": "1.0.0", "workspace": {"package": {"version": "2.4.0"}}}
        for ref in ("refs/tags/v2.4.0", "refs/heads/main", "refs/pull/10/merge"):
            self.assertEqual(release_preflight.version_for_ref(manifest, ref), "2.4.0")
        with self.assertRaises(ValueError):
            release_preflight.version_for_ref(manifest, "refs/tags/v2.3.0")

    def test_exact_source_and_version_output(self):
        with (ROOT / "Cargo.toml").open("rb") as stream:
            version = tomllib.load(stream)["workspace"]["package"]["version"]
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            output = pathlib.Path(directory) / "github-output"
            env = {
                "NUMERA_SOURCE_REVISION": "a" * 40,
                "GITHUB_REF": f"refs/tags/v{version}",
                "GITHUB_OUTPUT": str(output),
            }
            with (
                patch.dict(os.environ, env),
                patch.object(
                    release_preflight.subprocess,
                    "check_output",
                    return_value="a" * 40 + "\n",
                ),
            ):
                release_preflight.main()
            self.assertEqual(output.read_text(encoding="utf-8"), f"version={version}\n")
            output.unlink()
            with (
                patch.dict(os.environ, env),
                patch.object(
                    release_preflight.subprocess,
                    "check_output",
                    return_value="b" * 40 + "\n",
                ),
                self.assertRaises(SystemExit),
            ):
                release_preflight.main()
            self.assertFalse(output.exists())

    def test_mismatched_toolchain(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            work = pathlib.Path(directory)
            (work / "Cargo.toml").write_text(
                '[workspace.package]\nrust-version = "1.100.1"\n', encoding="utf-8"
            )
            for pin in ("1.100.1", "1.100.0"):
                (work / "rust-toolchain.toml").write_text(
                    f'[toolchain]\nchannel = "{pin}"\n', encoding="utf-8"
                )
                result = subprocess.run(
                    [sys.executable, "-I", str(SCRIPTS / "check_rust_pin.py")],
                    cwd=work,
                    capture_output=True,
                )
                self.assertEqual(result.returncode == 0, pin == "1.100.1")


class ArchiveTests(unittest.TestCase):
    def test_reject_outside_paths_and_unsafe_archive_members(self):
        with self.assertRaises(ValueError):
            stage_release.workspace_path(ROOT.parent / "outside.zip")
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            root = pathlib.Path(directory)
            executable = root / "Numera Hook Maker.exe"
            executable.write_bytes(b"fixture")
            archive = root / "fixture.zip"
            stage_release.stage(executable, archive, "a" * 40)
            with ZipFile(archive, "a") as package:
                package.writestr("../outside.txt", b"bad")
            with self.assertRaises(ValueError):
                stage_release.smoke(archive, executable, "2.4.0")
            with ZipFile(archive, "w") as package:
                for member in stage_release.archive_members(executable):
                    info = ZipInfo(member)
                    if member == "run.sh":
                        info.create_system = 3
                        info.external_attr = 0o120777 << 16
                    package.writestr(info, b"fixture")
            with self.assertRaises(ValueError):
                stage_release.smoke(archive, executable, "2.4.0")

    def test_staged_member_inventory_and_signed_payload(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            root = pathlib.Path(directory)
            for name in ("Numera Hook Maker", "Numera Hook Maker.exe"):
                with self.subTest(name=name):
                    executable = root / name
                    first, second = root / "unsigned.zip", root / "signed.zip"
                    executable.write_bytes(b"unsigned")
                    stage_release.stage(executable, first, "a" * 40)
                    executable.write_bytes(b"signed")
                    stage_release.stage(executable, second, "a" * 40)
                    stage_release.compare_payloads(second, first, executable)
                    with ZipFile(second, "a") as archive:
                        archive.writestr("unknown-file", b"unexpected")
                    with self.assertRaises(ValueError):
                        stage_release.compare_payloads(second, first, executable)

    @unittest.skipIf(
        os.name == "nt", "Linux unzip permission check runs on hosted Linux"
    )
    def test_linux_archive_requires_executable_bits(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            root = pathlib.Path(directory)
            executable = root / "Numera Hook Maker"
            executable.write_text(
                "#!/bin/sh\n[ \"$1\" != --version ] || echo 'Numera Hook Maker 2.4.0'\n",
                encoding="utf-8",
            )
            archive = root / "fixture.zip"
            executable.chmod(0o755)
            stage_release.stage(executable, archive, "a" * 40)
            stage_release.smoke(archive, executable, "2.4.0")
            executable.chmod(0o644)
            stage_release.stage(executable, archive, "a" * 40)
            with self.assertRaises(ValueError):
                stage_release.smoke(archive, executable, "2.4.0")


class PublicationTests(unittest.TestCase):
    def test_checksum_sidecars_always_use_binary_mode(self):
        workflow = (ROOT / ".github/workflows/release.yml").read_text(encoding="utf-8")
        self.assertEqual(
            workflow.count('sha256sum -b "${zip_name}" > "${zip_name}.sha256"'), 2
        )
        self.assertIn('sha256sum -b "$zip_file" | cmp - "${zip_file}.sha256"', workflow)
        tool = shutil.which("sha256sum")
        if tool:
            with tempfile.TemporaryDirectory(dir=ROOT) as folder:
                archive = pathlib.Path(folder) / "fixture.zip"
                archive.write_bytes(b"archive\r\n")
                digest = hashlib.sha256(archive.read_bytes()).hexdigest()
                actual = subprocess.check_output([tool, "-b", archive.name], cwd=folder)
                self.assertEqual(actual, f"{digest} *fixture.zip\n".encode())
                self.assertNotEqual(actual, f"{digest}  fixture.zip\n".encode())

    def test_badge_update_uses_fixed_gist_and_validated_platform_pair(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as folder:
            base = pathlib.Path(folder)
            for platform, covered in (("linux", 9245), ("windows", 9176)):
                target = base / f"cov-{platform}" / "coverage-summary.json"
                target.parent.mkdir()
                target.write_text(
                    json.dumps(
                        {"revision": "exact", "covered": covered, "total": 10000}
                    ),
                    encoding="utf-8",
                )
            with (
                patch.object(pathlib.Path, "cwd", return_value=base),
                patch.object(sys, "argv", ["coverage_pair.py", "badge", "exact"]),
                patch.dict(
                    os.environ, {"RUNNER_TEMP": str(base), "GIST_TOKEN": "fixture-only"}
                ),
                patch.object(subprocess, "run") as run,
            ):
                coverage_pair.main()
                args = run.call_args.args[0]
                self.assertIn("gists/bb7ed37c2b10e456d74adf58f6bc934a", args)
                self.assertNotIn("fixture-only", args)
                body = json.loads(run.call_args.kwargs["input"])
                self.assertEqual(
                    json.loads(body["files"]["coverage.json"]["content"])["message"],
                    "91.76%",
                )
                with (
                    patch.object(sys, "argv", ["coverage_pair.py", "badge", "wrong"]),
                    self.assertRaises(ValueError),
                ):
                    coverage_pair.main()
                run.assert_called_once()

    @unittest.skipUnless(
        shutil.which("openssl"), "OpenSSL is required for signature verification"
    )
    def test_detached_archive_signature_accepts_only_selected_bytes_and_key(self):
        with tempfile.TemporaryDirectory(dir=ROOT) as directory:
            work = pathlib.Path(directory)
            archive = work / "sample archive.zip"
            archive.write_bytes(b"synthetic release archive")
            for name in ("publisher", "wrong"):
                subprocess.run(
                    [
                        "openssl",
                        "genpkey",
                        "-algorithm",
                        "RSA",
                        "-pkeyopt",
                        "rsa_keygen_bits:2048",
                        "-out",
                        f"{name}-fixture-private.pem",
                    ],
                    cwd=work,
                    check=True,
                    capture_output=True,
                )
                subprocess.run(
                    [
                        "openssl",
                        "pkey",
                        "-in",
                        f"{name}-fixture-private.pem",
                        "-pubout",
                        "-out",
                        f"{name}-key.pem",
                    ],
                    cwd=work,
                    check=True,
                    capture_output=True,
                )
            subprocess.run(
                [
                    "openssl",
                    "dgst",
                    "-sha256",
                    "-sign",
                    "publisher-fixture-private.pem",
                    "-out",
                    "sample.sig",
                    archive.name,
                ],
                cwd=work,
                check=True,
                capture_output=True,
            )
            for key in ("publisher", "wrong"):
                command = [
                    "openssl",
                    "dgst",
                    "-sha256",
                    "-verify",
                    f"{key}-key.pem",
                    "-signature",
                    "sample.sig",
                    archive.name,
                ]
                result = subprocess.run(command, cwd=work, capture_output=True)
                self.assertEqual(result.returncode == 0, key == "publisher")
            archive.write_bytes(b"modified archive")
            command[4] = "publisher-key.pem"
            self.assertNotEqual(
                subprocess.run(command, cwd=work, capture_output=True).returncode, 0
            )

    def test_draft_interruption_rerun_and_published_immutability(self):
        expected = {f"asset-{number}": f"sha256:{number}" for number in range(16)}
        draft = {"id": 1, "draft": True, "tag_name": "v2.4.0", "assets": []}
        public = draft | {"draft": False}
        for (
            existing,
            created_count,
            after_upload,
            missing,
            upload_count,
            promote_count,
            fails,
        ) in (
            (None, 1, draft, [set()], 1, 1, False),
            (draft, 0, draft, [{"asset-15"}, {"asset-15"}], 1, 0, True),
            (draft, 0, draft, [{"asset-15"}, set()], 1, 1, False),
            (public, 0, None, [set()], 0, 0, False),
            (public, 0, None, [{"asset-15"}], 0, 0, True),
        ):
            with (
                patch.object(publish_release, "verify_tag"),
                patch.object(publish_release, "get_release", return_value=existing),
                patch.object(
                    publish_release, "create_draft_release", return_value=draft
                ) as create_draft,
                patch.object(
                    publish_release, "get_release_by_id", return_value=after_upload
                ),
                patch.object(
                    publish_release, "check_remote_inventory", side_effect=missing
                ),
                patch.object(publish_release, "gh") as gh,
            ):
                args = ("owner/repo", "v2.4.0", "a" * 40, ROOT / "dist", expected)
                if fails:
                    with self.assertRaises(ValueError):
                        publish_release.publish(*args)
                else:
                    publish_release.publish(*args)
                self.assertEqual(create_draft.call_count, created_count)
                calls = [call.args for call in gh.call_args_list]
                self.assertEqual(
                    sum(call[:2] == ("release", "upload") for call in calls),
                    upload_count,
                )
                self.assertEqual(
                    sum(call[:3] == ("api", "--method", "PATCH") for call in calls),
                    promote_count,
                )
                self.assertTrue(all("--clobber" not in call for call in calls))

    def test_create_draft_release_via_rest_api(self):
        draft = {"id": 42, "tag_name": "v2.4.0", "draft": True, "assets": []}
        with patch.object(publish_release, "gh", return_value=json.dumps(draft)) as gh:
            result = publish_release.create_draft_release("owner/repo", "v2.4.0")
        self.assertEqual(result, draft)
        gh.assert_called_once_with(
            "api",
            "--method",
            "POST",
            "repos/owner/repo/releases",
            "-f",
            "tag_name=v2.4.0",
            "-f",
            "name=v2.4.0",
            "-F",
            "draft=true",
            "-F",
            "prerelease=false",
            "-F",
            "generate_release_notes=true",
        )
        for bad in (
            {"id": 42, "tag_name": "v2.4.0", "draft": False},
            {"id": 42, "tag_name": "v2.3.9", "draft": True},
            {"tag_name": "v2.4.0", "draft": True},
        ):
            with patch.object(publish_release, "gh", return_value=json.dumps(bad)):
                with self.assertRaises(ValueError):
                    publish_release.create_draft_release("owner/repo", "v2.4.0")

    def test_upload_missing_assets_retries_transient_not_found(self):
        draft = {"id": 42, "tag_name": "v2.4.0", "draft": True}
        expected = {"asset-0": "sha256:0", "asset-1": "sha256:1"}
        not_found = subprocess.CalledProcessError(
            1, ["gh", "release", "upload"], stderr="release not found"
        )
        with (
            patch.object(publish_release, "gh", side_effect=[not_found, ""]) as gh,
            patch.object(publish_release, "get_release_by_id", return_value=draft),
            patch.object(
                publish_release, "check_remote_inventory", return_value={"asset-1"}
            ),
            patch.object(publish_release.time, "sleep") as sleep,
        ):
            publish_release.upload_missing_assets(
                "owner/repo",
                "v2.4.0",
                draft,
                ROOT / "dist",
                expected,
                set(expected),
            )
        sleep.assert_called_once_with(1)
        self.assertEqual(gh.call_count, 2)
        retry_call = gh.call_args_list[1].args
        self.assertEqual(retry_call[:2], ("release", "upload"))
        self.assertNotIn("--clobber", retry_call)
        self.assertTrue(any("asset-1" in part for part in retry_call))
        self.assertFalse(any("asset-0" in part for part in retry_call))

    def test_upload_missing_assets_does_not_retry_non_404(self):
        draft = {"id": 42, "tag_name": "v2.4.0", "draft": True}
        forbidden = subprocess.CalledProcessError(
            1, ["gh", "release", "upload"], stderr="HTTP 403: Forbidden"
        )
        with (
            patch.object(publish_release, "gh", side_effect=forbidden),
            patch.object(publish_release.time, "sleep") as sleep,
        ):
            with self.assertRaises(subprocess.CalledProcessError):
                publish_release.upload_missing_assets(
                    "owner/repo",
                    "v2.4.0",
                    draft,
                    ROOT / "dist",
                    {"asset-0": "sha256:0"},
                    {"asset-0"},
                )
        sleep.assert_not_called()

    def test_publish_rejects_identity_change_after_upload(self):
        expected = {f"asset-{number}": f"sha256:{number}" for number in range(16)}
        draft = {"id": 1, "draft": True, "tag_name": "v2.4.0", "assets": []}
        changed = {"id": 2, "draft": True, "tag_name": "v2.4.0", "assets": []}
        with (
            patch.object(publish_release, "verify_tag"),
            patch.object(publish_release, "get_release", return_value=draft),
            patch.object(publish_release, "get_release_by_id", return_value=changed),
            patch.object(
                publish_release, "check_remote_inventory", return_value={"asset-15"}
            ),
            patch.object(publish_release, "gh") as gh,
        ):
            with self.assertRaises(ValueError):
                publish_release.publish(
                    "owner/repo", "v2.4.0", "a" * 40, ROOT / "dist", expected
                )
        calls = [call.args for call in gh.call_args_list]
        self.assertEqual(
            sum(call[:3] == ("api", "--method", "PATCH") for call in calls), 0
        )

    def test_conflicting_remote_assets(self):
        release = {"id": 1}
        expected = {"archive": "sha256:right"}
        for rows in (
            [{"name": "archive", "digest": "sha256:wrong", "state": "uploaded"}],
            [{"name": "unknown", "digest": None, "state": "uploaded"}],
        ):
            with patch.object(publish_release, "gh", return_value=json.dumps([rows])):
                with self.assertRaises(ValueError):
                    publish_release.check_remote_inventory(
                        "owner/repo", release, expected
                    )


if __name__ == "__main__":
    unittest.main()
