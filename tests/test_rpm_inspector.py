# Copyright (c) 2026 Nikolay Larin
# SPDX-License-Identifier: MIT

"""Portable tests for RPM conversion, safe extraction, and shared operations."""

import contextlib
import hashlib
import io
import json
import struct
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from typing import BinaryIO
from unittest.mock import patch

from whatyouship.cache import clear_cache, inspect_cache
from whatyouship.cli import main
from whatyouship.exceptions import ArtifactExtractionError
from whatyouship.inspectors.rpm import RpmInspector
from whatyouship.operations import compare, inspect, lint
from whatyouship.paths import cache_root_directory, cache_scope


def _tar_payload(*, unsafe: bool = False, mode: int = 0o4755) -> bytes:
    """Build a converted payload containing ELF, links, and original file modes.

    :param unsafe: Whether to include a path escaping the extraction root.
    :param mode: Original permissions for the executable.
    :returns: Uncompressed TAR bytes representing rpm2archive output.
    """
    elf = b"\x7fELF" + bytes((2, 1, 1)) + bytes(9) + struct.pack(
        "<HHIQQQIHHHHHH", 2, 62, 1, 0, 0, 0, 0, 64, 56, 0, 64, 0, 0,
    )
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w") as archive:
        for name, payload in (("./usr/bin/program", elf), ("usr/lib/build.obj", b"object")):
            member = tarfile.TarInfo(name)
            member.size = len(payload)
            member.mode = mode
            archive.addfile(member, io.BytesIO(payload))
        for name, target, kind in (
            ("usr/bin/alias", "usr/bin/program", tarfile.LNKTYPE),
            ("usr/bin/link", "program", tarfile.SYMTYPE),
            ("usr/bin/external", "/opt/program", tarfile.SYMTYPE),
        ):
            member = tarfile.TarInfo(name)
            member.type = kind
            member.linkname = target
            archive.addfile(member)
        if unsafe:
            member = tarfile.TarInfo("../escape")
            archive.addfile(member)
    return output.getvalue()


class RpmInspectorTests(unittest.TestCase):
    """Exercise RPM adapters without requiring native tools or package installation."""

    def setUp(self) -> None:
        """Create an isolated package source and mock only external conversion."""
        temporary = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(temporary)
        self.source = self.root / "release.RPM"
        self.source.write_bytes(b"\xed\xab\xee\xdbtest-package")
        self.payload = _tar_payload()
        self.enterContext(cache_scope(persistent=False))
        self.which = self.enterContext(patch(
            "whatyouship.inspectors.rpm_cache.shutil.which", return_value="rpm2archive",
        ))
        self.run = self.enterContext(patch(
            "whatyouship.inspectors.rpm_cache.subprocess.run", side_effect=self._convert,
        ))

    def _convert(
        self, args: list[str], *, stdin: BinaryIO, stdout: BinaryIO,
        stderr: int, cwd: str, check: bool,
    ) -> subprocess.CompletedProcess[bytes]:
        """Emulate conversion while checking the actual subprocess interface.

        :param args: Tool executable and arguments.
        :param stdin: Open RPM source stream.
        :param stdout: Open temporary TAR destination.
        :param stderr: Diagnostic capture setting.
        :param cwd: Isolated conversion working directory.
        :param check: Whether subprocess raises on nonzero status.
        :returns: Successful conversion status.
        """
        self.assertEqual(args, ["rpm2archive", "-n", "-"])
        self.assertEqual(stdin.read(), self.source.read_bytes())
        self.assertEqual(stderr, subprocess.PIPE)
        self.assertTrue(Path(cwd).is_dir())
        self.assertFalse(check)
        stdout.write(self.payload)
        return subprocess.CompletedProcess(args, 0, stderr=b"")

    def test_contents_modes_links_and_elf(self) -> None:
        """Route RPM to shared analysis and preserve installation-relative metadata."""
        artifact = inspect(self.source).artifact
        self.assertEqual(artifact.source_path, self.source)
        files = {file.relative_path.as_posix(): file for file in artifact.files}
        self.assertEqual(set(files), {"usr/bin/program", "usr/bin/alias", "usr/lib/build.obj"})
        program = files["usr/bin/program"]
        self.assertEqual(program.posix_mode, 0o4755)
        self.assertIsNotNone(program.binary)
        assert program.binary is not None
        self.assertEqual(program.binary.format, "ELF")
        self.assertEqual(files["usr/bin/alias"].sha256, program.sha256)
        self.assertEqual(files["usr/bin/alias"].posix_mode, program.posix_mode)
        self.assertEqual([(link.target, link.external) for link in artifact.symbolic_links],
                         [("/opt/program", True), ("program", False)])
        self.assertEqual(artifact.signature.status, "unsupported")
        self.assertIsNone(artifact.license_agreement_present)
        self.assertFalse(any(path.is_symlink() for path in cache_root_directory().rglob("*")))
        self.assertFalse(any(path.name == "payload.tar" for path in cache_root_directory().rglob("*")))

    def test_lint_compare_and_cli_reports(self) -> None:
        """Apply lint and comparison through both the public API and CLI."""
        self.assertTrue(any(finding.rule_id == "build-artifact-extension"
                            for finding in lint(self.source).findings))
        result = compare(self.source, self.source).comparison
        self.assertEqual(len(result.unchanged), 3)
        self.assertEqual(result.semantic_differences, [])
        report_path = self.root / "report.json"
        self.assertEqual(main(["inspect", str(self.source), "-o", str(report_path)]), 0)
        data = json.loads(report_path.read_text(encoding="utf-8"))
        self.assertEqual(data["artifact"]["files"][0]["posix_mode"], 0o4755)

    def test_cache_reuse_recovery_and_format_management(self) -> None:
        """Reuse source-digest entries and rebuild damaged files before clearing RPM only."""
        first = inspect(self.source)
        self.which.return_value = None
        self.assertEqual(inspect(self.source), first)
        self.assertEqual(self.run.call_count, 1)
        self.which.return_value = "rpm2archive"
        digest = hashlib.sha256(self.source.read_bytes()).hexdigest()
        entry = cache_root_directory() / "rpm-rpm2archive" / "v1" / digest
        (entry / "files" / "usr" / "bin" / "program").write_bytes(b"damaged")
        self.assertEqual(inspect(self.source), first)
        self.assertEqual(self.run.call_count, 2)
        self.assertEqual(inspect_cache().formats[0].format_name, "rpm")
        unrelated = cache_root_directory() / "tar" / "v1" / "other"
        unrelated.mkdir(parents=True)
        self.assertEqual(clear_cache(("rpm",)).failures, ())
        self.assertTrue(unrelated.exists())
        self.assertFalse(entry.exists())

    def test_changed_package_uses_new_cache_entry(self) -> None:
        """Detect permission changes when the source RPM digest changes."""
        old = self.root / "old.rpm"
        old.write_bytes(self.source.read_bytes())
        inspect(old)
        self.source.write_bytes(self.source.read_bytes() + b"changed")
        self.payload = _tar_payload(mode=0o755)
        changes = compare(old, self.source).comparison.semantic_differences
        self.assertTrue(any(change.field == "POSIX mode" for change in changes))
        self.assertEqual(self.run.call_count, 2)

    def test_missing_tool_and_failed_conversion(self) -> None:
        """Report actionable tool errors and bounded diagnostics without publishing a cache."""
        self.which.return_value = None
        with self.assertRaisesRegex(ArtifactExtractionError, "rpm2archive.*not found in PATH"):
            inspect(self.source)
        self.run.assert_not_called()
        self.which.return_value = "rpm2archive"
        self.run.side_effect = None
        self.run.return_value = subprocess.CompletedProcess([], 1, stderr=b"bad package\xff\n")
        with self.assertRaisesRegex(ArtifactExtractionError, "exit code 1.*bad package"):
            inspect(self.source)
        self.assertEqual(list((cache_root_directory() / "rpm-rpm2archive" / "v1").iterdir()), [])

    def test_invalid_rpm_and_unsafe_or_corrupt_converted_tar(self) -> None:
        """Reject invalid source headers and unsafe or incomplete extractor output."""
        for payload in (_tar_payload(unsafe=True), b"invalid TAR", b""):
            with self.subTest(payload_size=len(payload)):
                self.payload = payload
                with self.assertRaises(ArtifactExtractionError):
                    inspect(self.source)
                self.assertEqual(list((cache_root_directory() / "rpm-rpm2archive" / "v1").iterdir()), [])
        self.run.reset_mock()
        self.source.write_bytes(b"not an RPM")
        with self.assertRaisesRegex(ArtifactExtractionError, "Invalid RPM file header"):
            inspect(self.source)
        self.run.assert_not_called()

    def test_source_errors_and_cli_failure(self) -> None:
        """Preserve direct inspector path errors and CLI operation-error exit status."""
        with self.assertRaises(FileNotFoundError):
            RpmInspector().inspect(self.root / "missing.rpm")
        with self.assertRaises(IsADirectoryError):
            RpmInspector().inspect(self.root)
        self.which.return_value = None
        with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            with self.assertRaises(SystemExit) as raised:
                main(["inspect", str(self.source)])
        self.assertEqual(raised.exception.code, 2)
