# Copyright (c) 2026 Nikolay Larin
# SPDX-License-Identifier: MIT

"""Verify portable RPM CPIO handling and optional native 7-Zip extraction."""

import bz2
import gzip
import hashlib
import json
import lzma
import shutil
import stat
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import BinaryIO
from unittest.mock import patch

from whatyouship.cache import clear_cache, inspect_cache
from whatyouship.exceptions import ArtifactExtractionError
from whatyouship.inspectors.rpm import RpmInspector
from whatyouship.inspectors.rpm_cpio import cpio_to_tar
from whatyouship.inspectors.tar import TarInspector
from whatyouship.paths import cache_root_directory, cache_scope


def _record(
    name: str, data: bytes = b"", *, mode: int = stat.S_IFREG | 0o644,
    inode: int = 1, links: int = 1, device: tuple[int, int] = (0, 0),
    crc: bool = False,
) -> bytes:
    """Encode one new-ASCII CPIO fixture record.

    :param name: UTF-8 member path.
    :param data: Member bytes or symbolic-link target.
    :param mode: POSIX type and permissions.
    :param inode: Inode identity within the device.
    :param links: Number of hard links.
    :param device: Device major and minor identifiers.
    :param crc: Whether to include a byte-sum checksum.
    :returns: Header, name, content, and four-byte alignment padding.
    """
    encoded = name.encode("utf-8") + b"\0"
    fields = (inode, mode, 0, 0, links, 0, len(data), *device, 0, 0,
              len(encoded), sum(data) & 0xFFFFFFFF if crc else 0)
    header = (b"070702" if crc else b"070701") + b"".join(
        f"{value:08x}".encode("ascii") for value in fields
    )
    return header + encoded + bytes(-(len(header) + len(encoded)) % 4) + data + bytes(-len(data) % 4)


def _cpio(records: list[bytes]) -> bytes:
    """Terminate a fixture CPIO payload.

    :param records: Encoded CPIO members.
    :returns: Complete payload with trailer and optional archive padding.
    """
    return b"".join(records) + _record("TRAILER!!!", mode=0) + bytes(16)


def _payload() -> bytes:
    """Build ELF, build-artifact, and link fixtures with special permission bits.

    :returns: Complete uncompressed newc payload.
    """
    elf = b"\x7fELF" + bytes((2, 1, 1)) + bytes(9) + struct.pack(
        "<HHIQQQIHHHHHH", 2, 62, 1, 0, 0, 0, 0, 64, 56, 0, 64, 0, 0,
    )
    return _cpio([
        _record("./usr/bin/alias", mode=stat.S_IFREG | 0o4755, links=2),
        _record("./usr/bin/program", elf, mode=stat.S_IFREG | 0o4755, links=2),
        _record("usr/bin/link", b"program", mode=stat.S_IFLNK | 0o777, inode=2),
        _record("usr/bin/external", b"/opt/program", mode=stat.S_IFLNK | 0o777, inode=3),
        _record("usr/lib/build.obj", b"object", inode=4),
    ])


def _rpm(payload: bytes) -> bytes:
    """Wrap a payload in a minimal RPM container recognized by 7-Zip.

    :param payload: Raw or compressed CPIO archive.
    :returns: RPM lead, empty signature and main headers, and payload.
    """
    lead = struct.pack(
        ">4sBBHH66sHH16s", b"\xed\xab\xee\xdb", 3, 0, 0, 1,
        b"whatyouship-test", 1, 5, bytes(16),
    )
    header = b"\x8e\xad\xe8\x01" + bytes(12)
    return lead + header + header + payload


class CpioConversionTests(unittest.TestCase):
    """Validate archive semantics without external tools or host filesystem links."""

    def setUp(self) -> None:
        """Create private CPIO and TAR fixture locations."""
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = self.root / "payload.cpio"
        self.tar = self.root / "payload.tar"

    def test_crc_and_empty_hard_link_groups(self) -> None:
        """Preserve CRC data, special modes, empty links, and reused unlinked inode IDs."""
        self.source.write_bytes(_cpio([
            _record(".", mode=stat.S_IFDIR | 0o755),
            _record("program", b"payload", crc=True, mode=stat.S_IFREG | 0o6751),
            _record("empty1", inode=2, links=2),
            _record("empty2", inode=2, links=2),
            _record("unlinked1", b"one", inode=3),
            _record("unlinked2", b"two", inode=3),
        ]))
        cpio_to_tar(self.source, self.tar)
        artifact = TarInspector().inspect(self.tar)
        files = {file.relative_path.as_posix(): file for file in artifact.files}
        self.assertEqual(files["program"].posix_mode, 0o6751)
        self.assertEqual(files["program"].sha256, hashlib.sha256(b"payload").hexdigest())
        self.assertEqual(files["empty1"].size_bytes, 0)
        self.assertEqual(files["empty1"].sha256, files["empty2"].sha256)
        self.assertNotEqual(files["unlinked1"].sha256, files["unlinked2"].sha256)

    def test_link_identity_includes_device_and_accepts_early_data(self) -> None:
        """Separate matching inode numbers on different devices and resolve either data order."""
        self.source.write_bytes(_cpio([
            _record("first", b"first", links=2), _record("first-alias", links=2),
            _record("second-alias", links=2, device=(0, 1)),
            _record("second", b"second", links=2, device=(0, 1)),
        ]))
        cpio_to_tar(self.source, self.tar)
        files = {file.relative_path.as_posix(): file for file in TarInspector().inspect(self.tar).files}
        self.assertEqual(files["first"].sha256, files["first-alias"].sha256)
        self.assertEqual(files["second"].sha256, files["second-alias"].sha256)
        self.assertNotEqual(files["first"].sha256, files["second"].sha256)

    def test_rejects_malformed_headers_truncation_and_checksums(self) -> None:
        """Reject unsupported formats, malformed lengths, missing trailers, and corrupt data."""
        record = _record("file", b"data", crc=True)
        corrupted = record.replace(b"data", b"fail")
        invalid_name = _record("file\0alias", b"data")
        invalid_length = bytearray(record)
        invalid_length[94:102] = b"ffffffff"
        invalid_hex = bytearray(record)
        invalid_hex[6] = ord("g")
        cases = [b"", b"07070X" + bytes(104), bytes(invalid_hex), bytes(invalid_length),
                 record[:115], record[:-1], record, _cpio([corrupted]), _cpio([invalid_name]),
                 _cpio([]) + b"trailing-data",
                 _cpio([_record("file", links=0)]),
                 _cpio([_record("dir", b"bad", mode=stat.S_IFDIR | 0o755)]),
                 _cpio([_record("link", b"a\0b", mode=stat.S_IFLNK | 0o777)]),
                 _cpio([_record("link", mode=stat.S_IFLNK | 0o777)]),
                 _cpio([_record("pipe", mode=stat.S_IFIFO | 0o600)]),
                 _cpio([_record("device", mode=stat.S_IFCHR | 0o600)])]
        for data in cases:
            with self.subTest(size=len(data), prefix=data[:16]):
                self.source.write_bytes(data)
                with self.assertRaises(ValueError):
                    cpio_to_tar(self.source, self.tar)

    def test_rejects_conflicting_hard_link_groups(self) -> None:
        """Reject ambiguous data and inconsistent modes or counts for linked files."""
        groups = [
            [_record("a", b"one", links=2), _record("b", b"two", links=2)],
            [_record("a", links=2), _record("b", links=3)],
            [_record("a", links=2), _record("b", links=2, mode=stat.S_IFREG | 0o755)],
            [_record(name, links=2) for name in ("a", "b", "c")],
        ]
        for group in groups:
            with self.subTest(group=group):
                self.source.write_bytes(_cpio(group))
                with self.assertRaisesRegex(ValueError, "hard-link group"):
                    cpio_to_tar(self.source, self.tar)


class RpmSevenZipTests(unittest.TestCase):
    """Verify backend integration with portable external-process doubles."""

    def setUp(self) -> None:
        """Create an RPM fixture and replace external extraction at the process boundary."""
        self.root = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.source = self.root / "release.RPM"
        self.cpio = _payload()
        self.wrapped = gzip.compress(self.cpio)
        self.source.write_bytes(_rpm(self.wrapped))
        self.enterContext(cache_scope(persistent=False))
        self.which = self.enterContext(patch(
            "whatyouship.inspectors.rpm_7zip_cache.shutil.which", return_value="7z",
        ))
        self.run = self.enterContext(patch(
            "whatyouship.inspectors.rpm_7zip_cache.subprocess.run", side_effect=self._run,
        ))

    def _run(
        self, args: list[str], *, stdin: int, stdout: BinaryIO, stderr: int, check: bool,
    ) -> subprocess.CompletedProcess[bytes]:
        """Return one archive layer while enforcing file-backed output and explicit handlers.

        :param args: 7-Zip command and archive handler.
        :param stdin: Disabled interactive input.
        :param stdout: Private temporary file destination.
        :param stderr: Diagnostic capture setting.
        :param check: Whether nonzero status raises automatically.
        :returns: Successful extraction status.
        """
        self.assertEqual(args[:4], ["7z", "x", "-so", "-bd"])
        self.assertEqual(args[-2], "--")
        self.assertTrue(Path(args[-1]).is_absolute())
        self.assertEqual(stdin, subprocess.DEVNULL)
        self.assertEqual(stderr, subprocess.PIPE)
        self.assertFalse(check)
        stdout.write(self.wrapped if "-tRpm" in args else self.cpio)
        return subprocess.CompletedProcess(args, 0, stderr=b"")

    def test_layers_modes_links_and_binary_analysis(self) -> None:
        """Inspect raw, gzip, xz, bzip2, and zstd payloads through explicit handlers."""
        for wrapped, handler in (
            (self.cpio, None), (gzip.compress(self.cpio), "gzip"),
            (lzma.compress(self.cpio), "xz"), (bz2.compress(self.cpio), "bzip2"),
            (b"\x28\xb5\x2f\xfdzstd-fixture", "zstd"),
        ):
            with self.subTest(handler=handler):
                self.wrapped = wrapped
                self.source.write_bytes(_rpm(wrapped))
                self.run.reset_mock()
                artifact = RpmInspector("7zip").inspect(self.source)
                files = {file.relative_path.as_posix(): file for file in artifact.files}
                self.assertEqual(len(files), 3)
                self.assertEqual(files["usr/bin/program"].posix_mode, 0o4755)
                self.assertEqual(files["usr/bin/program"].sha256, files["usr/bin/alias"].sha256)
                binary = files["usr/bin/program"].binary
                self.assertIsNotNone(binary)
                assert binary is not None
                self.assertEqual(binary.format, "ELF")
                self.assertEqual([(link.target, link.external) for link in artifact.symbolic_links],
                                 [("/opt/program", True), ("program", False)])
                self.assertEqual(self.run.call_count, 1 if handler is None else 2)
                if handler:
                    self.assertIn(f"-t{handler}", self.run.call_args.args[0])
                self.assertFalse(any(path.is_symlink() for path in cache_root_directory().rglob("*")))
                self.assertFalse(any(path.name.startswith("conversion-") for path in cache_root_directory().rglob("*")))

    def test_cache_recovery_separation_and_cleanup(self) -> None:
        """Reuse cached metadata without 7-Zip and rebuild damaged RPM entries independently."""
        inspector = RpmInspector("7zip")
        first = inspector.inspect(self.source)
        self.which.return_value = None
        self.assertEqual(inspector.inspect(self.source), first)
        self.assertEqual(self.run.call_count, 2)
        self.which.return_value = "7z"
        entry = next((cache_root_directory() / "rpm-7zip" / "v1").iterdir())
        manifest = entry / "manifest.json"
        data = json.loads(manifest.read_text(encoding="utf-8"))
        data["files"][0]["posix_mode"] = -1
        manifest.write_text(json.dumps(data), encoding="utf-8")
        self.assertEqual(inspector.inspect(self.source), first)
        self.assertEqual(self.run.call_count, 4)
        native = cache_root_directory() / "rpm-rpm2archive" / "v1" / "other"
        native.mkdir(parents=True)
        info = inspect_cache().formats[0]
        self.assertEqual(info.format_name, "rpm")
        self.assertEqual(info.entries, 2)
        self.assertEqual(clear_cache(("rpm",)).failures, ())
        self.assertFalse(native.exists())
        self.assertFalse(entry.exists())

    def test_rejects_unsafe_and_conflicting_payload_paths(self) -> None:
        """Apply TAR safety policy to CPIO paths and never publish partial cache entries."""
        cases = [[_record(name)] for name in ("../escape", "/absolute", "NUL", "C:/file", "a\\b")]
        cases.extend([
            [_record("a"), _record("./a", inode=2)],
            [_record("a", b"/outside", mode=stat.S_IFLNK | 0o777), _record("a/child", inode=2)],
            [_record("a"), _record("a/child", inode=2)],
        ])
        for records in cases:
            with self.subTest(records=records):
                self.cpio = _cpio(records)
                self.wrapped = self.cpio
                self.source.write_bytes(_rpm(self.wrapped))
                with self.assertRaises(ArtifactExtractionError):
                    RpmInspector("7zip").inspect(self.source)
                self.assertEqual(list((cache_root_directory() / "rpm-7zip" / "v1").iterdir()), [])

    def test_missing_tool_and_both_process_failure_stages(self) -> None:
        """Normalize missing tools and failures at either archive layer without fallback."""
        self.which.return_value = None
        with self.assertRaisesRegex(ArtifactExtractionError, "7-Zip.*not found in PATH"):
            RpmInspector("7zip").inspect(self.source)
        self.run.assert_not_called()
        self.which.return_value = "7z"
        for stage in ("Rpm", "gzip"):
            def fail(
                args: list[str], *, stdin: int, stdout: BinaryIO, stderr: int, check: bool,
            ) -> subprocess.CompletedProcess[bytes]:
                """Fail the selected archive layer.

                :param args: External command arguments.
                :param stdin: Disabled process input.
                :param stdout: Private payload output.
                :param stderr: Diagnostic capture mode.
                :param check: Automatic process-error setting.
                :returns: Failure status or the normal fixture output.
                """
                if f"-t{stage}" in args:
                    return subprocess.CompletedProcess(args, 2, stderr=b"bad archive\xff\n")
                return self._run(args, stdin=stdin, stdout=stdout, stderr=stderr, check=check)

            self.run.side_effect = fail
            with self.subTest(stage=stage), self.assertRaisesRegex(
                ArtifactExtractionError, f"{stage} extraction failed.*bad archive",
            ):
                RpmInspector("7zip").inspect(self.source)
            self.assertEqual(list((cache_root_directory() / "rpm-7zip" / "v1").iterdir()), [])


class NativeRpmSevenZipTests(unittest.TestCase):
    """Run the actual extractor on generated RPM containers when 7-Zip is installed."""

    def test_native_compression_formats_and_link_preservation(self) -> None:
        """Verify real archive handling without package managers, compilers, or host links."""
        executable = next((path for name in ("7zz", "7z", "7z.exe")
                           if (path := shutil.which(name)) is not None), None)
        if executable is None:
            self.skipTest("7-Zip is not installed")
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cpio = _payload()
            payloads = [cpio, gzip.compress(cpio), lzma.compress(cpio), bz2.compress(cpio)]
            try:
                from compression import zstd
            except ImportError:
                pass
            else:
                payloads.append(zstd.compress(cpio))
            artifacts = []
            for payload in payloads:
                with self.subTest(magic=payload[:6]):
                    package = root / "release.rpm"
                    package.write_bytes(_rpm(payload))
                    artifacts.append(RpmInspector("7zip").inspect(package))
            self.assertTrue(all(artifact == artifacts[0] for artifact in artifacts))
            self.assertEqual(len(artifacts[0].files), 3)
            self.assertEqual(len(artifacts[0].symbolic_links), 2)
