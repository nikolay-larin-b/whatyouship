# Copyright (c) 2026 Nikolay Larin
# SPDX-License-Identifier: MIT

"""Cache RPM payloads unpacked by 7-Zip without native filesystem extraction."""

import shutil
import subprocess
import tempfile
from pathlib import Path

from whatyouship.external_tools import SEVEN_ZIP, find_external_tool
from whatyouship.inspectors.rpm_cpio import cpio_to_tar
from whatyouship.inspectors.tar_cache import TarExtractionCache


def _extract_stream(executable: str, archive_type: str, source: Path, output: Path) -> None:
    """Write exactly one archive layer through 7-Zip standard output.

    :param executable: Resolved 7-Zip executable.
    :param archive_type: Explicit archive handler, preventing recursive detection.
    :param source: Source archive with a trusted, absolute temporary or user path.
    :param output: Private output file whose name is independent of archive metadata.
    :raises ValueError: If 7-Zip fails, including warning exit statuses.
    :raises OSError: If process creation or file access fails.
    """
    with output.open("wb") as destination:
        result = subprocess.run(
            [executable, "x", "-so", "-bd", f"-t{archive_type}", "--", str(source.resolve())],
            stdin=subprocess.DEVNULL, stdout=destination, stderr=subprocess.PIPE,
            check=False,
        )
    if result.returncode != 0:
        detail = " | ".join(
            result.stderr.decode("utf-8", errors="replace").splitlines()[-6:]
        )[:1000]
        suffix = f": {detail}" if detail else ""
        raise ValueError(
            f"7-Zip RPM {archive_type} extraction failed with exit code {result.returncode}{suffix}"
        )


class RpmSevenZipExtractionCache(TarExtractionCache):
    """Cache safely extracted RPM payloads independently of rpm2archive entries."""

    def __init__(self) -> None:
        """Select the versioned 7-Zip RPM namespace."""
        super().__init__("rpm-7zip")

    def _extract(self, source_path: Path, entry: Path) -> None:
        """Unwrap RPM, decompress CPIO, and reuse safe TAR extraction.

        :param source_path: RPM package to inspect without installation.
        :param entry: Private staging entry for cached payload and metadata.
        :raises ExternalToolError: If 7-Zip is unavailable.
        :raises ValueError: If a format is unsupported or conversion fails.
        :raises OSError: If temporary files or the source cannot be accessed.
        """
        executable = find_external_tool(SEVEN_ZIP, "extract RPM package payloads", shutil.which)
        with tempfile.TemporaryDirectory(prefix="conversion-", dir=entry) as temporary:
            root = Path(temporary)
            payload = root / "payload"
            _extract_stream(executable, "Rpm", source_path, payload)
            with payload.open("rb") as stream:
                magic = stream.read(6)
            archive_type = (
                "gzip" if magic.startswith(b"\x1f\x8b") else
                "xz" if magic.startswith(b"\xfd7zXZ\x00") else
                "bzip2" if magic.startswith(b"BZh") else
                "zstd" if magic.startswith(b"\x28\xb5\x2f\xfd") else None
            )
            if archive_type is not None:
                cpio = root / "payload.cpio"
                _extract_stream(executable, archive_type, payload, cpio)
                payload.unlink()
            else:
                cpio = payload
            archive = root / "payload.tar"
            cpio_to_tar(cpio, archive)
            cpio.unlink()
            super()._extract(archive, entry)
