# Copyright (c) 2026 Nikolay Larin
# SPDX-License-Identifier: MIT

"""Convert RPM payloads to TAR and cache safely extracted contents."""

import shutil
import subprocess
import tempfile
from pathlib import Path

from whatyouship.external_tools import RPM2ARCHIVE, find_external_tool
from whatyouship.inspectors.tar_cache import TarExtractionCache


class RpmExtractionCache(TarExtractionCache):
    """Cache rpm2archive payloads with the shared TAR metadata and safety policy."""

    def __init__(self) -> None:
        """Select the rpm2archive-specific cache namespace."""
        super().__init__("rpm-rpm2archive")

    def _extract(self, source_path: Path, entry: Path) -> None:
        """Convert an RPM to a temporary TAR without installing or executing it.

        :param source_path: RPM package to read through standard input.
        :param entry: Private staging entry for extracted files and metadata.
        :raises ExternalToolError: If rpm2archive is unavailable.
        :raises ValueError: If conversion or safe TAR extraction fails.
        :raises OSError: If the package or temporary payload cannot be accessed.
        """
        executable = find_external_tool(
            RPM2ARCHIVE, "extract RPM package payloads", shutil.which,
        )
        with tempfile.TemporaryDirectory(prefix="conversion-", dir=entry) as temporary:
            archive_path = Path(temporary) / "payload.tar"
            with source_path.open("rb") as source, archive_path.open("wb") as destination:
                result = subprocess.run(
                    [executable, "-n", "-"], stdin=source, stdout=destination,
                    stderr=subprocess.PIPE, cwd=temporary, check=False,
                )
            if result.returncode != 0:
                detail = " | ".join(
                    result.stderr.decode("utf-8", errors="replace").splitlines()[-6:]
                )[:1000]
                suffix = f": {detail}" if detail else ""
                raise ValueError(
                    f"rpm2archive failed with exit code {result.returncode}{suffix}"
                )
            super()._extract(archive_path, entry)
