# Copyright (c) 2026 Nikolay Larin
# SPDX-License-Identifier: MIT

"""Inspect RPM release packages through external tools and shared file analysis."""

import hashlib
import tarfile
from dataclasses import replace
from pathlib import Path
from typing import Literal

from whatyouship.exceptions import ArtifactExtractionError
from whatyouship.inspectors.directory import DirectoryInspector
from whatyouship.inspectors.rpm_cache import RpmExtractionCache
from whatyouship.inspectors.rpm_7zip_cache import RpmSevenZipExtractionCache
from whatyouship.model import ReleaseArtifact
from whatyouship.paths import _default_cache_scope


class RpmInspector:
    """Inspect RPM payload files, symbolic links, and original file permissions."""

    def __init__(self, backend: Literal["rpm2archive", "7zip"] = "rpm2archive") -> None:
        """Select an explicit RPM extraction backend.

        :param backend: External extractor; rpm2archive remains the default.
        :raises ValueError: If the backend name is unknown.
        """
        if backend not in ("rpm2archive", "7zip"):
            raise ValueError(f"Unsupported RPM backend: {backend}")
        self._backend = backend

    @_default_cache_scope
    def inspect(self, source_path: Path) -> ReleaseArtifact:
        """Inspect an RPM without installation or execution of package scripts.

        :param source_path: RPM package supported by the selected extractor.
        :returns: Artifact with paths relative to the installation filesystem root.
        :raises FileNotFoundError: If the package does not exist.
        :raises IsADirectoryError: If the source is not a file.
        :raises ArtifactExtractionError: If conversion or safe extraction fails.
        """
        if not source_path.exists():
            raise FileNotFoundError(f"Artifact does not exist: {source_path}")
        if not source_path.is_file():
            raise IsADirectoryError(f"RPM artifact is not a file: {source_path}")
        try:
            with source_path.open("rb") as stream:
                if stream.read(4) != b"\xed\xab\xee\xdb":
                    raise ValueError("Invalid RPM file header")
                stream.seek(0)
                digest = hashlib.file_digest(stream, "sha256").hexdigest()
            cache = RpmSevenZipExtractionCache() if self._backend == "7zip" else RpmExtractionCache()
            tree = cache.load_or_populate(digest, source_path)
            artifact = DirectoryInspector().inspect(tree.files_root, tree.symbolic_links)
            return replace(
                artifact, source_path=source_path,
                files=[replace(file, posix_mode=tree.modes[file.relative_path]) for file in artifact.files],
            )
        except (OSError, ValueError, EOFError, RuntimeError, tarfile.TarError) as error:
            raise ArtifactExtractionError(f"Unable to inspect RPM '{source_path}': {error}") from error
