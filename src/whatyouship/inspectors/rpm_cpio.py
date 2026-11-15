# Copyright (c) 2026 Nikolay Larin
# SPDX-License-Identifier: MIT

"""Convert RPM new-ASCII CPIO payloads to TAR without creating archive paths."""

import stat
import tarfile
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO


_MAX_NAME_SIZE = 1024 * 1024
_HEX_DIGITS = frozenset(b"0123456789abcdefABCDEF")


@dataclass(frozen=True)
class _Member:
    """Describe a CPIO record and the location of its payload.

    :param name: UTF-8 archive member name.
    :param mode: POSIX file type and permission bits.
    :param size: Stored payload byte count.
    :param offset: Payload offset in the uncompressed archive.
    :param inode: Device major, device minor, and inode identity.
    :param links: Declared hard-link count.
    """

    name: str
    mode: int
    size: int
    offset: int
    inode: tuple[int, int, int]
    links: int


def _read_exact(stream: BinaryIO, size: int) -> bytes:
    """Read a bounded header, name, or link target completely.

    :param stream: Open CPIO payload.
    :param size: Required byte count.
    :returns: Exactly the requested bytes.
    :raises ValueError: If the payload is truncated.
    """
    data = stream.read(size)
    if len(data) != size:
        raise ValueError("Truncated CPIO payload")
    return data


def _members(stream: BinaryIO) -> list[_Member]:
    """Validate newc/crc headers, lengths, checksums, and the terminating trailer.

    :param stream: Seekable, uncompressed CPIO stream.
    :returns: Supported members in archive order.
    :raises ValueError: If the format, metadata, or payload is unsupported or corrupt.
    """
    stream.seek(0, 2)
    archive_size = stream.tell()
    stream.seek(0)
    members = []
    while True:
        header = _read_exact(stream, 110)
        if header[:6] not in (b"070701", b"070702"):
            raise ValueError(
                "Unsupported CPIO format; the 7-Zip RPM backend requires newc or crc "
                "payloads. Use rpm2archive for other RPM payload formats."
            )
        if any(value not in _HEX_DIGITS for value in header[6:]):
            raise ValueError("Invalid CPIO header fields")
        fields = [int(header[offset:offset + 8], 16) for offset in range(6, 110, 8)]
        inode, mode, _, _, links, _, size, major, minor, _, _, name_size, checksum = fields
        if not 1 <= name_size <= _MAX_NAME_SIZE:
            raise ValueError("Invalid CPIO member name length")
        name_bytes = _read_exact(stream, name_size)
        if name_bytes[-1:] != b"\0" or b"\0" in name_bytes[:-1]:
            raise ValueError("Invalid CPIO member name")
        name = name_bytes[:-1].decode("utf-8")
        _read_exact(stream, -stream.tell() % 4)
        offset = stream.tell()
        if offset + size + (-size % 4) > archive_size:
            raise ValueError("Truncated CPIO member data")
        if name == "TRAILER!!!":
            if size != 0 or checksum != 0:
                raise ValueError("Invalid CPIO trailer")
            while chunk := stream.read(1024 * 1024):
                if chunk.strip(b"\0"):
                    raise ValueError("Unexpected data after CPIO trailer")
            return members
        if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode) or stat.S_ISLNK(mode)):
            raise ValueError(f"Unsupported CPIO entry type: {name!r}")
        if links < 1 or (stat.S_ISDIR(mode) and size != 0):
            raise ValueError(f"Invalid CPIO entry metadata: {name!r}")
        if stat.S_ISLNK(mode) and not 0 < size <= _MAX_NAME_SIZE:
            raise ValueError(f"Invalid CPIO symbolic-link size: {name!r}")
        if header[:6] == b"070702":
            remaining, actual = size, 0
            while remaining:
                data = _read_exact(stream, min(remaining, 1024 * 1024))
                actual = (actual + sum(data)) & 0xFFFFFFFF
                remaining -= len(data)
            if actual != checksum:
                raise ValueError(f"Invalid CPIO checksum: {name!r}")
        else:
            if checksum != 0:
                raise ValueError(f"Invalid newc CPIO checksum field: {name!r}")
            stream.seek(size, 1)
        _read_exact(stream, -size % 4)
        members.append(_Member(name, mode, size, offset, (major, minor, inode), links))


def _hard_link_sources(members: list[_Member]) -> dict[tuple[int, int, int], _Member]:
    """Resolve regular-file hard-link groups to their data-bearing members.

    :param members: Validated CPIO records.
    :returns: Canonical content member for each linked inode.
    :raises ValueError: If link counts, modes, or data records conflict.
    """
    groups: dict[tuple[int, int, int], list[_Member]] = {}
    for member in members:
        if stat.S_ISREG(member.mode) and member.links > 1:
            groups.setdefault(member.inode, []).append(member)
    sources = {}
    for inode, group in groups.items():
        first = group[0]
        if len(group) == 1 and first.links == 1:
            continue
        populated = [member for member in group if member.size]
        if (
            len(group) > first.links or len(populated) > 1
            or any(member.links != first.links or member.mode != first.mode for member in group)
        ):
            raise ValueError(f"Inconsistent CPIO hard-link group: {first.name!r}")
        sources[inode] = populated[0] if populated else first
    return sources


def cpio_to_tar(source_path: Path, destination_path: Path) -> None:
    """Convert newc/crc payloads for the shared safe TAR extraction pipeline.

    No archive-supplied paths, links, ownership, or modes are applied to the host.
    File content is copied in bounded chunks by :mod:`tarfile`.

    :param source_path: Uncompressed RPM CPIO payload.
    :param destination_path: Private temporary TAR output path.
    :raises ValueError: If records, checksums, or hard-link groups are invalid.
    :raises UnicodeError: If names or symbolic-link targets are not UTF-8.
    :raises OSError: If input or output cannot be accessed.
    """
    with source_path.open("rb") as stream:
        members = _members(stream)
        sources = _hard_link_sources(members)
        with tarfile.open(destination_path, "w", format=tarfile.PAX_FORMAT) as archive:
            for member in members:
                info = tarfile.TarInfo(member.name)
                info.mode = member.mode & 0o7777
                if stat.S_ISDIR(member.mode):
                    info.type = tarfile.DIRTYPE
                elif stat.S_ISLNK(member.mode):
                    info.type = tarfile.SYMTYPE
                    stream.seek(member.offset)
                    info.linkname = _read_exact(stream, member.size).decode("utf-8")
                    if "\0" in info.linkname:
                        raise ValueError(f"Invalid CPIO symbolic-link target: {member.name!r}")
                else:
                    original = sources[member.inode] if member.links > 1 else member
                    if original is not member:
                        info.type = tarfile.LNKTYPE
                        info.linkname = original.name
                    else:
                        info.size = member.size
                        stream.seek(member.offset)
                        archive.addfile(info, stream)
                        continue
                archive.addfile(info)
