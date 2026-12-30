# Copyright (c) 2026 Nikolay Larin
# SPDX-License-Identifier: MIT

"""Cross-check LIEF's ELF version requirements against the dynamic tables."""

import struct

import lief

from whatyouship.binary.errors import BinaryAnalysisError
from whatyouship.model import SymbolVersionRequirement


_VER_FLG_WEAK = 0x2


def _read(binary: lief.ELF.Binary, address: int, size: int) -> bytes:
    """Read a complete range from a loaded ELF segment.

    :param binary: Parsed ELF file.
    :param address: Virtual start address.
    :param size: Number of bytes to read.
    :returns: The requested bytes.
    :raises BinaryAnalysisError: If the range is unavailable or truncated.
    """
    if address + size > 1 << 64:
        raise BinaryAnalysisError("ELF", "Invalid symbol version address")
    data = binary.get_content_from_virtual_address(address, size)
    if len(data) != size:
        raise BinaryAnalysisError("ELF", "Truncated symbol version data")
    return bytes(data)


def _check_next(offset: int, last: bool, record: str) -> None:
    """Check that the chain terminates exactly at the declared count.

    :param offset: Relative offset to the next record.
    :param last: Whether this is the last declared record.
    :param record: ELF record type for diagnostics.
    :raises BinaryAnalysisError: If the link contradicts the record count.
    """
    if last and offset:
        raise BinaryAnalysisError("ELF", f"{record} chain continues beyond its declared count")
    if not last and offset < 16:
        raise BinaryAnalysisError("ELF", f"Missing or overlapping next {record} record")


def read_symbol_version_requirements(
    binary: lief.ELF.Binary, endian: str
) -> tuple[SymbolVersionRequirement, ...]:
    """Read version requirements and reject partial results returned by LIEF.

    :param binary: Parsed ELF file with its dynamic entries.
    :param endian: Struct byte order from the ELF identification.
    :returns: Requirements in library and auxiliary record order.
    :raises BinaryAnalysisError: If the tables and parsed declarations disagree.
    """
    tag = lief.ELF.DynamicEntry.TAG
    table = binary.get(tag.VERNEED)
    count = binary.get(tag.VERNEEDNUM)
    groups = binary.symbols_version_requirement
    if table is None and (count is None or count.value == 0) and not len(groups):
        return ()
    if table is None or count is None or not count.value:
        raise BinaryAnalysisError("ELF", "Inconsistent DT_VERNEED and DT_VERNEEDNUM")
    if len(groups) != count.value:
        raise BinaryAnalysisError(
            "ELF", f"Incomplete Verneed table: expected {count.value} groups, parsed {len(groups)}"
        )
    strings = binary.get(tag.STRTAB)
    size = binary.get(tag.STRSZ)
    if strings is None or size is None:
        raise BinaryAnalysisError("ELF", "Missing symbol version string table or size")

    def checked_name(offset: int, value: str | bytes) -> str:
        """Verify the original bytes and terminator within DT_STRSZ.

        :param offset: Dynamic string table index.
        :param value: Library or version name returned by LIEF.
        :returns: Reportable name with invalid UTF-8 bytes escaped.
        :raises BinaryAnalysisError: If the name is missing or inconsistent.
        """
        raw = value.encode("utf-8") if isinstance(value, str) else value
        if not raw or not offset or offset + len(raw) >= size.value:
            raise BinaryAnalysisError("ELF", "Empty or out-of-bounds symbol version name")
        if _read(binary, strings.value + offset, len(raw) + 1) != raw + b"\0":
            raise BinaryAnalysisError("ELF", "Inconsistent or unterminated symbol version name")
        return raw.decode("utf-8", errors="backslashreplace")

    # Both ELF classes use the same fixed-width records. LIEF omits the
    # original auxiliary count and chain offsets from its Python objects.
    verneed = struct.Struct(endian + "HHIII")
    vernaux = struct.Struct(endian + "4xH2xII")
    address = table.value
    records = []
    result = []
    for index, group in enumerate(groups):
        records.append(address)
        version, number, file, first, step = verneed.unpack(_read(binary, address, verneed.size))
        if version != 1 or version != group.version:
            raise BinaryAnalysisError("ELF", f"Unsupported Verneed version {version}")
        _check_next(step, index + 1 == count.value, "Verneed")
        library = checked_name(file, group.name)
        entries = group.get_auxiliary_symbols()
        if not number or first < verneed.size or len(entries) != number:
            raise BinaryAnalysisError(
                "ELF", f"Invalid Vernaux chain for {library}: expected {number}, parsed {len(entries)}"
            )
        auxiliary = address + first
        for position, entry in enumerate(entries):
            records.append(auxiliary)
            flags, name, link = vernaux.unpack(_read(binary, auxiliary, vernaux.size))
            _check_next(link, position + 1 == number, "Vernaux")
            if flags != entry.flags:
                raise BinaryAnalysisError("ELF", "Inconsistent symbol version flags")
            result.append(SymbolVersionRequirement(
                library, checked_name(name, entry.name), bool(flags & _VER_FLG_WEAK)
            ))
            auxiliary += link
        address += step

    # Permit padding and interleaved chains, but never reuse record bytes.
    records.sort()
    if any(right - left < verneed.size for left, right in zip(records, records[1:])):
        raise BinaryAnalysisError("ELF", "Overlapping symbol version records")
    return tuple(result)
