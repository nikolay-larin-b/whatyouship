# Copyright (c) 2026 Nikolay Larin
# SPDX-License-Identifier: MIT

"""Portable tests for ELF content recognition and basic artifact analysis."""

import contextlib
import csv
import io
import json
import struct
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import lief

from whatyouship.cli import main
from whatyouship.config import ElfSymbolVersionsSettings, LintConfiguration
from whatyouship.binary.elf import ElfInspector
from whatyouship.binary.errors import BinaryAnalysisError
from whatyouship.inspectors.msi import MsiInspector
from whatyouship.model import ArtifactSignature, BinaryDependency, InstallationScope, SymbolVersionRequirement
from whatyouship.operations import compare, inspect, lint
from whatyouship.renderers import render_report


def _make_elf(
    machine: int = 62,
    file_type: int = 2,
    *,
    bits: int = 64,
    endian: str = "<",
    interpreter: bool | str = False,
    static_pie: bool = False,
    dependencies: tuple[str, ...] = (),
    rpath: str | None = None,
    runpath: str | None = None,
    soname: str | None = None,
    requirements: tuple[tuple[str, tuple[tuple[str, int], ...]], ...] = (),
    definition: str | None = None,
    base_address: int = 0,
) -> bytes:
    """Construct an ELF header and optional loader segments without a compiler.

    :param machine: ELF machine number.
    :param file_type: ELF type, such as executable, shared object, or relocatable.
    :param bits: ELF class, 32 or 64 bits.
    :param endian: Struct byte order, little or big endian.
    :param interpreter: Whether to include PT_INTERP, or its explicit value.
    :param static_pie: Whether to include DF_1_PIE without requiring PT_INTERP.
    :param dependencies: DT_NEEDED library names in declaration order.
    :param rpath: Optional DT_RPATH string, including empty path elements.
    :param runpath: Optional DT_RUNPATH string, including empty path elements.
    :param soname: Optional DT_SONAME library identity.
    :param requirements: Libraries with ordered pairs of version names and flags.
    :param definition: Optional version provided by the file.
    :param base_address: Virtual address corresponding to file offset zero.
    :returns: Serialized ELF bytes suitable for real LIEF parsing on any host.
    """
    identification = b"\x7fELF" + bytes((1 if bits == 32 else 2, 1 if endian == "<" else 2, 1)) + bytes(9)
    header_size, segment_size = (52, 32) if bits == 32 else (64, 56)
    strings = bytearray(b"\0")
    dynamic_entries = []
    for tag, value in (
        *((1, name) for name in dependencies),
        (15, rpath), (29, runpath), (14, soname),
    ):
        if value is not None:
            dynamic_entries.append((tag, len(strings)))
            strings.extend(value.encode("utf-8") + b"\0")
    if static_pie:
        dynamic_entries.append((0x6FFFFFFB, 0x08000000))
    versions = bytearray()
    symbol_index = 2
    for index, (library, entries) in enumerate(requirements):
        step = 16 * (1 + len(entries)) if index + 1 < len(requirements) else 0
        versions.extend(struct.pack(endian + "HHIII", 1, len(entries), len(strings), 16, step))
        strings.extend(library.encode() + b"\0")
        for position, (name, flags) in enumerate(entries):
            link = 16 if position + 1 < len(entries) else 0
            versions.extend(struct.pack(
                endian + "IHHII", 0, flags, symbol_index, len(strings), link
            ))
            strings.extend(name.encode() + b"\0")
            symbol_index += 1
    definition_offset = len(versions)
    if definition is not None:
        versions.extend(struct.pack(endian + "HHHHIII", 1, 0, symbol_index, 1, 0, 20, 0))
        versions.extend(struct.pack(endian + "II", len(strings), 0))
        strings.extend(definition.encode() + b"\0")
    has_dynamic = bool(dynamic_entries or versions)
    count = 1 + int(bool(interpreter)) + int(has_dynamic) if interpreter or has_dynamic else 0
    offset = header_size + count * segment_size
    loader = (
        (interpreter if isinstance(interpreter, str) else "/lib/test-loader.so").encode("utf-8") + b"\0"
        if interpreter else b""
    )
    dynamic = b""
    if has_dynamic:
        entry_size = 8 if bits == 32 else 16
        table_offset = offset + len(loader) + (len(dynamic_entries) + 3) * entry_size
        table_offset += 2 * entry_size * (bool(requirements) + (definition is not None))
        if requirements:
            dynamic_entries.extend(((0x6FFFFFFE, base_address + table_offset), (0x6FFFFFFF, len(requirements))))
        if definition is not None:
            dynamic_entries.extend(((0x6FFFFFFC, base_address + table_offset + definition_offset), (0x6FFFFFFD, 1)))
        string_offset = table_offset + len(versions)
        dynamic = b"".join(
            struct.pack(endian + ("II" if bits == 32 else "QQ"), tag, value)
            for tag, value in [(5, base_address + string_offset), (10, len(strings)), *dynamic_entries, (0, 0)]
        )
    header = struct.pack(
        endian + ("HHIIIIIHHHHHH" if bits == 32 else "HHIQQQIHHHHHH"),
        file_type, machine, 1, 0, header_size if count else 0, 0, 0,
        header_size, segment_size, count, 40 if bits == 32 else 64, 0, 0,
    )
    segments = []
    if count:
        total_size = offset + len(loader) + len(dynamic) + len(versions) + (len(strings) if has_dynamic else 0)
        entries = [(1, 0, total_size)]
        if interpreter:
            entries.append((3, offset, len(loader)))
        if has_dynamic:
            entries.append((2, offset + len(loader), len(dynamic)))
        for kind, position, size in entries:
            address = base_address + position
            values = (
                (kind, position, address, address, size, size, 4, 1)
                if bits == 32 else (kind, 4, position, address, address, size, size, 1)
            )
            segments.append(struct.pack(endian + ("IIIIIIII" if bits == 32 else "IIQQQQQQ"), *values))
    return identification + header + b"".join(segments) + loader + dynamic + versions + (bytes(strings) if has_dynamic else b"")


class ElfInspectorTests(unittest.TestCase):
    """Exercise real ELF parsing with portable generated inputs."""

    def test_symbol_versions_without_sections(self) -> None:
        """Preserve arbitrary identifiers, flags, duplicates and group order."""
        groups = (
            ("a.so", (("GLIBC_PRIVATE", 0), ("GLIBC_ABI_DT_RELR", 2), ("CXXABI_TM_1", 3))),
            ("b.so", (("CUSTOM_1.2", 0), ("CUSTOM_1.2", 0), ("GLIBC_PRIVATE", 0))),
        )
        expected = tuple(
            SymbolVersionRequirement(library, name, bool(flags & 2))
            for library, entries in groups for name, flags in entries
        )
        for bits, endian, machine in ((32, "<", 3), (64, "<", 62), (32, ">", 20), (64, ">", 21)):
            with self.subTest(bits=bits, endian=endian):
                data = _make_elf(
                    machine, bits=bits, endian=endian, requirements=groups,
                    base_address=0x400000 if bits == 32 else 0x100000000,
                )
                for source in (data, memoryview(data)):
                    self.assertEqual(ElfInspector().inspect(source).symbol_version_requirements, expected)
        for data in (_make_elf(), _make_elf(dependencies=("lib.so",))):
            self.assertEqual(ElfInspector().inspect(data).symbol_version_requirements, ())

    def test_provided_versions_are_excluded(self) -> None:
        """Read only requirements even when LIEF also parses definitions."""
        for requirements in ((), (("other.so", (("NEEDED_1", 0),)),)):
            with self.subTest(requirements=requirements):
                data = _make_elf(file_type=3, requirements=requirements, definition="PROVIDED_1")
                with lief.logging.level_scope(lief.logging.LEVEL.OFF):
                    parsed = lief.ELF.parse(data)
                self.assertEqual(len(parsed.symbols_version_definition), 1)
                binary = ElfInspector().inspect(data)
                expected = (SymbolVersionRequirement("other.so", "NEEDED_1"),) if requirements else ()
                self.assertEqual(binary.symbol_version_requirements, expected)

    def test_version_name_bytes(self) -> None:
        """Escape invalid UTF-8 bytes after validating the original strings."""
        data = _make_elf(requirements=(("a.so", (("A_1", 0),)),))
        binary = ElfInspector().inspect(data.replace(b"A_1", b"\xff_1"))
        self.assertEqual(binary.symbol_version_requirements[0].version, r"\xff_1")

    def test_inconsistent_symbol_versions(self) -> None:
        """Reject partial tables even if LIEF reports the declared group count."""
        data = _make_elf(requirements=(
            ("a.so", (("A_1", 0), ("A_2", 2))), ("b.so", (("B_1", 0),)),
        ))
        pointer = data.index(struct.pack("<Q", 0x6FFFFFFE))
        count = pointer + 16
        table = struct.unpack_from("<Q", data, pointer + 8)[0]
        aux = table + 16
        for field, offset, fmt, value in (
            ("no pointer", pointer, "Q", 21),
            ("no count", count, "Q", 21),
            ("zero count", count + 8, "Q", 0),
            ("extra groups", count + 8, "Q", 5),
            ("missing groups", count + 8, "Q", 1),
            ("unsupported version", table, "H", 2),
            ("short chain", table + 12, "I", 0),
            ("long chain", table + 48 + 12, "I", 16),
            ("invalid next", table + 12, "I", 256),
            ("missing library", table + 4, "I", 0),
            ("missing aux", table + 8, "I", 0),
            ("invalid aux", table + 8, "I", 256),
            ("zero entries", table + 2, "H", 0),
            ("extra entries", table + 2, "H", 3),
            ("missing entries", table + 2, "H", 1),
            ("short aux chain", aux + 12, "I", 0),
            ("long aux chain", aux + 16 + 12, "I", 16),
            ("invalid link", aux + 12, "I", 256),
            ("overlap", aux + 12, "I", 32),
            ("invalid name", aux + 8, "I", 256),
            ("short string table", pointer - 8, "Q", 13),
            ("no terminator", len(data) - 1, "B", 88),
        ):
            with self.subTest(field=field):
                damaged = bytearray(data)
                struct.pack_into("<" + fmt, damaged, offset, value)
                with self.assertRaises(BinaryAnalysisError):
                    ElfInspector().inspect(bytes(damaged))
        for end in (aux + 5, len(data) - 1):
            with self.assertRaises(BinaryAnalysisError):
                ElfInspector().inspect(data[:end])

    def test_partial_version_diagnostic(self) -> None:
        """Keep incomplete version chains out of the model and the CLI lint gate."""
        data = _make_elf(requirements=(("lib.so", (("LIB_1", 0),)),))
        damaged = data.replace(struct.pack("<QQ", 0x6FFFFFFF, 1), struct.pack("<QQ", 0x6FFFFFFF, 5))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "broken").write_bytes(damaged)
            (root / "valid").write_bytes(data)
            artifact = inspect(root).artifact
            files = {file.relative_path.name: file for file in artifact.files}
            self.assertIsNone(files["broken"].binary)
            self.assertEqual(files["valid"].binary.symbol_version_requirements,
                             (SymbolVersionRequirement("lib.so", "LIB_1"),))
            diagnostic, = artifact.binary_diagnostics
            self.assertEqual(diagnostic.relative_path, Path("broken"))
            self.assertEqual(diagnostic.format, "ELF")
            self.assertIn("expected 5 groups, parsed 1", diagnostic.reason)
            policy = LintConfiguration(elf_symbol_versions=ElfSymbolVersionsSettings(
                forbidden=frozenset({"LIB_1"}),
            ))
            result = lint(root, config=policy)
            self.assertEqual(result.artifact.binary_diagnostics, [diagnostic])
            self.assertEqual([item.relative_path for item in result.findings], [Path("valid")])
            for args in (["inspect", str(root)], ["lint", str(root), "--fail-on", "warning"],
                         ["compare", str(root), str(root)]):
                with self.subTest(args=args), contextlib.redirect_stdout(io.StringIO()) as output:
                    self.assertEqual(main(args), 0)
                    self.assertIn("broken", output.getvalue())

    def test_architectures_classes_and_byte_orders(self) -> None:
        """Normalize common ELF machine names across both ELF classes and byte orders."""
        cases = (
            (3, 32, "<", "x86"), (62, 64, "<", "x86_64"),
            (40, 32, "<", "arm"), (183, 64, "<", "arm64"),
            (20, 32, ">", "ppc"), (21, 64, ">", "ppc64"),
            (243, 32, "<", "riscv32"), (243, 64, "<", "riscv64"),
            (8, 32, ">", "mips32"), (8, 64, ">", "mips64"),
            (22, 64, ">", "s390x"), (258, 64, "<", "loongarch64"),
            (43, 64, ">", "sparcv9"),
        )
        for machine, bits, endian, expected in cases:
            with self.subTest(machine=machine, bits=bits, endian=endian):
                metadata = ElfInspector().inspect(_make_elf(machine, bits=bits, endian=endian))
                assert metadata is not None
                self.assertEqual(metadata.format, "ELF")
                self.assertEqual(metadata.architecture, expected)

    def test_binary_kinds_and_pie(self) -> None:
        """Distinguish executables, shared objects, dynamic PIE, and static PIE."""
        for bits, machine in ((32, 3), (64, 62)):
            for file_type, interpreter, pie, expected in (
                (2, False, False, "executable"),
                (3, False, False, "library"),
                (3, True, False, "executable"),
                (3, False, True, "executable"),
                (1, False, False, "other"),
                (4, False, False, "other"),
            ):
                with self.subTest(bits=bits, file_type=file_type, interpreter=interpreter, pie=pie):
                    metadata = ElfInspector().inspect(_make_elf(
                        machine, file_type, bits=bits, interpreter=interpreter, static_pie=pie,
                    ))
                    assert metadata is not None
                    self.assertEqual(metadata.kind, expected)
                    self.assertIsNone(metadata.signature)

    def test_accepts_path_bytes_and_memoryview(self) -> None:
        """Recognize an extensionless ELF identically in all supported input forms."""
        payload = _make_elf()
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / "program"
            path.write_bytes(payload)
            expected = ElfInspector().inspect(path)
        self.assertEqual(ElfInspector().inspect(payload), expected)
        self.assertEqual(ElfInspector().inspect(memoryview(payload)), expected)

    def test_loader_metadata_across_classes_and_byte_orders(self) -> None:
        """Read actual loader declarations without merging paths or expanding tokens."""
        for bits, machine in ((32, 3), (64, 62)):
            for endian in ("<", ">"):
                with self.subTest(bits=bits, endian=endian):
                    payload = _make_elf(
                        machine if endian == "<" else (20 if bits == 32 else 21),
                        bits=bits, endian=endian,
                        interpreter="/lib/custom-loader.so",
                        dependencies=("libz.so.1", "libc.so.6", "libz.so.1"),
                        rpath=":$ORIGIN/../lib::/opt/vendor/lib:",
                        runpath="${ORIGIN}/lib:$LIB/$PLATFORM:",
                        soname="libsample.so.2",
                    )
                    metadata = ElfInspector().inspect(payload)
                    assert metadata is not None
                    self.assertEqual(metadata.dependencies, (
                        BinaryDependency("libz.so.1"), BinaryDependency("libc.so.6"),
                        BinaryDependency("libz.so.1"),
                    ))
                    self.assertEqual(metadata.runtime_search_paths, ("", "$ORIGIN/../lib", "", "/opt/vendor/lib", ""))
                    self.assertEqual(metadata.runtime_run_paths, ("${ORIGIN}/lib", "$LIB/$PLATFORM", ""))
                    self.assertEqual(metadata.interpreter, "/lib/custom-loader.so")
                    self.assertEqual(metadata.library_name, "libsample.so.2")
                    with tempfile.TemporaryDirectory() as temporary:
                        path = Path(temporary) / "program"
                        path.write_bytes(payload)
                        self.assertEqual(ElfInspector().inspect(path), metadata)
                    self.assertEqual(ElfInspector().inspect(memoryview(payload)), metadata)

    def test_absent_and_empty_loader_paths(self) -> None:
        """Keep absent path tags distinct from present tags containing an empty path."""
        absent = ElfInspector().inspect(_make_elf())
        empty = ElfInspector().inspect(_make_elf(rpath="", runpath=""))
        assert absent is not None and empty is not None
        self.assertEqual(absent.dependencies, ())
        self.assertEqual(absent.runtime_search_paths, ())
        self.assertEqual(absent.runtime_run_paths, ())
        self.assertIsNone(absent.interpreter)
        self.assertIsNone(absent.library_name)
        self.assertEqual(empty.runtime_search_paths, ("",))
        self.assertEqual(empty.runtime_run_paths, ("",))
        self.assertIsNone(empty.signature)

    def test_lint_checks_both_path_tags_without_duplicate_findings(self) -> None:
        """Report declared developer and absolute paths once across both ELF tags."""
        payload = _make_elf(
            rpath="/home/build/lib:/opt/vendor/lib:/home/build/lib",
            runpath="/tmp/build/lib:/usr/local/lib:/home/build/lib:/opt/vendor/lib",
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "program").write_bytes(payload)
            report = lint(root)
        self.assertEqual(
            [(finding.rule_id, finding.severity, finding.identity) for finding in report.findings],
            [
                ("developer-runtime-search-path", "error", "runtime-search-path:/home/build/lib"),
                ("developer-runtime-search-path", "error", "runtime-search-path:/tmp/build/lib"),
                ("absolute-runtime-search-path", "warning", "runtime-search-path:/opt/vendor/lib"),
                ("absolute-runtime-search-path", "warning", "runtime-search-path:/usr/local/lib"),
            ],
        )
        self.assertTrue(all(finding.relative_path == Path("program") for finding in report.findings))

    def test_lint_accepts_literal_origin_and_relative_paths(self) -> None:
        """Do not expand loader tokens against the host or flag relative paths as absolute."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "program").write_bytes(_make_elf(
                rpath="$ORIGIN/../lib:${ORIGIN}/lib:$ORIGIN/home/build/lib",
                runpath="${ORIGIN}/${LIB}/$PLATFORM:relative/lib::",
            ))
            self.assertEqual(lint(root).findings, [])

    def test_lint_does_not_exempt_absolute_paths_containing_loader_tokens(self) -> None:
        """Keep developer and absolute prefixes actionable even with embedded tokens."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "program").write_bytes(_make_elf(
                rpath="/home/build/$LIB", runpath="/opt/vendor/${PLATFORM}",
            ))
            report = lint(root)
        self.assertEqual([finding.identity for finding in report.findings], [
            "runtime-search-path:/home/build/$LIB",
            "runtime-search-path:/opt/vendor/${PLATFORM}",
        ])

    def test_lint_signature_rules_accept_unavailable_elf_signatures(self) -> None:
        """Keep all signature rules silent for ELF programs, libraries, and PIE."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for file_type, interpreter, static_pie in (
                (2, False, False), (3, False, False),
                (3, True, False), (3, False, True),
            ):
                with self.subTest(file_type=file_type, interpreter=interpreter, static_pie=static_pie):
                    (root / "binary").write_bytes(_make_elf(
                        file_type=file_type, interpreter=interpreter, static_pie=static_pie,
                        runpath="$ORIGIN/../lib",
                    ))
                    report = lint(root)
                    self.assertIsNone(report.artifact.files[0].binary.signature)
                    self.assertEqual(report.findings, [])

    def test_lint_elf_symbol_policy(self) -> None:
        """Apply numeric limits and exact bans once per distinct declaration."""
        config = LintConfiguration(elf_symbol_versions=ElfSymbolVersionsSettings(
            maximum={"GLIBC": "2.17", "MY_LIB": "3.4.9", "GCC": "3.0"},
            forbidden=frozenset({"GLIBC_PRIVATE", "GCC_4"}),
            forbidden_namespaces=frozenset({"GCC"}),
        ))
        payload = _make_elf(requirements=(
            ("a.so", (("GLIBC_2.9", 0), ("GLIBC_2.17", 0), ("GLIBC_2.18", 0),
                      ("GLIBC_2.18", 0), ("GLIBC_2.19", 2), ("GLIBCXX_9", 0),
                      ("GLIBC_ABI_DT_RELR", 0), ("GLIBC_PRIVATE", 2), ("MY_LIB_3.4.15", 0),
                      ("GCC_4", 0), ("GCC_PRIVATE", 2), ("gcc_5", 0), ("GCCX_5", 0))),
            ("b.so", (("GLIBC_2.18", 0), ("GCC_5", 0))),
        ))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / "program").write_bytes(payload)
            self.assertEqual(lint(root).findings, [])
            report = lint(root, config=config)
        findings = report.findings
        self.assertEqual(len(findings), 7)
        self.assertEqual(len({f.identity for f in findings}), 7)
        self.assertTrue(all(f.severity == "warning" for f in findings))
        self.assertIn("GLIBC_2.18 from a.so", findings[0].message)
        self.assertIn("GLIBC_2.17", findings[0].message)
        self.assertIn("GLIBC_PRIVATE from a.so (weak)", findings[1].message)
        self.assertIn("MY_LIB_3.4.15", findings[2].message)
        self.assertIn("explicitly forbidden", findings[3].message)
        self.assertIn("forbidden namespace", findings[4].message)
        self.assertIn("GLIBC_2.18 from b.so", findings[5].message)
        self.assertIn("forbidden namespace", findings[6].message)

    def test_lint_symbol_baseline_and_cli(self) -> None:
        """Gate new violations and suppress vendor declarations on both sides."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old, new = root / "old", root / "new"
            for directory, version in ((old, "GLIBC_2.28"), (new, "GLIBC_2.34")):
                (directory / "vendor").mkdir(parents=True)
                payload = _make_elf(requirements=(
                    ("libc.so.6", ((version, 0), ("GLIBC_2.18", 0), ("GLIBC_2.18", 0))),
                ))
                (directory / "program").write_bytes(payload)
                (directory / "vendor" / "helper").write_bytes(payload)
            config = root / "policy.toml"
            config.write_text(
                '[rules.elf-symbol-versions]\nseverity = "error"\nmaximum.GLIBC = "2.17"\n'
                '[[ignore]]\nrule = "elf-symbol-versions"\npath = "vendor/**"\n',
                encoding="utf-8",
            )
            report = lint(new, config=config, baseline=old)
            baseline = report.baseline_comparison
            assert baseline is not None
            self.assertEqual(len(report.suppressed_findings), 2)
            self.assertEqual(len(report.baseline_suppressed_findings), 2)
            for items, version in ((baseline.new, "2.34"), (baseline.resolved, "2.28"),
                                   (baseline.existing, "2.18")):
                finding, = items
                self.assertEqual(finding.relative_path, Path("program"))
                self.assertIn("GLIBC_" + version, finding.message)
                self.assertEqual(finding.severity, "error")
            args = ["lint", str(new), "--config", str(config)]
            output = root / "report.json"
            self.assertEqual(main([*args, "--baseline", str(old), "-o", str(output)]), 1)
            data = json.loads(output.read_text(encoding="utf-8"))
            self.assertEqual(data["baseline"]["new"][0]["rule_id"], "elf-symbol-versions")
            self.assertIn("GLIBC_2.34", render_report(report, "text"))
            rows = list(csv.DictReader(io.StringIO(render_report(report, "csv"))))
            self.assertEqual(sum(row["category"] == "new" for row in rows), 1)
            self.assertEqual(main([*args, "--baseline", str(new), "-o", str(output)]), 0)
            config.write_text('[rules.elf-symbol-versions]\nmaximum.GLIBC = "2.17"', encoding="utf-8")
            self.assertEqual(main([*args, "--fail-on", "error", "-o", str(output)]), 0)
            self.assertEqual(main([*args, "--fail-on", "warning", "-o", str(output)]), 1)
            config.write_text('[rules.elf-symbol-versions]\nmaximum.GLIBC = 2.17', encoding="utf-8")
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                main(args)
            self.assertEqual(error.exception.code, 2)

    def test_elf_path_suppressions_and_baseline_identity(self) -> None:
        """Apply TOML exceptions to both artifacts and preserve identities across path tags."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old, new = root / "old", root / "new"
            for directory in (old, new):
                (directory / "vendor").mkdir(parents=True)
                (directory / "vendor" / "helper").write_bytes(_make_elf(runpath="/tmp/vendor/lib"))
            (old / "program").write_bytes(_make_elf(rpath="/home/build/lib"))
            (new / "program").write_bytes(_make_elf(runpath="/home/build/lib"))
            config = root / "config.toml"
            config.write_text(
                '[[ignore]]\nrule = "developer-runtime-search-path"\n'
                'path = "vendor/**"\nreason = "Approved vendor payload."\n',
                encoding="utf-8",
            )
            report = lint(new, baseline=old, config=config)
        comparison = report.baseline_comparison
        assert comparison is not None
        self.assertEqual(comparison.new, [])
        self.assertEqual(comparison.resolved, [])
        self.assertEqual(len(comparison.existing), 1)
        self.assertEqual(comparison.existing[0].identity, "runtime-search-path:/home/build/lib")
        self.assertEqual(len(report.suppressed_findings), 1)
        self.assertEqual(len(report.baseline_suppressed_findings), 1)
        self.assertEqual(report.suppressed_findings[0].ignore.reason, "Approved vendor payload.")
        self.assertEqual(report.suppressed_findings[0].finding.relative_path, Path("vendor/helper"))

    def test_elf_lint_cli_thresholds_settings_and_suppression_reports(self) -> None:
        """Gate active ELF path findings while honoring settings, exceptions, and baselines."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            payload, baseline = root / "payload", root / "baseline"
            for directory in (payload, baseline):
                (directory / "vendor").mkdir(parents=True)
                (directory / "vendor" / "helper").write_bytes(_make_elf(runpath="/home/vendor/lib"))
                (directory / "program").write_bytes(_make_elf(runpath="/opt/vendor/lib"))
            config = root / "config.toml"
            output = root / "lint.json"
            ignore = (
                '[[ignore]]\nrule = "developer-runtime-search-path"\n'
                'path = "vendor/helper"\nreason = "Approved vendor tool."\n'
            )
            for settings, arguments, expected in (
                ("", [], 0),
                ("", ["--fail-on", "warning"], 1),
                ("", ["--fail-on", "never"], 0),
                ('[rules.absolute-runtime-search-path]\nseverity = "error"\n', [], 1),
                ('[rules.absolute-runtime-search-path]\nenabled = false\n', ["--fail-on", "warning"], 0),
                ("", ["--baseline", str(baseline), "--fail-on", "warning"], 0),
            ):
                with self.subTest(settings=settings, arguments=arguments):
                    config.write_text(settings + ignore, encoding="utf-8")
                    self.assertEqual(main([
                        "lint", str(payload), "--config", str(config), "-o", str(output), *arguments,
                    ]), expected)
                    data = json.loads(output.read_text(encoding="utf-8"))
                    self.assertEqual(len(data["suppressed_findings"]), 1)
                    self.assertEqual(data["suppressed_findings"][0]["ignore"]["reason"], "Approved vendor tool.")

    def test_symbol_versions_in_inspect_reports(self) -> None:
        """Round-trip names, flags and duplicates through all inspect CLI formats."""
        library = 'lib,"é".so'
        payload = _make_elf(requirements=(
            (library, (("CUSTOM_2", 2), ("CUSTOM_2", 2))),
            ("libc.so.6", (("GLIBC_PRIVATE", 0),)),
        ))
        expected = [
            {"library": library, "version": "CUSTOM_2", "weak": True},
            {"library": library, "version": "CUSTOM_2", "weak": True},
            {"library": "libc.so.6", "version": "GLIBC_PRIVATE", "weak": False},
        ]
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            archive = root / "release.zip"
            with zipfile.ZipFile(archive, "w") as stream:
                stream.writestr("program", payload)
                stream.writestr("unversioned", _make_elf())
                stream.writestr("broken", b"\x7fELF")
            outputs = {}
            for extension in ("txt", "json", "csv"):
                path = root / f"report.{extension}"
                self.assertEqual(main(["inspect", str(archive), "-o", str(path)]), 0)
                outputs[extension] = path.read_text(encoding="utf-8")

        lines = [line.strip() for line in outputs["txt"].splitlines() if "Symbol version:" in line]
        self.assertEqual(lines, [
            f"Symbol version: {library} | CUSTOM_2 | weak",
            f"Symbol version: {library} | CUSTOM_2 | weak",
            "Symbol version: libc.so.6 | GLIBC_PRIVATE",
        ])
        data = json.loads(outputs["json"])
        self.assertEqual(data["schema_version"], 2)
        binaries = {file["relative_path"]: file["binary"] for file in data["artifact"]["files"]}
        field = "symbol_version_requirements"
        self.assertEqual(binaries["program"][field], expected)
        self.assertIs(binaries["program"][field][0]["weak"], True)
        self.assertIs(binaries["program"][field][-1]["weak"], False)
        self.assertEqual(binaries["unversioned"][field], [])
        self.assertIsNone(binaries["broken"])
        cells = {row["relative_path"]: row[field] for row in csv.DictReader(io.StringIO(outputs["csv"]))}
        self.assertEqual(json.loads(cells["program"]), expected)
        self.assertEqual(cells["unversioned"], "[]")
        self.assertEqual(cells["broken"], "")

    def test_loader_metadata_in_artifact_reports(self) -> None:
        """Preserve loader metadata in Python, text, JSON, and CSV for directory and ZIP inputs."""
        payload = _make_elf(
            dependencies=("libsample.so.2",), interpreter=True,
            rpath="$ORIGIN/old", runpath="$ORIGIN/new:", soname="libidentity.so.1",
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "payload"
            directory.mkdir()
            (directory / "program").write_bytes(payload)
            archive = root / "release.zip"
            with zipfile.ZipFile(archive, "w") as stream:
                stream.writestr("program", payload)
            for source in (directory, archive):
                with self.subTest(source=source):
                    report = inspect(source)
                    text = render_report(report, "text")
                    self.assertIn("RPATH: $ORIGIN/old", text)
                    self.assertIn("RUNPATH: $ORIGIN/new", text)
                    self.assertIn("Interpreter: /lib/test-loader.so", text)
                    self.assertIn("Library name: libidentity.so.1", text)
                    self.assertIn("Dependency: libsample.so.2 | required", text)
                    data = json.loads(render_report(report, "json"))["artifact"]["files"][0]["binary"]
                    self.assertEqual(data["runtime_search_paths"], ["$ORIGIN/old"])
                    self.assertEqual(data["runtime_run_paths"], ["$ORIGIN/new", ""])
                    self.assertEqual(data["interpreter"], "/lib/test-loader.so")
                    self.assertEqual(data["library_name"], "libidentity.so.1")
                    rows = list(csv.DictReader(io.StringIO(render_report(report, "csv"))))
                    self.assertEqual(json.loads(rows[0]["runtime_search_paths"]), data["runtime_search_paths"])
                    self.assertEqual(json.loads(rows[0]["runtime_run_paths"]), data["runtime_run_paths"])
                    self.assertEqual(json.loads(rows[0]["dependencies"]), data["dependencies"])
                    self.assertEqual(rows[0]["interpreter"], data["interpreter"])
                    self.assertEqual(rows[0]["library_name"], data["library_name"])

    def test_compare_symbol_requirements_in_cli_reports(self) -> None:
        """Show only removed and added requirements in text and JSON reports."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old, new = root / "old", root / "new"
            old.mkdir()
            new.mkdir()
            for directory, version in ((old, "GLIBC_2.9"), (new, "GLIBC_2.17")):
                (directory / "program").write_bytes(_make_elf(
                    dependencies=("libc.so.6",),
                    requirements=(("libc.so.6", (("GLIBC_2.2.5", 0), (version, 2))),),
                ))
            for extension in ("json", "txt"):
                output = root / f"compare.{extension}"
                self.assertEqual(main(["compare", str(old), str(new), "-o", str(output)]), 0)
            data = json.loads((root / "compare.json").read_text(encoding="utf-8"))
            text = (root / "compare.txt").read_text(encoding="utf-8")
        self.assertEqual(data["schema_version"], 2)
        change, = data["semantic_differences"]
        self.assertEqual(change["field"], "Symbol version requirement changes")
        self.assertIn(change["field"], text)
        self.assertIn(f"{change['old_value']} -> {change['new_value']}", text)
        for side, version in (("old_value", "GLIBC_2.9"), ("new_value", "GLIBC_2.17")):
            self.assertEqual(json.loads(change[side]), [
                {"library": "libc.so.6", "version": version, "weak": True},
            ])

    def test_compare_maximum_symbol_version(self) -> None:
        """Expose a numeric decrease alongside the raw change in both report formats."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old, new = root / "old", root / "new"
            for directory, version in ((old, "GLIBC_2.17"), (new, "GLIBC_2.9")):
                directory.mkdir()
                (directory / "program").write_bytes(_make_elf(
                    requirements=(("libc.so.6", ((version, 0), ("GLIBC_2.34", 2))),),
                ))
            report = compare(old, new)
            text = render_report(report, "text")
            output = root / "compare.json"
            self.assertEqual(main(["compare", str(old), str(new), "-o", str(output)]), 0)
            data = json.loads(output.read_text(encoding="utf-8"))
        self.assertIn("program | Maximum symbol version (GLIBC): 2.17 -> 2.9", text)
        self.assertEqual(data["schema_version"], 2)
        raw, maximum = data["semantic_differences"]
        self.assertEqual(raw["field"], "Symbol version requirement changes")
        self.assertEqual(maximum["field"], "Maximum symbol version (GLIBC)")
        self.assertEqual((maximum["old_value"], maximum["new_value"]), ("2.17", "2.9"))
        self.assertIsNone(maximum["severity"])

    def test_compare_reordered_symbol_requirements(self) -> None:
        """Keep byte changes separate from group order, entry order and duplicates."""
        first = ("a.so", (("A_1", 0), ("A_2", 2)))
        second = ("b.so", (("B_1", 0),))
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old, new = root / "old", root / "new"
            old.mkdir()
            new.mkdir()
            (old / "program").write_bytes(_make_elf(requirements=(first, second)))
            (new / "program").write_bytes(_make_elf(requirements=(
                second, ("a.so", (("A_2", 2), ("A_1", 0), ("A_1", 0))),
            )))
            report = compare(old, new)
        self.assertEqual(report.comparison.changed, [Path("program")])
        self.assertEqual(report.comparison.semantic_differences, [])

    def test_compare_elf_loader_changes_in_python_and_cli_reports(self) -> None:
        """Compare real ELF declarations through directory and ZIP operations and CLI reports."""
        old_payload = _make_elf(
            dependencies=("liba.so.1", "libb.so.1"),
            rpath="$ORIGIN/lib:", interpreter="/lib/old-loader.so", soname="libold.so.1",
        )
        new_payload = _make_elf(
            dependencies=("libb.so.1", "liba.so.1"),
            runpath="$ORIGIN/lib:", interpreter="/lib/new-loader.so", soname="libnew.so.2",
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old, new = root / "old", root / "new"
            old.mkdir()
            new.mkdir()
            (old / "program").write_bytes(old_payload)
            (new / "program").write_bytes(new_payload)
            archive = root / "release.zip"
            with zipfile.ZipFile(archive, "w") as stream:
                stream.writestr("program", new_payload)
            for current in (new, archive):
                with self.subTest(current=current):
                    report = compare(old, current)
                    self.assertEqual(report.comparison.changed, [Path("program")])
                    differences = report.comparison.semantic_differences
                    self.assertEqual([item.field for item in differences], [
                        "Dynamic dependencies", "RPATH", "RUNPATH", "Interpreter", "Library name",
                    ])
                    by_field = {item.field: item for item in differences}
                    self.assertEqual(json.loads(by_field["Dynamic dependencies"].new_value), ["libb.so.1", "liba.so.1"])
                    self.assertEqual(json.loads(by_field["RPATH"].old_value), ["$ORIGIN/lib", ""])
                    self.assertEqual(json.loads(by_field["RPATH"].new_value), [])
                    self.assertEqual(json.loads(by_field["RUNPATH"].old_value), [])
                    self.assertEqual(json.loads(by_field["RUNPATH"].new_value), ["$ORIGIN/lib", ""])
                    text = render_report(report, "text")
                    self.assertIn("RPATH", text)
                    self.assertIn("RUNPATH", text)
                    self.assertIn("/lib/new-loader.so", text)
                    self.assertIn("libnew.so.2", text)
                    output = root / "compare.json"
                    self.assertEqual(main(["compare", str(old), str(current), "-o", str(output)]), 0)
                    data = json.loads(output.read_text(encoding="utf-8"))
                    self.assertEqual(data["changed"], ["program"])
                    self.assertEqual([item["field"] for item in data["semantic_differences"]],
                                     [item.field for item in differences])
                    self.assertTrue(all(item["severity"] is None for item in data["semantic_differences"]))

    def test_compare_elf_empty_path_tags_and_identical_inputs(self) -> None:
        """Distinguish empty path elements from missing tags and avoid changes for identical ELF."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old, new = root / "old", root / "new"
            old.mkdir()
            new.mkdir()
            (old / "program").write_bytes(_make_elf())
            (new / "program").write_bytes(_make_elf(rpath="", runpath=""))
            report = compare(old, new)
            self.assertEqual(
                [(item.field, item.old_value, item.new_value) for item in report.comparison.semantic_differences],
                [("RPATH", "[]", '[""]'), ("RUNPATH", "[]", '[""]')],
            )
            same = compare(new, new)
            self.assertEqual(same.comparison.unchanged, [Path("program")])
            self.assertEqual(same.comparison.semantic_differences, [])

    def test_compare_elf_parse_failures_remain_diagnostics(self) -> None:
        """Do not reinterpret an unreadable ELF as removal of its loader declarations."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old, new = root / "old", root / "new"
            old.mkdir()
            new.mkdir()
            (old / "program").write_bytes(_make_elf(
                runpath="$ORIGIN/lib", soname="libsample.so.1",
                requirements=(("a.so", (("A_1", 0),)),),
            ))
            (new / "program").write_bytes(b"\x7fELF")
            report = compare(old, new)
        self.assertEqual(report.comparison.changed, [Path("program")])
        self.assertEqual(report.comparison.semantic_differences, [])
        self.assertEqual(report.old_artifact.binary_diagnostics, [])
        self.assertEqual(report.new_artifact.binary_diagnostics[0].format, "ELF")

    def test_non_elf_does_not_call_parser(self) -> None:
        """Do not infer ELF from a filename or an incomplete magic prefix."""
        with patch("whatyouship.binary.elf.lief.ELF.parse") as parser:
            for payload in (b"", b"\x7fEL", b"plain text", b"MZ", b"\xcf\xfa\xed\xfe"):
                self.assertIsNone(ElfInspector().inspect(payload))
            with tempfile.TemporaryDirectory() as temporary:
                path = Path(temporary) / "fake.so"
                path.write_bytes(b"plain text")
                self.assertIsNone(ElfInspector().inspect(path))
        parser.assert_not_called()

    def test_malformed_identification_and_truncated_headers(self) -> None:
        """Turn confidently recognized but incomplete ELF files into diagnostics."""
        payload = _make_elf()
        candidates = [payload[:size] for size in (4, 15, 16, 51, 63)]
        for position, value in ((4, 0), (4, 3), (5, 0), (5, 3), (6, 0)):
            malformed = bytearray(payload)
            malformed[position] = value
            candidates.append(bytes(malformed))
        for candidate in candidates:
            with self.subTest(candidate=candidate), self.assertRaises(BinaryAnalysisError) as raised:
                ElfInspector().inspect(candidate)
            self.assertEqual(raised.exception.binary_format, "ELF")
            self.assertTrue(raised.exception.reason)

    def test_parser_failures_are_normalized(self) -> None:
        """Isolate expected LIEF failures while preserving unexpected defects."""
        for error in (RuntimeError("broken"), ValueError("invalid")):
            with self.subTest(error=error), patch("whatyouship.binary.elf.lief.ELF.parse", side_effect=error):
                with self.assertRaises(BinaryAnalysisError):
                    ElfInspector().inspect(_make_elf())
        with patch("whatyouship.binary.elf.lief.ELF.parse", return_value=None):
            with self.assertRaisesRegex(BinaryAnalysisError, "LIEF could not parse"):
                ElfInspector().inspect(_make_elf())
        with patch("whatyouship.binary.elf.lief.ELF.parse", side_effect=TypeError("defect")):
            with self.assertRaises(TypeError):
                ElfInspector().inspect(_make_elf())

    def test_directory_zip_reports_and_lint(self) -> None:
        """Expose ELF metadata and diagnostics through normal artifact operations."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / "payload"
            directory.mkdir()
            (directory / "program").write_bytes(_make_elf())
            (directory / "broken").write_bytes(b"\x7fELF")
            archive = root / "release.zip"
            with zipfile.ZipFile(archive, "w") as stream:
                stream.writestr("program", _make_elf())
                stream.writestr("broken", b"\x7fELF")
            for source in (directory, archive):
                with self.subTest(source=source):
                    report = inspect(source)
                    self.assertIsNone(report.artifact.files[0].binary)
                    self.assertEqual(report.artifact.files[1].binary.format, "ELF")
                    self.assertEqual(report.artifact.binary_diagnostics[0].format, "ELF")
                    self.assertIn("ELF", render_report(report, "text"))
                    data = json.loads(render_report(report, "json"))
                    self.assertEqual(data["artifact"]["files"][1]["binary"]["architecture"], "x86_64")
                    self.assertIn("ELF,x86_64,executable", render_report(report, "csv"))
                    self.assertEqual(lint(source).findings, [])

    def test_archive_version_policy_and_comparison(self) -> None:
        """Track a raised ABI requirement from ZIP to TAR at the same payload path."""
        def program(version: str) -> bytes:
            """Build an ELF with a fixed dependency and a variable version.

            :param version: Required version identifier.
            :returns: Sectionless ELF payload.
            """
            return _make_elf(
                dependencies=("libc.so.6",),
                requirements=(("libc.so.6", ((version, 0), ("GLIBC_PRIVATE", 2))),),
            )

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            old, new = root / "old.zip", root / "new.tar"
            with zipfile.ZipFile(old, "w") as archive:
                archive.writestr("bin/program", program("GLIBC_2.17"))
            payload = program("GLIBC_2.34")
            with tarfile.open(new, "w") as archive:
                entry = tarfile.TarInfo("bin/program")
                entry.size = len(payload)
                archive.addfile(entry, io.BytesIO(payload))
            policy = root / "policy.toml"
            policy.write_text(
                '[rules.elf-symbol-versions]\nforbidden = ["GLIBC_PRIVATE"]\n'
                'maximum.GLIBC = "2.17"\n', encoding="utf-8",
            )
            report = lint(new, baseline=old, config=policy)
            changes = compare(old, new).comparison.semantic_differences
        self.assertEqual(report.artifact.binary_diagnostics, [])
        baseline = report.baseline_comparison
        assert baseline is not None
        added, = baseline.new
        existing, = baseline.existing
        self.assertEqual(added.relative_path, Path("bin") / "program")
        self.assertIn("GLIBC_2.34", added.message)
        self.assertIn("GLIBC_PRIVATE", existing.message)
        self.assertEqual(baseline.resolved, [])
        self.assertEqual([item.field for item in changes], [
            "Symbol version requirement changes", "Maximum symbol version (GLIBC)",
        ])
        self.assertEqual((changes[1].old_value, changes[1].new_value), ("2.17", "2.34"))

    def test_msi_payloads_receive_elf_analysis(self) -> None:
        """Analyze ELF payloads through MSI's specialized file traversal too."""
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "release.msi"
            source.write_bytes(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1")
            payload = root / "program"
            payload.write_bytes(_make_elf(requirements=(("lib.so", (("ABI_1", 2),)),)))
            cached = SimpleNamespace(relative_path=Path("program"), payload_path=payload,
                                     size_bytes=payload.stat().st_size, sha256="digest")
            with (
                patch("whatyouship.inspectors.msi.MsiPayloadCache.load_or_populate", return_value=[cached]),
                patch("whatyouship.inspectors.msi.MsiSignatureInspector.inspect", return_value=ArtifactSignature()),
                patch("whatyouship.inspectors.msi.MsiScopeInspector.inspect", return_value=InstallationScope("per-user")),
            ):
                report = MsiInspector().inspect(source)
                self.assertEqual(report.files[0].binary.format, "ELF")
                self.assertEqual(report.files[0].binary.symbol_version_requirements,
                                 (SymbolVersionRequirement("lib.so", "ABI_1", True),))
                payload.write_bytes(b"\x7fELF")
                report = MsiInspector().inspect(source)
                self.assertIsNone(report.files[0].binary)
                self.assertEqual(report.binary_diagnostics[0].format, "ELF")

    def test_analysis_stays_quiet(self) -> None:
        """Keep successful parsing and recognized failures out of console output."""
        output, errors = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(output), contextlib.redirect_stderr(errors):
            ElfInspector().inspect(_make_elf())
            with self.assertRaises(BinaryAnalysisError):
                ElfInspector().inspect(b"\x7fELF")
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(errors.getvalue(), "")
