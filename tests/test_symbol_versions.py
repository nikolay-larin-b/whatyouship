# Copyright (c) 2026 Nikolay Larin
# SPDX-License-Identifier: MIT

"""Tests for numeric symbol version interpretation."""

import unittest

from whatyouship.symbol_versions import parse_numeric_version, symbol_version


class SymbolVersionTests(unittest.TestCase):
    """Check numeric ordering separately from namespace selection."""

    def test_numeric_components(self) -> None:
        """Order components numerically, preserving the number of components."""
        for lower, higher in (
            ("2.9", "2.17"), ("2.2.5", "2.3"), ("3.4.9", "3.4.15"),
            ("2.17", "2.17.0"), ("9" * 5000, "1" + "0" * 5000),
        ):
            with self.subTest(lower=lower):
                self.assertLess(parse_numeric_version(lower), parse_numeric_version(higher))
        self.assertEqual(parse_numeric_version("02.009"), parse_numeric_version("2.9"))
        self.assertEqual(str(parse_numeric_version("02.00.01")), "2.0.1")

    def test_strict_decimal_syntax(self) -> None:
        """Reject empty components, non-ASCII digits, signs and suffixes."""
        for value in ("", ".1", "1.", "2..3", " 1", "1\n", "+2", "-1", "２", "1.0a", "1,2"):
            with self.subTest(value=value):
                self.assertIsNone(parse_numeric_version(value))

    def test_exact_namespace(self) -> None:
        """Allow explicit custom prefixes without guessing a namespace."""
        self.assertEqual(symbol_version("MY_LIB_1.2", "MY_LIB"), parse_numeric_version("1.2"))
        for identifier in ("GLIBCXX_3.4", "glibc_2", "GLIBC_PRIVATE", "GLIBC_ABI_DT_RELR"):
            self.assertIsNone(symbol_version(identifier, "GLIBC"))
        self.assertIsNone(symbol_version("CXXABI_TM_1", "CXXABI"))
