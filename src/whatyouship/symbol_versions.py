# Copyright (c) 2026 Nikolay Larin
# SPDX-License-Identifier: MIT

"""Interpret numeric symbol versions independently of binary parsing."""

from dataclasses import dataclass


@dataclass(frozen=True, order=True)
class NumericVersion:
    """Compare decimal components by digit count and then by digits.

    :param components: Pairs of length and decimal digits without leading
        zeros, avoiding integer conversion limits on untrusted identifiers.
    """

    components: tuple[tuple[int, str], ...]

    def __str__(self) -> str:
        """Format the numeric suffix, retaining trailing zero components.

        :returns: Dot-separated decimal components.
        """
        return ".".join(digits for _, digits in self.components)


def parse_numeric_version(value: str) -> NumericVersion | None:
    """Parse a numeric suffix or a configured version limit.

    :param value: Dot-separated ASCII decimal components.
    :returns: Comparable version, or None for any other syntax.
    """
    components = []
    for part in value.split("."):
        if not part.isascii() or not part.isdecimal():
            return None
        digits = part.lstrip("0") or "0"
        components.append((len(digits), digits))
    return NumericVersion(tuple(components))


def symbol_version(identifier: str, namespace: str) -> NumericVersion | None:
    """Interpret a version only within an explicitly selected namespace.

    :param identifier: Complete symbol version identifier.
    :param namespace: Exact case-sensitive prefix before the separator.
    :returns: Numeric suffix, or None for unrelated or non-numeric names.
    """
    prefix = namespace + "_"
    if not identifier.startswith(prefix):
        return None
    return parse_numeric_version(identifier[len(prefix):])
