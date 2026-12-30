# Changelog

All notable user-facing changes to WhatYouShip are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and version numbers follow [PEP 440](https://peps.python.org/pep-0440/).

## [Unreleased]

## [1.1.0] - 2026-12-30

### Added

- `inspect` now reports ELF symbol version requirements, including the library, original version identifier, and weak flag. The Python API exposes them through `BinaryMetadata.symbol_version_requirements`. Text reports list each declaration, JSON schema v2 adds a `symbol_version_requirements` array to binary objects, and CSV appends a column of the same name.
- ELF inspection supports version requirements without section headers and reports incomplete or inconsistent requirement tables through `binary_diagnostics`.
- `compare` now reports added and removed requirements per ELF file, including changes to the library or weak flag. It ignores declaration order and exact duplicates. It also reports changes to the highest non-weak numeric version for `GLIBC`, `GLIBCXX`, `CXXABI`, `GCC`, and `OPENSSL`.
- The new `elf-symbol-versions` lint rule accepts numeric limits, exact identifier bans, and namespace bans through TOML or `ElfSymbolVersionsSettings`. Numeric limits apply to non-weak requirements. Explicit bans also apply to weak requirements. No ABI restrictions apply by default.

### Changed

- The default `build-artifact-extension` rule now also reports `.exp`, `.pch`, `.ipch`, `.idb`, and `.gch` files and directories. Projects using the default list may see additional findings.
- Documented the backward compatibility guarantee for the public Python API starting with version 1.0.0. Clarified the scope of release artifact analysis and how TAR and RPM inspection preserves POSIX file modes.

## [1.0.0] - 2026-12-09

### Added

- Added an explicit 7-Zip RPM backend with file-backed payload decompression, safe newc/crc CPIO conversion, POSIX modes, symbolic-link metadata, hard-link resolution, and independent `rpm-7zip/v1` caching. The internal `RpmInspector` accepts `backend="7zip"`; CLI and high-level operations continue to use `rpm2archive`.

- Added RPM inspection, linting, and comparison through `rpm2archive`, with safe TAR payload extraction, original POSIX file modes, symbolic-link metadata, hard-link payload resolution, and the `rpm-rpm2archive/v1` cache namespace. RPM extraction requires `rpm2archive` in `PATH`.

- Added cross-platform TAR inspection, linting, and comparison with gzip/xz/bzip2 support, safe extraction, symbolic-link metadata, hard-link payload resolution, and the `tar/v1` cache namespace. Original POSIX file modes are included in reports and compared when available on both inputs.

- Added ELF release comparison for separate RPATH/RUNPATH, interpreter, SONAME, and all binary-kind transitions, with ordered dependency and path values that retain duplicates and empty elements.

- Extended runtime search path lint rules to ELF RUNPATH as well as RPATH, with duplicate paths reported once per binary and stable finding identities across both tags.

- Added ELF loader metadata: required libraries, separate RPATH and RUNPATH lists, interpreter, and SONAME library identity, exposed through Python, text, JSON, and appended CSV columns.

- Added cross-platform basic ELF analysis for artifact contents, including architecture, executable/library classification with PIE support, and diagnostics for recognized parsing failures.

- Added targeted lint exceptions through TOML `[[ignore]]` tables or typed `IgnoreSettings`, with exact paths, portable `*`/`**` patterns, and optional reasons. Suppressed findings remain separately visible in text, JSON, CSV, and Python reports and are excluded from CI gating and baseline classification.

## [0.1.0b3] - 2026-10-18

### Added

- Added cryptographic signature verification for Mach-O binaries and macOS application bundles, plus deeper DMG signature verification with actionable diagnostics when complete verification is unavailable.
- Added lint rules for invalid or untrusted binary and application signatures, unsigned application bundles, incompatible bundled architectures, and non-portable Mach-O runtime search paths.
- Added a high-level Python API for `inspect`, `lint`, and `compare`, with structured reports, path-like inputs, and a public exception hierarchy.
- Added comprehensive Sphinx documentation for installation, workflows, configuration, reports, the Python API, and project architecture, with Read the Docs integration.

### Changed

- Extended Mach-O inspection with dynamic-library versions and slice-specific dependency metadata, and marked increased minimum OS requirements as comparison warnings.
- Reported recognized PE and Mach-O analysis failures as diagnostics instead of silently omitting their metadata, and improved external-tool errors with platform-specific installation guidance.

### Fixed

- Prevented false missing-library findings when resolving Mach-O dependencies in application bundles extracted from DMG images.
- Improved cache cleanup around inaccessible entries and hardened normalized DMG cache validation against incomplete or changed content.

## [0.1.0b2] - 2026-10-03

### Added

- Added native macOS and cross-platform 7-Zip backends for inspecting DMG images, including license, signature, and symbolic-link metadata where available.
- Added thin and universal Mach-O analysis for architectures, deployment targets, dependencies, runtime search paths, signatures, Hardened Runtime, and entitlements.
- Added macOS application bundle inspection with structural, dependency, and debug-entitlement lint checks.
- Added commands for inspecting and selectively clearing the persistent artifact cache.

### Changed

- Made extraction caches temporary by default and required explicit `--cache` opt-in for persistent reuse.

### Fixed

- Improved Windows report portability and handling of HFS private directories in extracted DMG images.

## [0.1.0b1] - 2026-09-26

### Added

- Introduced `inspect`, `lint`, and `compare` workflows for directories, MSI packages, ZIP archives, NSIS installers, and Inno Setup installers.
- Added PE metadata and Authenticode inspection, semantic binary comparison, and static MSI installation-scope analysis.
- Added configurable lint rules, baseline classification, and CI-oriented `--fail-on` exit behavior.
- Added text, JSON, and CSV reports plus content-addressed extraction caching.

### Fixed

- Corrected baseline finding matching, common per-machine MSI shortcut false positives, and transient Windows cache promotion failures.

## Initial development - 2026-09-20

- Established the Python package, CLI foundation, project conventions, licensing, and test layout that became the first beta.

[Unreleased]: https://github.com/nikolay-larin-b/whatyouship/compare/v1.1.0...HEAD
[1.1.0]: https://github.com/nikolay-larin-b/whatyouship/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/nikolay-larin-b/whatyouship/compare/v0.1.0b3...v1.0.0
[0.1.0b3]: https://github.com/nikolay-larin-b/whatyouship/compare/v0.1.0b2...v0.1.0b3
[0.1.0b2]: https://github.com/nikolay-larin-b/whatyouship/compare/v0.1.0b1...v0.1.0b2
[0.1.0b1]: https://github.com/nikolay-larin-b/whatyouship/releases/tag/v0.1.0b1
