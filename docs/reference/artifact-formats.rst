.. _artifact-formats:

Artifact formats
================

.. list-table:: Top-level artifacts
   :header-rows: 1

   * - Format
     - Detection and extraction
     - Important limitations
   * - Directory
     - Existing directory; traversed directly
     - No outer signature, installation scope, or license metadata
   * - MSI
     - MSI signature; extracted with ``pymsi``
     - Outer Authenticode verification is Windows-only
   * - ZIP
     - ZIP signature; safely extracted with the standard library
     - Represents archived layout, not installer behavior
   * - NSIS EXE
     - NSIS markers; extracted by 7-Zip
     - Requires ``7z``/``7zz``; payload paths are approximate
   * - TAR
     - TAR suffix; validated and read with the standard library
     - gzip/xz/bzip2 supported; links and file modes retained as metadata
   * - RPM
     - RPM suffix and magic; ``rpm2archive`` by default, explicit 7-Zip backend
     - Extractor required; package signatures and dependencies are not analyzed
   * - Inno Setup EXE
     - Inno markers; extracted by ``innoextract``
     - Payload paths are approximate
   * - DMG
     - ``hdiutil`` on macOS; 7-Zip on Linux/Windows
     - Platform-dependent metadata and filesystem support

All extracted trees receive shared file hashing, PE/Mach-O/ELF, symbolic-link, and
macOS application-bundle analysis. Persistent cache namespaces are ``msi/v1``,
``zip/v1``, ``tar/v1``, ``rpm-rpm2archive/v1``, ``rpm-7zip/v1``,
``nsis/v1``, ``inno/v1``, native ``dmg/v1``, and
``dmg-7zip/v2``. See :ref:`cache-management` for policy.

MSI
---

MSI extraction and table-based installation-scope analysis are
platform-independent. Scope is classified as ``per-user``, ``per-machine``,
``dual-purpose``, or ``ambiguous`` and includes concrete conflicts. This is
static analysis: runtime conditions, transforms, and user choices may change
the actual installation. Extracted paths model target layout.

The inference reads the ``Property``, ``Directory``, ``Registry``,
``Component``, ``Shortcut``, and explicit scope-setting ``CustomAction``
tables. ``ALLUSERS=2``, context-aware folders, and redirected registry roots
are valid dual-purpose signals. HKCU KeyPaths used by components with
non-advertised shortcuts are accepted in per-machine packages. Conditional
components and runtime directory properties cannot always be resolved.

On Windows, the package's Authenticode signature is verified through the
system API. On Linux and macOS, package verification is unsupported rather
than interpreted as unsigned. Embedded PE payload files are still analyzed on
all supported hosts.

TAR
---

Supported suffixes are ``.tar``, ``.tar.gz``/``.tgz``, ``.tar.xz``/``.txz``,
and ``.tar.bz2``/``.tbz``/``.tbz2``, matched case-insensitively. Compression
is identified from the source bytes and the TAR structure is validated while
reading. USTAR, GNU, and PAX headers are supported. No third-party Python
packages, native archive tools, or installation steps are required. Zstandard
is not supported, keeping behavior consistent across Python 3.11 and later.

Regular files receive shared binary analysis. Symbolic links, including
external or dangling targets, are retained as metadata and are never created
on the host. Hard links must resolve to regular files inside the archive;
forward references and chains are supported and normalized to independent
file contents with the target file's mode. Hard-link identity is not retained.

Original regular-file POSIX permission bits are exposed as ``posix_mode`` on
every host and compared when both sides provide this metadata. They are not
applied to temporary files. Ownership, directory permission metadata, ACLs,
and extended attributes are not restored or reported. Native filesystem mode
validation for application bundles is not enabled for this extracted tree.

Unsafe paths, conflicting entries, paths through archive links, special files
such as devices or FIFOs, and unresolved/cyclic hard links are rejected. Names
that alias Windows devices or cannot be represented portably are rejected on
all hosts. Leading ``./`` and root directory entries are accepted. Extraction
does not use ``extractall`` and has the same policy across supported Python
versions. Compressed streams are read to completion to validate their trailers.

RPM
---

Files with a case-insensitive ``.rpm`` suffix must have RPM magic bytes.
The default backend requires ``rpm2archive`` in ``PATH`` on a cache miss.
It reads the package through standard input and writes an uncompressed TAR
payload to temporary storage. Supported RPM versions and compression methods
depend on the installed tool.

An explicit 7-Zip backend is available through the internal inspector:
``RpmInspector(backend="7zip").inspect(Path("release.rpm"))``. It requires
``7zz``, ``7z``, or ``7z.exe`` in ``PATH`` and uses 7-Zip to unwrap RPM and
decompress gzip, xz, bzip2, or zstd payloads. Uncompressed payloads are also
accepted. A portable adapter validates newc (``070701``) and crc (``070702``)
CPIO and converts it to TAR without creating archive-supplied filesystem paths.
CRC byte-sum checksums are verified. RPM's stripped ``07070X`` payload format
and other CPIO variants are unsupported by this backend. Compression support
also depends on the installed 7-Zip version.

Both backends use separate caches and return the same file/link model. The CLI
and high-level Python operations currently select ``rpm2archive``; automatic
selection and high-level backend options are not implemented. Extractor errors
do not trigger a retry through a different backend.

The converted payload uses the same safe extraction policy as TAR, preserving
regular-file permission bits and symbolic-link targets as metadata. Hard links
are resolved to independent file contents; their identity is not retained.
Paths such as ``usr/bin/program`` are relative to the installation filesystem
root. Package scripts are never executed and the package is never installed.
Only payload contents are listed: header-only ``%ghost`` entries and files
created by installation scripts are not included.

Files receive shared hashing, binary analysis, linting, and comparison. Package
signature verification is unsupported; package dependencies, script behavior,
ownership, extended attributes, and RPM-specific file flags are not reported.
Package license tags are not treated as embedded license agreements. Temporary
conversion archives are removed on both success and failure. The 7-Zip path
uses disk-backed compressed, CPIO, and TAR intermediates rather than loading
entire payloads into memory. Ambiguous CPIO hard-link groups with conflicting
modes, link counts, or multiple data records are rejected.

ZIP, NSIS, and Inno Setup
-------------------------

ZIP uses safe extraction and rejects paths escaping the extraction root. NSIS
requires 7-Zip (``7zz``, ``7z``, or ``7z.exe``). Inno Setup requires
``innoextract``. The two installer extractors expose a payload representation,
not an exact simulation of runtime installation paths or conditions. On
Windows, the outer executable's Authenticode signature is checked separately
from payload binary signatures.

DMG
---

On macOS, ``hdiutil`` verifies, normalizes when necessary, mounts read-only,
and detaches images. This path preserves native filesystem behavior and reads
software license agreement metadata. On Linux and Windows, 7-Zip extracts
supported single-volume HFS+/APFS images; encrypted or multi-volume images are
not supported. The fallback cannot promise resource forks, extended
attributes, native permissions, or license metadata, though available
symbolic-link information is retained.

DMG signature inspection reads embedded signing data. ``codesign`` is used on
macOS and ``rcodesign`` may be used elsewhere or as a fallback. Results can
include signer/team information and a stapled notarization ticket, but do not
perform Gatekeeper policy assessment or an online Apple notarization check.

Contained binaries
------------------

PE recognition validates the DOS ``MZ`` header, its ``e_lfanew`` offset, and
the ``PE\\0\\0`` signature. Recognized files can expose architecture, binary
kind, version information, and Authenticode status. Trust verification through
WinVerifyTrust is available on Windows; unavailable checks remain unknown.

Mach-O recognition uses thin and universal magic values. Analysis can expose
architectures, executable/library kind, minimum OS, dylib identity/version,
dependencies, runtime search paths, code-signature data, Hardened Runtime, and
entitlements. OpenSSL and macOS ``security`` may enrich CMS/trust information;
their absence is not a parse failure.

Universal results combine all slices. Dynamic-library and framework versions
come from ``LC_ID_DYLIB`` when slices agree. Signature verification checks
signed ranges and embedded special slots in each slice before optional CMS and
trust evaluation; mixed, ad-hoc, and certificate signatures remain distinct.

The Python API exposes ELF symbol version requirements from ``DT_VERNEED``
even when section headers are absent. Each declaration retains its library,
original identifier (including names such as ``GLIBC_PRIVATE``), and weak flag.
Versions provided by the file through ``DT_VERDEF`` are excluded. Requirements
alone cannot establish compatibility with a distribution or operating system.

ELF recognition uses the ``\\x7fELF`` magic and checks identification and header
completeness before parsing with LIEF. Analysis is host-independent and exposes
architecture and executable/library/other kind, including dynamic and static
PIE identification. Loader metadata includes DT_NEEDED dependencies in
declaration order, separate DT_RPATH and DT_RUNPATH lists, the PT_INTERP
interpreter, and the DT_SONAME library identity. ELF payloads are also analyzed inside MSI packages. No
compiler, external Linux tools, or binary execution is required. ELF signature
verification is unsupported; signature metadata remains unavailable rather
than unsigned. Loader tokens such as ``$ORIGIN``, ``${ORIGIN}``, ``$LIB``, and
``$PLATFORM`` are preserved without host expansion or dependency resolution.
Path order, duplicate entries, and empty colon-separated elements are retained.
An absent path tag is an empty tuple/list; a present empty tag contains one
empty element. Both path tags are reported even when RUNPATH would override
RPATH at runtime. Runtime search path lint rules inspect both declarations,
accept literal loader-relative paths, and report repeated paths only once per
binary. Comparison covers dependency declarations, separate RPATH and RUNPATH
lists, interpreter, library identity, architecture, and binary kind, preserving
declaration order, duplicates, empty path elements, and literal tokens.

Recognized but malformed PE, Mach-O, or ELF files produce :ref:`binary-diagnostics`
and do not abort the artifact. A matching ``.exe`` or ``.dll`` extension alone
does not establish a PE file.

Application bundles
-------------------

Directories named ``.app`` are inspected as macOS bundles. XML and binary
``Info.plist`` files are supported. WhatYouShip records identifiers, versions,
package type, minimum system version, and the main executable, then resolves
supported ``@rpath``, ``@loader_path``, and ``@executable_path`` dependencies
inside the bundle and checks architecture compatibility. Native ``codesign``
verification, including resource seals and Apple trust, is macOS-only; other
hosts report signature verification as unsupported, not invalid.

Bundle issues include required metadata and main-executable failures, a bundle
minimum system version below its executable's deployment target, missing
required bundled libraries, architecture-incompatible libraries, and—where
native verification is available—nested Mach-O code signed by a different
team. A native DMG mount also preserves the execute bit needed for executable
validation.

External tool installation is summarized in :ref:`installation-tools`.
