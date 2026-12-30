.. _inspecting-artifacts:

Inspecting artifacts
====================

``inspect`` answers a concrete question: what is present in the deliverable?
Point it at the same file or directory distributed to users, not a source or
build directory unless that directory itself is the release.

.. code-block:: console

   $ whatyouship inspect dist/product.zip
   $ whatyouship inspect dist/product.tar.xz
   $ whatyouship inspect dist/product.rpm

Every regular file receives a relative path, size, and SHA-256 content hash.
Recognized PE and Mach-O files add architecture, kind, version, dependency,
runtime-path, and signature metadata when available. Artifact-level data can
include an outer signature, MSI installation scope, DMG license agreement,
symbolic links, and macOS application bundles.

Recognized ELF files add architecture, executable/library/other kind, required
libraries, separate RPATH and RUNPATH lists, interpreter, and SONAME library
identity on every supported host. Text labels these as ``Dependency``,
``RPATH``, ``RUNPATH``, ``Interpreter``, and ``Library name``. Loader tokens
remain literal and libraries are not resolved against the host filesystem.
ELF signatures are not currently analyzed.

For each ELF symbol version requirement, ``inspect`` prints the library and
the original version identifier. A trailing ``weak`` marks a weak requirement::

   Symbol version: libc.so.6 | GLIBC_2.14
   Symbol version: libexample.so | EXAMPLE_1 | weak

Files without requirements produce no ``Symbol version`` lines. JSON and
CSV expose the declarations in ``symbol_version_requirements``. These
declarations alone cannot establish compatibility with a particular Linux
distribution.

TAR and RPM inputs also expose original regular-file POSIX modes,
independently of the analysis host. Text and CSV use octal values such as
``0755``; JSON uses an integer. Symbolic links are listed as metadata, while
archive hard links are represented as regular file contents. See
:ref:`artifact-formats` for limits.

Unknown is not unsigned
-----------------------

Signature state reflects what the current platform and tools can establish.
``unsupported`` or an unavailable value means no supported verifier produced a
result; it must not be interpreted as ``unsigned``. Likewise, static MSI scope
and extracted installer layouts cannot reproduce every runtime condition.

.. _inspection-diagnostics:

Diagnostics versus findings
---------------------------

A binary analysis diagnostic means a file was confidently recognized as PE,
Mach-O, or ELF but expected parsing failed. It records the relative path, format, and
reason. The file remains in the inventory with ``binary`` set to ``None``, and
analysis continues for other files.

Diagnostics describe incomplete analysis. Lint findings express a rule result
over successfully available metadata. Diagnostics therefore have no severity,
do not become findings, and do not affect ``lint --fail-on``. Review them when
completeness matters and retain JSON rather than CSV, because CSV omits them.

See :ref:`artifact-formats` for exact capabilities and
:ref:`report-formats` for output contracts.
