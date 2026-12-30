.. _comparing-releases:

Comparing releases
==================

Use ``compare`` when you need a release-to-release inventory and metadata
review rather than a policy decision:

.. code-block:: console

   $ whatyouship compare previous.msi release.msi

Paths are classified as added, removed, changed, or unchanged by relative path
and SHA-256 content. WhatYouShip also reports semantic changes where supported:
binary architecture, kind, file/product/minimum-OS versions, dependencies,
runtime search paths, Hardened Runtime, entitlements and signatures; app-bundle
metadata and signatures; symbolic-link targets; outer artifact signatures; and
MSI installation scope.

When both sides expose original POSIX file modes, a permission change appears
as a ``POSIX mode`` semantic difference with octal old/new values. A mode-only
change leaves the file in ``unchanged`` because that category compares content
hashes. Missing permission metadata on another input format is not interpreted
as a permission change.

ELF comparison includes architecture, executable/library/other kind,
DT_NEEDED dependencies, separate ``RPATH`` and ``RUNPATH`` fields,
``Interpreter`` (PT_INTERP), and ``Library name`` (DT_SONAME). Moving a path
from RPATH to RUNPATH produces two changes because the loader declarations
have different semantics. Loader tokens remain literal; dependency and path
declaration order and duplicates are significant.

For ELF dependencies and path lists, old/new values are JSON-array strings in
both text and JSON reports. This distinguishes no path tag (``[]``) from an
empty path element (``[""]``) and avoids ambiguity in names containing commas.
Interpreter and library-name additions/removals use ``unavailable`` for the
absent value. Loader metadata changes are informational and carry no automatic
regression severity or compare failure exit code.

For each ELF file present at the same path in both releases, ``compare``
reports ``Symbol version requirement changes``. The left side lists removed
requirements and the right side lists additions. For example, a file can
still depend on ``libc.so.6`` while replacing ``GLIBC_2.9`` with ``GLIBC_2.17``.
Any other requirements shared by both releases are omitted from this change.

Changing the library or switching between weak and required removes the old
declaration and adds the new one. Reordering requirements or repeating an
identical declaration can change the file hash without producing a semantic
difference. These changes carry no automatic warning or severity.

When the highest required numeric version changes, ``compare`` also shows
the previous and current maximum for that file. For example::

   program | Maximum symbol version (GLIBC): 2.9 -> 2.17
   program | Maximum symbol version (GLIBCXX): 3.4.15 -> 3.4.9

Each maximum covers all libraries in one ELF file and excludes weak
requirements. Both releases must have a non-weak numeric requirement in
the same namespace. The supported namespaces are ``GLIBC``, ``GLIBCXX``,
``CXXABI``, ``GCC`` and ``OPENSSL``. The suffix after the underscore must
consist entirely of dot-separated ASCII decimal components. Changes to
``GLIBC_PRIVATE``, ``CXXABI_TM_1`` and custom identifiers remain visible
in the declaration changes.

Components are compared numerically from left to right. Leading zeros
are ignored and an extra component sorts higher after an equal prefix,
so ``2.17.0`` exceeds ``2.17``. A higher maximum can help identify a change
in build requirements. It carries no automatic warning and cannot establish
compatibility with a particular operating system.

Some semantic differences carry a warning and severity. Examples include a
version downgrade, removal of a version, increased minimum OS, or a transition
from signed to unsigned. These annotations help review but are not lint
findings and do not introduce a compare failure exit code.

Diagnostics from the two inspections appear in separate old/new report
sections. WhatYouShip does not interpret a diagnostic appearing or disappearing
as a product semantic difference. Use JSON for automation; compare does not
support CSV. Exact fields are in :ref:`report-formats`.
