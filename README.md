# WhatYouShip

**Know what you ship. Know what you install.**

WhatYouShip is an open-source release artifact linter. It analyzes the finished
software package that users actually receive—not the source tree or build
configuration. Use it to inspect release contents, apply release-quality rules,
and compare two releases.

Supported top-level artifacts are Windows MSI packages, macOS DMG images, RPM
packages, NSIS installers, Inno Setup installers, ZIP and TAR archives, and
directories.
WhatYouShip also analyzes PE, Mach-O, and ELF binaries and macOS application bundles
inside those artifacts when the required metadata and platform tools are
available.

## Installation

WhatYouShip requires Python 3.11 or newer.

```console
python -m pip install whatyouship
```

Some formats require external extraction tools. See the
[installation and requirements guide](https://whatyouship.readthedocs.io/en/stable/getting-started/installation.html)
for the platform matrix.

## Quick examples

```console
whatyouship inspect release.msi
whatyouship inspect release.dmg
whatyouship inspect release.rpm
whatyouship lint release.msi
whatyouship lint release.msi --baseline previous.msi
whatyouship compare previous.msi release.msi
whatyouship lint release.msi --baseline previous.msi -o lint.json
```

The RPM example requires `rpm2archive` in `PATH`.

WhatYouShip can identify suspicious build artifacts, unsigned or invalidly
signed binaries and packages where verification is supported, malformed macOS
application bundles, incompatible bundled architectures, non-portable runtime
search paths, inconsistent MSI installation scope, and missing supported
license metadata. Comparison covers file changes and semantic changes such as
versions, architectures, dependencies, ELF symbol version requirements,
signatures, bundles, links, and MSI scope.

The high-level Python API returns the same structured operation results:

```python
from whatyouship.operations import inspect, lint, compare

inspection = inspect("release.msi")
lint_report = lint("release.msi", baseline="previous.msi")
comparison = compare("previous.msi", "release.msi")
```

The documented Python API is stable starting with the first release.
Subsequent releases preserve backward compatibility.

## Documentation

- [Quick Start](https://whatyouship.readthedocs.io/en/stable/getting-started/quick-start.html)
- [User Guide](https://whatyouship.readthedocs.io/en/stable/user-guide/inspecting-artifacts.html)
- [CLI and lint-rule reference](https://whatyouship.readthedocs.io/en/stable/reference/cli.html)
- [Python API](https://whatyouship.readthedocs.io/en/stable/python-api/index.html)
- [Architecture and development](https://whatyouship.readthedocs.io/en/stable/development/architecture-overview.html)
- [Changelog](https://whatyouship.readthedocs.io/en/stable/changelog.html)

WhatYouShip is a release linter, not an MSI validator, SBOM generator,
security scanner, or general-purpose dependency analyzer. Detailed platform
limitations, report contracts, cache behavior, and contribution guidance live
in the documentation.

## License

MIT
