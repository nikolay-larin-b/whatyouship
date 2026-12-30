# Development guidance for WhatYouShip

WhatYouShip is an open-source Python tool for analyzing finished software release artifacts: what users actually receive and install. Its intended actions are `inspect`, `lint`, and `compare`. It is a release linter, not an MSI validator, SBOM generator, security scanner, or general-purpose dependency analyzer.

WhatYouShip supports Windows MSI and other release artifact formats. Keep the core independent of any specific format or operating system so that new formats can be added. Isolate format-specific and platform-specific handling, including external tool integrations, behind backends or adapters.

Development rules:

- Work in small, logical steps.
- Implement only functionality that has been explicitly requested.
- The documented Python API is stable starting with the first release. Subsequent releases must preserve backward compatibility.
- Add dependencies only when necessary; prefer the Python standard library when it is sufficient.
- Keep application and test code cross-platform across Windows, Linux, and macOS. Do not hard-code path separators, platform-specific filesystem locations, shell commands, or OS-specific behavior; use portable Python standard-library abstractions such as `pathlib`, `tempfile`, and `os` instead. Isolate unavoidable platform-specific code behind adapters and explicitly mark or skip platform-specific tests.
- Communication with the user may be in Russian.
- Write all project code, comments, docstrings, README content, documentation, error messages, and other user-facing project text in English.
- Keep `README.md` concise. Focus on the project overview, installation, and a few quick examples. Put specialized examples and technical details in the Sphinx documentation.
- In `README.md` and the documentation, prioritize platforms in this order when presenting features, artifact formats, examples, and use cases: Windows → macOS → Linux.
- Use backticks to format inline code, commands, identifiers, and file names.
- Start Python files with the copyright notice for Nikolay Larin and the `SPDX-License-Identifier: MIT` marker; add a module docstring.
- Document classes and functions with Sphinx-compatible docstrings. Use reStructuredText fields for parameters, return values, and raised exceptions when applicable.
- Add type annotations to every new function and method, including tests: annotate parameters other than `self` and `cls`, and always annotate return values.
- When writing or suggesting a Git commit message, base the description of changes strictly on the current diff.
  - For a commit linked to an issue, use the exact issue title followed by its number in parentheses as the subject, in the form `<issue title> (#<number>)`. Preserve the title's original tense. After a blank line, write a short past-tense paragraph describing the implementation step completed in this commit. Leave another blank line before the technical bullet list.
  - For a commit without an issue, write a concise past-tense subject identifying the primary technical or behavioral change. Leave a blank line before the technical bullet list.
  - In both cases, write the technical bullets in the past tense. Each bullet must name the concrete implementation detail, API, expression, rule, or behavior that changed and, when relevant, its resulting effect. Avoid vague summaries and do not mention unchanged behavior.
- Do not make Git commits unless explicitly requested by the user.
- Do not publish packages or upload anything to PyPI.
