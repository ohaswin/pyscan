# How Pyscan evolved

The dates below follow the local Git history. Each revision identifies a change in the scan path.

| Period | Evidence | Design change |
| --- | --- | --- |
| May–June 2023 | `d11b0fd`, `2b154c1`, `0ec4365` | Initial CLI, container cleanup and a batch request with shared reporting |
| July 2023 | `ead511e` | Pyproject parsing and pip detection fixes |
| April 13, 2026 | `8392d8e`, `6083166`, `337c329` | uv input, shared errors, async Docker commands and the v2 terminal display |
| April 19–22 | `413e7d9`, `743adfb`, `6d6ffc9`, `1766c51`, `25a62ee` | Removed OSV preflight, deduplicated detail requests, added SBOMs, import annotations and requirement preprocessing |
| April 26 | `39c6720`, `c1e2004`, `73251f1` | Rustls, ordered source selection and a version-source enum |
| June 1–3 | `5bd5180`, `61dd4a7`, `5c64689`, `1521110` | Comparator-aware resolution and a correction to preserve uv locked versions, released as `v2.1.3` |
| October 24 | `671b99a` | Updated import extraction, package-name normalization and affected-version checks after the release |

## Compare the checkout with the release

```bash
git log --oneline -- architecture/
git diff v2.1.3..671b99a -- src
git show 671b99a --stat
```

The CLI version string stayed at 2.1.3. Use the revision when reproducing behavior, especially for [import extraction](../internals/parser/python-imports.md) and [advisory matching](../internals/scanner/advisory-matching.md). The [audit](implementation-audit.md) records which earlier descriptions became misleading.
