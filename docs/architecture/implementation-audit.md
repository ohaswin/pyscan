# Architecture audit

This comparison uses the two architecture documents and root README as they appeared at `v2.1.3`, checked against Rust revision `671b99a`. To recover the original manifest, run `git show v2.1.3:architecture/ARCH_MANIFEST.md`.

| Earlier description | Evidence in the checkout |
| --- | --- |
| The README describes project traversal and SBOM-first selection | [Discovery](../internals/parser/discovery.md) reads one directory. Requirements, constraints and uv precede SBOMs. Only diagnostic lookup descends into subdirectories. |
| The manifest uses counters and an if/else chain | `FoundFileResult::add` keeps the lowest ordered enum variant and `find_import` matches it. |
| Dependency sources share broad tool support | [uv.lock](../internals/parser/uv-lock.md) is the only dedicated lockfile. Other tools depend on supported TOML declarations. |
| `VersionStatus::choose` and a one-argument scanner | [Dependency](data-models.md) uses `VersionSource` and a free `choose` function. The scanner also takes optional source context. |
| OSV initialization checks connectivity and uses vendored OpenSSL | [Osv::new](https://github.com/ohaswin/pyscan/blob/master/src/scanner/api.rs) builds a Rustls-backed reqwest client without a preflight. Directory startup probes PyPI separately. |
| Detail responses map directly to findings | [Matching](../internals/scanner/advisory-matching.md) drops failed fetches and applies a local version test. |
| Legacy display functions print safe packages and summaries | [display_results](../internals/display/index.md) chooses rich or plain output. Individual diagnostic summaries require source context. |
| Export behaves like normal reporting | [JSON](../usage/output-and-exit-codes.md) writes the batch body and returns before filtering or findings-based exit. |
| All exits occur in main and Docker always cleans up | [The scanner](../internals/scanner/index.md) exits directly on findings. Errors and findings can bypass cleanup. |
| No tests exist and Rust 1.70 suffices | [12 tests](../development/testing.md) run offline. `std::sync::LazyLock` alone requires Rust 1.80 or newer. Use current stable for locked dependencies. |

The old architecture README also described Docker as a possible future deprecation. It remains an active Clap subcommand. Its [filesystem effects](../internals/docker/index.md) matter more to callers than that historical speculation.

## Gaps against the project constitution

The constitution requires clear version provenance, incomplete-scan reporting and preservation of matches when details fail. The current report can label inferred versions “Installed”, omit failed lookups and lose the original package identity. Dedicated lockfile coverage and documentation of private code are also incomplete. These are implementation gaps, not guarantees offered by this release.

This audit documents existing behavior. It changes no scan logic.
