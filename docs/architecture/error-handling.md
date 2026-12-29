# Errors and incomplete scans

[PyscanError](https://github.com/ohaswin/pyscan/blob/master/src/error.rs) uses `thiserror` and a shared `Result<T>` alias. Pip, PyPI, Docker, OSV and parser variants hold messages. I/O, network, JSON and TOML variants can wrap underlying errors. Call sites choose whether to propagate, print or discard a failure.

| Event | Observed control flow |
| --- | --- |
| Directory unreadable or no known files | Discovery can report the same missing-input error |
| Invalid TOML | Deserialization propagates through `?` to `main` |
| Invalid SBOM JSON | Reader prints a warning and continues |
| Invalid requirement | Skipped, with a diagnostic in pedantic mode |
| pip and PyPI both fail during `choose` | Prints errors and returns an empty version string |
| Versionless package subcommand fails at PyPI | Propagates the error |
| Batch HTTP failure or invalid normal response | Returns an OSV error |
| One detail request fails | Failed result is discarded, potentially removing a finding |
| JSON file write fails | Propagates an I/O error |

A propagated error prints to stderr and exits with 1 in `main`. A nonempty report exits directly from `scanner::start` with the same status, which can bypass Docker cleanup. Clap handles argument errors separately.

**A zero exit code does not establish full scan coverage.** Review the selected input, dependency count and stderr. See [output semantics](../usage/output-and-exit-codes.md) and [known gaps](implementation-audit.md).
