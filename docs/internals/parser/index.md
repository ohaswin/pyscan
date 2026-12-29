# Parser

[mod.rs](https://github.com/ohaswin/pyscan/blob/master/src/parser/mod.rs) selects files and owns I/O. [extractor.rs](https://github.com/ohaswin/pyscan/blob/master/src/parser/extractor.rs) interprets text or structured values. [structs.rs](https://github.com/ohaswin/pyscan/blob/master/src/parser/structs.rs) defines discovery records, dependencies and the version chooser used by the scanner.

## From disk to dependencies

1. [Discovery](discovery.md) selects one file type and passes a borrowed slice of matching files to a reader.
2. The reader opens each file, parses TOML or JSON where appropriate, and lends a mutable dependency vector to the extractor.
3. The reader moves the accumulated vector and optional `SourceContext` into [the scanner](../scanner/index.md), including when the vector is empty.

| Reader | Input to extractor | Diagnostic context |
| --- | --- | --- |
| [Requirements and constraints](requirements.md) | Full text | Filename and contents |
| [Pyproject](pyproject.md), [uv](uv-lock.md) | TOML value | Path and contents |
| [SBOM](sbom.md) | JSON value | None |
| [setup.py](python-imports.md) | Full text | Path and contents |
| [Python imports](python-imports.md) | Buffered lines | None |

Source text is for diagnostic annotations. OSV queries use only the package information. See [data models](../../architecture/data-models.md) for the handoff.
