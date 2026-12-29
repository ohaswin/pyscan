# Data models and ownership

The central contract is [Dependency](https://github.com/ohaswin/pyscan/blob/master/src/parser/structs.rs). An extractor can leave a version unresolved. A query cannot.

| Stage | Representation | Rule |
| --- | --- | --- |
| Discovery | `FoundFileResult` | Owns paths of the winning `FileTypes` variant |
| Extraction | `Vec<Dependency>` | Each entry has a name, optional version, optional comparator and `VersionSource` |
| Context | `Option<SourceContext>` | Owns a path string and file contents for diagnostics |
| Request | `QueryBatched` | Queries retain input order and use ecosystem `PyPI` |
| Response | `QueryResponse` | Each position can contain multiple advisory IDs |
| Details | `HashMap<String, Vuln>` | One fetched advisory per unique ID |
| Report | `Vec<ScannedDependency>` | Each entry groups retained advisories with a display name and version |

## Follow the version field

`requests>=2.28` enters with version `Some("2.28")` and a non-equality comparator. The scanner replaces the bound with the chosen release and clears the comparator. Both `to_query` and `vecdep_to_hashmap` unwrap the resulting option. An empty string can still pass that check.

The reader lends extractors a mutable vector, then moves it into the scanner. Display borrows the resulting slice and mutates a separate normalized name-to-version map to calculate remaining counts. Repeated names can overwrite prior map values even though the original query vector retains duplicates.

`VersionSource` records a parser hint. The scanner decides from the version and comparator and does not consistently update provenance. See [advisory correlation](../internals/scanner/advisory-matching.md).
