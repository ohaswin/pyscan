# Software bills of materials

The [SBOM readers](https://github.com/ohaswin/pyscan/blob/master/src/parser/mod.rs) deserialize JSON from a file handle into a `serde_json::Value`. The [extractors](https://github.com/ohaswin/pyscan/blob/master/src/parser/extractor.rs) require two string fields per entry.

## CycloneDX

For `bom.json` or `cyclonedx.json`, the reader visits top-level `components`.

```json
{"components":[{"name":"idna","version":"3.6"}]}
```

## SPDX

For `spdx.json` or `bom.spdx.json`, the reader visits top-level `packages`.

```json
{"packages":[{"name":"idna","versionInfo":"3.6"}]}
```

These minimal parser examples omit unrelated schema fields. Each produces the same concrete version. Missing fields are skipped. The parser does not validate a full SBOM schema, traverse nested components, or infer ecosystems from package URLs.

All entries are queried as PyPI packages. Filter mixed-ecosystem inventories before scanning. The readers omit source context, so rich scans cannot annotate SBOM lines. Invalid JSON produces a message and the reader continues.
