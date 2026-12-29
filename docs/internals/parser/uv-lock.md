# uv.lock extraction

[extract_imports_uvlock](https://github.com/ohaswin/pyscan/blob/master/src/parser/extractor.rs) makes two passes over the TOML package array. It builds a name-to-version index, then finds a root package whose source contains `virtual = "."`.

```toml
[[package]]
name = "demo"
source = { virtual = "." }

[package.metadata]
requires-dist = [{ name = "idna", specifier = ">=3" }]

[[package]]
name = "idna"
version = "3.6"
```

Here the query uses `3.6`. The extractor reads root `metadata.requires-dist` and all groups in `metadata.requires-dev`, keeping the first declaration per name. Entries present only as transitive packages in the index do not generate queries. A missing virtual root prints a warning and yields no dependencies.

## Comparator handoff

- `==` preserves the declared value and equality comparator.
- A recognized range uses the indexed version and clears its comparator. Without an indexed version, the stripped bound can become the query version.
- An absent or unrecognized specifier uses the index when possible. A missing version then reaches normal resolution.

A single name key cannot represent multiple resolved versions for different environments. Later indexed versions can replace earlier ones. See [why the comparator is cleared](../../architecture/evolution.md).
