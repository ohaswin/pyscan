# Test the scanner

After Cargo has cached dependencies, run the suite without accessing the crate registry.

```bash
cargo test --locked --offline
cargo test --locked --offline -- --list
cargo test --locked --offline parser::extractor
```

At `671b99a` the suite has 12 unit tests in inline `#[cfg(test)]` modules.

| Module | Tests | Coverage |
| --- | --- | --- |
| `parser::structs` | 3 | Equal-priority retention, lower-priority rejection and higher-priority replacement |
| `parser::extractor` | 7 | Standard-library exclusions, third-party imports, aliases, dotted imports and multiple names or lines |
| `utils` | 2 | Package-name normalization |

## Testing changes

For an extractor, pass representative valid and malformed inputs directly and assert name, version and comparator together. Test filename discovery separately from the priority accumulator. A manually constructed `FoundFile` bypasses filename recognition.

For scanner changes, use recorded or simulated batch and detail responses. Include empty results, duplicate IDs, missing details, ignored advisories and versions at range boundaries. Use subprocesses for CLI status assertions because findings can terminate the process. The current suite does not exercise those network and exit paths.

Cargo's `--offline` controls Cargo itself. A live CLI scan still contacts external services.
