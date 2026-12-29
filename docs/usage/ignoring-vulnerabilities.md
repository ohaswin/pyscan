# Ignore specific advisories

Copy the exact advisory ID from the report. To ignore two IDs for one invocation, quote them together.

```bash
pyscan --ignorevulns "GHSA-xxxx-yyyy-zzzz GHSA-aaaa-bbbb-cccc"
```

For repeated scans, place one ID per line in `.pyscanignore`. Replace these illustrative IDs with your own.

```text
GHSA-xxxx-yyyy-zzzz
GHSA-aaaa-bbbb-cccc
```

Pyscan looks in the **working directory**, even when `--dir` points elsewhere. Only if that file is absent does it look under the platform configuration directory at `pyscan/.pyscanignore`. An unreadable local file prevents fallback. Lines are compared literally, so omit comments and surrounding spaces.

File entries and command-line IDs are combined. Matching IDs are skipped before detail requests, across all packages. Use `pyscan --pedantic` to review everything without either exclusion source. This also enables diagnostics for malformed requirement lines.

[JSON export](output-and-exit-codes.md) happens before exclusions. Ignored IDs can still appear there.
