# Output and exit codes

Interactive scans show a severity-sorted table and summary on stdout. Source diagnostics go to stderr when a matching location is available. Redirecting stdout normally produces tab-separated finding rows in this order.

```text
severity    dependency    version    suggested-fix    advisory-id
```

The stream also includes human-readable messages and a summary. It is unsuitable for direct ingestion as a TSV file. `NO_COLOR` requests plain results. `CLICOLOR_FORCE=1` requests rich results unless `NO_COLOR` is set. Some decorations check terminal status separately.

## Process status

| Status | Interpretation |
| --- | --- |
| 0 | No retained findings, or a successful raw JSON export |
| 1 | At least one retained finding, or a propagated scan error |
| 2 | Invalid CLI usage rejected by Clap |

Inspect stderr and the report to distinguish errors from findings. An empty result can reflect ignored IDs, skipped inputs or missing advisory details. The summary counts affected dependency records, so multiple advisories on one package can produce several rows but only one count.

## Raw JSON export

```bash
pyscan -o report.json package -n requests -v 2.31.0
```

This writes the OSV batch response body to the given path, overwriting an existing file. Relative paths use the working directory. An illustrative response for one query with no matches is `{"results":[{}]}`.

!!! warning "Do not use the export status as a CI gate"
    The successful write returns before response parsing, exclusions, detail fetching, range checks and rendering. Run a separate normal scan for findings. The two runs make separate requests.

See [OSV requests](../internals/scanner/osv-client.md) and [report rendering](../internals/display/rendering.md).
