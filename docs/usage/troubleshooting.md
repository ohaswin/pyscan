# Troubleshooting

## No recognized input

Check the exact [filenames and priority](dependency-sources.md) and verify directory permissions. An unreadable directory can look empty. Pass the directory containing the manifest directly to `-d`.

## Fewer packages than expected

Run `pyscan -p` interactively to see the selected source and requirement parse errors. Check for skipped `-r` includes, unsupported Poetry syntax, missing uv root metadata or incomplete SBOM entries. A higher-priority empty file still wins.

## Unexpected package or version

Compare `pip --version` and `pip show NAME` with the environment you deploy. Import names can differ from distribution names. Try an exact `pyscan package -n NAME -v VERSION` query to isolate discovery and resolution issues.

## Missing finding or summary

Check [ignore rules](ignoring-vulnerabilities.md), then review stderr. Detail request failures can silently drop matches. Plain output omits source diagnostics. A raw batch ID can also disappear after [affected-version filtering](../internals/scanner/advisory-matching.md).

## Connection or export error

Check access to `api.osv.dev` and `pypi.org`. For exports, create the parent directory first and use a lowercase `.json` suffix. Verify that the target is writable. See [error handling](../architecture/error-handling.md) for which failures stop the scan.
