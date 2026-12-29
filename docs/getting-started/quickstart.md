# Quickstart

From your project directory, run one of the following commands.

```bash
# Scan the current directory.
pyscan

# Scan a different directory.
pyscan --dir ./backend

# Check one exact release without reading a manifest.
pyscan package -n requests -v 2.31.0

# Ask PyPI for a version when no release is given.
pyscan package -n requests
```

Pass a **directory** to `--dir`. For a monorepo, run Pyscan separately in each service directory. To check a specific file type in isolation, copy the file under a [recognized name](../usage/dependency-sources.md) into a fresh directory.

A finding or a scan error can both produce status 1. Read the report and stderr together. For a worked example, follow the [first scan](first-scan.md).
