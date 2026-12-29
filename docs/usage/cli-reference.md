# CLI reference

```text
pyscan [OPTIONS]
pyscan [OPTIONS] package --name NAME [--version VERSION]
pyscan [OPTIONS] docker --name IMAGE --path DIRECTORY
```

Place top-level options **before** the subcommand. Without a subcommand, Pyscan scans a directory.

## Top-level options

| Option | Effect |
| --- | --- |
| `-d`, `--dir DIRECTORY` | Choose the directory for a normal scan. Defaults to the working directory. |
| `-o`, `--output FILENAME` | Write the raw batch response for a lowercase `.json` suffix. Other suffixes continue with terminal reporting. |
| `--pip` | Try local pip first for unresolved dependencies, then PyPI. This is also the default. |
| `--pypi` | Skip the pip lookup for unresolved versions unless `--pip` is also set. |
| `--cache-off` | Request that startup skip cache warming. Pip can still run and the cache can still initialize. |
| `-i`, `--ignorevulns "ID1 ID2"` | Add space-separated OSV IDs as one quoted argument. |
| `-p`, `--pedantic` | Bypass both ignore sources and print requirement parse errors. |
| `-h`, `--help` | Show help for the current command. |
| `-V`, `--version` | Print the CLI version. |

## Subcommands

- `package -n NAME [-v VERSION]` accepts `--name` and `--version`. Without a version it queries PyPI directly, even if the package is installed. It bypasses directory discovery.
- `docker -n IMAGE -p DIRECTORY` accepts `--name` and `--path`. Here `-p` means the path inside the image. Read the [Docker precautions](docker.md) before use.
- `pyscan help package` and `pyscan docker --help` show command-specific help.

For example, `pyscan --pedantic package -n requests -v 2.31.0` checks an exact release with exclusions disabled. See [version selection](version-resolution.md) and [exit codes](output-and-exit-codes.md).
