# Read your first scan

Use a disposable directory to see exactly what Pyscan reads. This POSIX shell example creates a manifest without installing either package.

```bash
sample=$(mktemp -d)
printf '%s\n' 'requests==2.31.0' 'idna==3.6' > "$sample/requirements.txt"
pyscan --pedantic --dir "$sample"
```

Both versions are pinned, so Pyscan sends those versions to OSV. `--pedantic` bypasses local exclusions. The live advisory set can change.

## Read a finding

An illustrative plain-text row looks like this. The ID and values are examples.

```text
HIGH    example-lib    1.2.0    >= 1.2.1    GHSA-xxxx-yyyy-zzzz
```

1. Check that the package and version match your deployment. The “Installed” column can contain a declared or inferred version.
2. Look up the advisory ID on [OSV](https://osv.dev/) and check the affected versions. The fix column is a suggestion derived from advisory data.
3. Update your dependency declaration and regenerate the lockfile as appropriate. Run your tests, then repeat the scan against the input you deploy.

A clean-looking report can omit dependencies or failed lookups. Compare the selected input and count with your expectation before drawing conclusions. See [report limitations](../usage/output-and-exit-codes.md).
