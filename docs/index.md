# Pyscan

Pyscan is a Rust command-line tool that checks Python package versions against the free [OSV](https://osv.dev/) vulnerability database. You can scan a project without installing its dependencies, or check a single release.

```bash
pipx install pyscan-rs
pyscan package --name requests --version 2.31.0
```

For a project scan, run `pyscan` in the directory containing your dependency file. Pyscan selects **one input type**. If both `requirements.txt` and `uv.lock` exist, it reads the requirements file.

## Run a scan

| Your goal | Start here |
| --- | --- |
| Install the CLI and check a sample project | [Installation](getting-started/installation.md) · [First scan](getting-started/first-scan.md) |
| Understand which packages were checked | [Input priority](usage/dependency-sources.md) · [Version selection](usage/version-resolution.md) |
| Use Pyscan in a script | [CLI reference](usage/cli-reference.md) · [Output and exit codes](usage/output-and-exit-codes.md) |
| Investigate unexpected results | [Troubleshooting](usage/troubleshooting.md) |

!!! warning "Using JSON in CI"
    A successful `-o report.json` export exits with status 0 even if the response contains advisories. Run the normal scan separately for a findings-based status.

## Explore the code

The CLI selects an input, the parser extracts dependencies, and the scanner resolves versions and queries OSV. The display module turns retained advisories into terminal output.

Follow [one scan through the code](architecture/execution-flow.md), explore the [module map](architecture/overview.md), or [build from source](development/setup.md).

These pages describe the checkout at `671b99a`. Both this checkout and the earlier `v2.1.3` tag report version 2.1.3. See [what changed](architecture/evolution.md) and the [implementation audit](architecture/implementation-audit.md).
