# Install Pyscan

Choose one installation method. The Python distribution is named `pyscan-rs`. The Rust crate and executable are both named `pyscan`.

| Environment | Command |
| --- | --- |
| Isolated Python CLI | `pipx install pyscan-rs` |
| Active Python virtual environment | `python -m pip install pyscan-rs` |
| Rust toolchain | `cargo install pyscan` |
| Local checkout, from the repository root | `cargo install --locked --path .` |

The Python package ships a compiled executable where a matching wheel is available. Building from source requires Rust and Cargo. See [developer setup](../development/setup.md) for a local build without installing.

```bash
pyscan --version
pyscan --help
```

If your shell cannot find the command, check the installation directory on `PATH`. After a pipx installation, run `pipx ensurepath` and start a new shell if prompted.

Scans require network access to OSV. Directory scans also probe PyPI and run the `pip` command found on `PATH`. Activate the intended environment before relying on installed versions. No OSV API key is required.

Continue with the [quickstart](quickstart.md).
