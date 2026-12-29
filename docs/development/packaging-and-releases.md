# Packaging and releases

[Cargo.toml](https://github.com/ohaswin/pyscan/blob/master/Cargo.toml) defines the `pyscan` executable. [pyproject.toml](https://github.com/ohaswin/pyscan/blob/master/pyproject.toml) names the Python distribution `pyscan-rs` and selects Maturin binary bindings.

## Local artifacts

```bash
cargo build --release --locked
maturin build --release
```

The second command requires Maturin. Check the resulting wheel in a clean environment with `pyscan --version` and `pyscan --help`. The repository's [Python launcher](https://github.com/ohaswin/pyscan/blob/master/python/pyscan/__main__.py) searches installation and user paths for the native executable, forwards arguments with `os.spawnv` and returns its status. The documented interface is the installed binary.

## CI and publication

The [GitHub workflow](https://github.com/ohaswin/pyscan/blob/master/.github/workflows/CI.yml) builds Linux, musllinux, Windows and macOS wheels plus a source distribution. It runs on main/master pushes, tags, pull requests and manual dispatch. The release job attests artifacts on tags or manual dispatch. Only tag refs enable the PyPI publish step. This workflow does not publish the Rust crate.

Before tagging, compare the Cargo version and lockfile with Clap's version, `utils::get_version`, the changelog and the documented revision. Run [tests](testing.md) and verify the packaged executable. A local build does not trigger publication.
