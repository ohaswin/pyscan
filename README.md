<h1 align="center">Pyscan</h1>

<p align="center">
  <img src="https://github.com/ohaswin/pyscan/actions/workflows/CI.yml/badge.svg" alt="CI">
  <img src="https://img.shields.io/github/license/ohaswin/pyscan?color=ff64b4" alt="License">
  <a href="https://pypi.org/project/pyscan-rs"><img src="https://img.shields.io/pypi/v/pyscan-rs?color=ff69b4" alt="PyPI"></a>
  <a href="https://crates.io/crates/pyscan"><img src="https://img.shields.io/crates/v/pyscan?color=ff64b4" alt="Crates.io"></a>
  <img src="https://img.shields.io/crates/d/pyscan?color=ff64b4&label=crates.io%20downloads" alt="Crates.io Downloads">
  <a href="https://pepy.tech/projects/pyscan-rs"><img src="https://static.pepy.tech/personalized-badge/pyscan-rs?period=total&units=INTERNATIONAL_SYSTEM&left_color=black&right_color=blue&left_text=PyPI+downloads" alt="PyPI Downloads"></a>
</p>

<p align="center">
  <img src="./benchmarks/assets/readme_benchmark.svg" alt="Pyscan Performance Benchmark">
</p>

Pyscan is a Rust CLI that checks Python package versions against the free
[OSV API](https://osv.dev/). It sends one batch of package queries and fetches
details for distinct advisory IDs in parallel.

[Documentation](docs/index.md) · [CLI reference](docs/usage/cli-reference.md) ·
[Architecture](docs/architecture/overview.md) · [Benchmark report](BENCHMARKS.md)

## Installation

You can install Pyscan via `pipx`, `pip` (compiled Python wheel) or `cargo` (native Rust binary):

```bash
# via pipx (recommended) (Note the "-rs" suffix)
pipx install pyscan-rs

# via pip (Note the "-rs" suffix) 
pip install pyscan-rs

# via Cargo
cargo install pyscan
```

## Usage

Simply run `pyscan` in your project's root directory, or point it to a specific source folder:

```bash
# Scan the current directory
pyscan

# Scan a specific directory
pyscan -d path/to/src
```

### Which dependencies are scanned?

Pyscan reads one directory and selects the first available input type in this order.

1. `requirements.txt`
2. `constraints.txt`
3. `uv.lock`
4. CycloneDX JSON
5. SPDX JSON
6. `pyproject.toml`
7. `setup.py`
8. Other Python files

See [supported filenames and formats](docs/usage/dependency-sources.md).
For unpinned requirements Pyscan normally tries local pip, then PyPI.
[Version selection](docs/usage/version-resolution.md) explains the limits of range handling.

**CI users** should review [output and exit codes](docs/usage/output-and-exit-codes.md).
A successful JSON export returns 0 even when OSV returns advisory IDs.

## Building and architecture

Use current stable Rust and run `cargo build --locked`. See the
[developer guide](docs/development/setup.md), [implementation audit](docs/architecture/implementation-audit.md)
and [MkDocs preview instructions](docs/development/documentation.md).

## Disclaimer

Pyscan is a highly optimized tool, but it hasn't been battle-hardened across every edge case yet. It does not guarantee your code is 100% safe from all vectors. I highly recommend using a layered security approach alongside tools like Dependabot, `pip-audit`, or Trivy. PRs and issues are warmly welcomed!

## Roadmap (As of April 2026)

- [x] Add cyclonedx and SPDX SBOM support.
- [ ] Persistent state representation of a project's security posture.
- [ ] Graphical DAG analysis of transitive dependencies.
- [ ] Improved reachability analysis for deep-nested imports.

## Donate

I started this project when I was a broke high school student, and now I'm a broke college student. If Pyscan has saved your CI/CD pipelines some precious time and RAM, consider buying me a coffee:

[![ko-fi](https://ko-fi.com/img/githubbutton_sm.svg)](https://ko-fi.com/Z8Z74DCR4)
