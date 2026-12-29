# Which version is checked?

The version printed in a report is the version used for lookup. Its source depends on how the dependency was declared.

| Input | Selection |
| --- | --- |
| `requests==2.31.0` | Keep the exact pin |
| `requests>=2.28` or `requests` | Try pip, then PyPI |
| `uv.lock` range with a matching package record | Keep the resolved lockfile version |
| SBOM name and version | Keep the supplied version |
| `package -n requests` | Use PyPI directly |
| `package -n requests -v 2.31.0` | Use the supplied version |

For unresolved directory dependencies, `--pypi` skips the installed-version lookup. If both source flags are set, pip runs first. Neither flag overrides an exact pin.

!!! warning "Ranges are not solved"
    Given `requests>=2.28,<3`, Pyscan can select an installed release outside the range. It does not solve the full constraint set. PyPI fallback selects the highest release key its version parser accepts, which can differ from the release your installer chooses.

Check `pip --version` and `pip show requests` in the shell running Pyscan. A virtual environment under the scan directory is not automatically activated. For reproducible results, use concrete versions and check [lockfile limitations](../internals/parser/uv-lock.md).

See [pip cache behavior](../internals/utilities/pip-cache.md) and [PyPI selection](../internals/utilities/pypi.md).
