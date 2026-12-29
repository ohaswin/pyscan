# Which files are scanned?

Pyscan looks at immediate directory entries. It keeps every recognized file of the highest-priority type present and discards lower-priority types. Filenames are case-sensitive.

| Priority | Filename | What Pyscan reads |
| --- | --- | --- |
| 1 | `requirements.txt` | [Requirement lines](../internals/parser/requirements.md) |
| 2 | `constraints.txt` | Same parser, scanned independently |
| 3 | `uv.lock` | [Root project metadata and locked versions](../internals/parser/uv-lock.md) |
| 4 | `bom.json`, `cyclonedx.json` | CycloneDX components |
| 5 | `spdx.json`, `bom.spdx.json` | SPDX packages |
| 6 | `pyproject.toml` | [Project dependencies and selected Poetry tables](../internals/parser/pyproject.md) |
| 7 | `setup.py` | Literal `install_requires` list |
| 8 | Other `*.py` files | [Import names](../internals/parser/python-imports.md) |

For example, a project containing `constraints.txt` and `uv.lock` will scan only the constraints. Two CycloneDX aliases can both contribute entries. A failed parse does not trigger a lower-priority scan.

`poetry.lock`, `pdm.lock` and custom filenames such as `requirements-dev.txt` have no dedicated discovery rules. Hatch, Flit and PDM projects can be read through supported `pyproject.toml` fields. Pyscan does not run these tools to resolve an environment.

For [SBOMs](../internals/parser/sbom.md), supply Python packages only. Pyscan queries every extracted component as a PyPI package.
