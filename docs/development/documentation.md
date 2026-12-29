# Maintain the documentation

From the repository root, create an isolated environment and install the pinned documentation tools.

```bash
python -m venv .venv-docs
source .venv-docs/bin/activate
python -m pip install -r requirements-docs.txt
mkdocs serve
```

On Windows PowerShell, activate with `.venv-docs\Scripts\Activate.ps1`. Open the address printed by MkDocs, normally `http://127.0.0.1:8000/`. The preview reloads when a page changes.

## Before submitting

- Add each page to `nav` in `mkdocs.yml`. Use relative Markdown links between pages and repository links for source files.
- Keep examples small. Label illustrative output and avoid promising live advisory results.
- Check the [audit](../architecture/implementation-audit.md) and [revision history](../architecture/evolution.md) when changing previously documented behavior.
- Run `mkdocs build --strict`. Inspect diagrams, tables, search and navigation on narrow and wide screens. The generated `site/` directory is ignored.

The legacy architecture paths point here through the [architecture overview](../architecture/overview.md). Keep implementation details in the module guides to avoid maintaining two competing descriptions.
