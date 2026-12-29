# Source diagnostics and fixes

In rich mode, [build_diagnostic](https://github.com/ohaswin/pyscan/blob/master/src/display/diagnostic.rs) uses `miette` to render an advisory and a source span on stderr. It needs `SourceContext`. The package, SBOM and Python import paths supply none.

1. Start at the manifest's parent, defaulting to the working directory. Requirements readers store only a filename, so `--dir` can leave this search rooted elsewhere.
2. Replace hyphens in the package name with underscores. Look for the first trimmed Python line beginning with `import NAME` or `from NAME`.
3. Search through depth three, skipping hidden directories, `venv`, `env`, `site-packages` and `__pycache__`.
4. If no import matches, highlight the first case-insensitive occurrence in the manifest. If both searches fail, omit the diagnostic.

Prefix matching can select unrelated names. A highlighted import does not establish that vulnerable code executes. The summary shortens the advisory's `details` text with a target of 150 characters.

## Fix suggestions

For each affected record, `extract_fixed_version` prefers its first fixed event and prints `>= VERSION`. Otherwise it can suggest `> VERSION` using the last listed affected version. With no candidate it prints “No fix available yet”. Check the advisory's package and release branch before using the suggestion.
