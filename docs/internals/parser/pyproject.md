# Project metadata

[extract_imports_pyproject](https://github.com/ohaswin/pyscan/blob/master/src/parser/extractor.rs) walks selected TOML tables, collects requirement strings, sorts and deduplicates identical strings, then parses each with the PEP 508 parser.

```toml
[project]
dependencies = ["requests==2.31.0"]

[project.optional-dependencies]
test = ["pytest>=8"]
docs = ["mkdocs"]
```

The extractor includes all optional groups in this example without checking which extras were installed. Different declarations for the same name can survive string deduplication.

## Poetry and other backends

The Poetry branch inspects `tool.poetry.dependencies` and `tool.poetry.dev-dependencies`. It converts `"^1.2"` to a lower bound and `"*"` to an unversioned name. This loses the caret upper bound. Ordinary string pins in these tables can be skipped. Nested dependency tables and modern Poetry groups do not have complete support.

Hatch, Flit and PDM projects using standard `project.dependencies` share the same reader. Backend-specific lockfiles and build-system requirements have no dedicated parser here. Compare [version selection](../../usage/version-resolution.md).
