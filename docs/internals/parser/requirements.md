# Requirements and constraints

Both filenames use `find_reqs_imports` and [extract_imports_reqs](https://github.com/ohaswin/pyscan/blob/master/src/parser/extractor.rs). Pyscan treats constraints as standalone input when selected. It does not merge them with requirements.

```text
requests==2.31.0  # pin
idna>=3,<4
urllib3
-r extras.txt
```

The first entry stays pinned. The second retains just the first parsed comparator and needs resolution. The third has no version. The include directive contributes nothing.

## Processing a line

The extractor joins lines ending in a backslash, skips leading directives and comments, removes whitespace-delimited comments outside quotes, and truncates trailing ` --` options such as hashes. It then calls `pep_508::parse`.

Version specs contribute one comparator and version. Bare names contribute unresolved dependencies. Direct URL specs do not enter the version branch. The extractor does not evaluate environment markers or recursively open included files. Parse errors are printed only with `--pedantic`.

The reader stores the filename without its directory in `SourceContext`. This affects [import annotations](../display/diagnostics.md) when using `--dir`.
