# Extend Pyscan

Use a small fixture that demonstrates the new behavior and the neighboring behavior it must preserve. Document new Rust items with rustdoc, including private helpers, and explain assumptions in tests and scripts.

## Add a dependency format

1. Add a `FileTypes` variant at the intended priority and map filenames in `file_name_to_type`.
2. Add a `find_import` match arm and reader. Decide whether retaining file text for diagnostics is appropriate.
3. Implement the extractor. Preserve exact pins, retain unresolved comparators and clear a comparator when a locked version replaces its bound.
4. Test priority in both enumeration orders, malformed input and the version that reaches the scanner. Update the [input table](../usage/dependency-sources.md).

## Add a command or option

Extend `Cli` or `SubCommand` and route the new behavior through `run`. Check argument scope, short-name collisions and help output. Test defaults and interactions with existing flags. Update the [reference](../usage/cli-reference.md).

## Add an advisory source

The current OSV client also renders results. Separate collection from rendering before combining multiple providers. Keep package identity and provenance through merging, define advisory deduplication and exclusion rules, and preserve the free OSV path. Use fixture responses for partial failures.

## Add an output format

Choose whether the format represents raw responses or filtered findings. The existing JSON branch returns early. For a findings report, serialize after assembly, preserve the findings exit status and test file errors. Document fields, streams and status in [output and exit codes](../usage/output-and-exit-codes.md).
