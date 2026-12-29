# CLI dispatch

[main.rs](https://github.com/ohaswin/pyscan/blob/master/src/main.rs) derives `Cli` and `SubCommand` with Clap. The first access to `ARGS` parses the process arguments. Tokio drives `run`, which returns a shared [error result](../../architecture/error-handling.md).

| Branch | First action | Handoff |
| --- | --- | --- |
| Default | Print banner, probe pip and PyPI, schedule cache warm-up | `parser::scan_dir` with `--dir` or the current directory |
| Package | Keep the supplied version or ask PyPI directly | One `Dependency` with no comparator, passed to `scanner::start` without source text |
| Docker | Print image and path | [Copy files and scan](../docker/index.md) |

Both subcommands return before ordinary directory startup. Top-level settings such as exclusions remain available through `ARGS`. The hidden `skip` and `show` fields are parsed but have no active dispatch logic.

When adding a flag, update the Clap definition and its consumer, then compare top-level and subcommand help with the [CLI reference](../../usage/cli-reference.md). Flags with the same short spelling can mean different things across these scopes.
