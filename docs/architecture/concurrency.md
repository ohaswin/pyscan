# Concurrency and shared state

[main.rs](https://github.com/ohaswin/pyscan/blob/master/src/main.rs) starts a multithreaded Tokio runtime. Most work stays in the main future. Network operations overlap within two stages of [query_batched](https://github.com/ohaswin/pyscan/blob/master/src/scanner/api.rs).

| Stage | Scheduling | Consequence |
| --- | --- | --- |
| Directory startup | Synchronous `pip list` followed by a PyPI probe, then a spawned cache warm-up | Discovery can overlap warm-up, but the initial probe has already run |
| Resolution | `join_all` over mutable dependency entries | PyPI requests can overlap, while synchronous pip calls block the polling thread |
| Batch | One awaited HTTP POST | All version choices finish first |
| Advisory details | `join_all` over unique IDs | A shared client issues concurrent requests without an explicit concurrency cap |
| Rendering | Synchronous terminal and file operations | Source lookup can add time after the scan timer stops |

The Docker adapter uses `tokio::process::Command` and awaits each command in sequence. Directory reads, TOML parsing and file writes use synchronous operations.

## Process lifetime

`ARGS` uses `LazyLock<OnceLock<Cli>>`. `PIPCACHE` and `VULN_IGNORE` use `LazyLock` to load their values on first access. These values live for one process. A lookup racing cache warm-up can wait for initialization. The spawned task is never explicitly joined.

The number of detail requests scales with distinct retained IDs. Parsing, request size and memory also depend on input size. See [benchmarking](../development/benchmarking.md).
