# Build from source

Use a current stable Rust toolchain with Cargo. The crate uses Rust 2021 and `std::sync::LazyLock`. The edition alone does not specify the minimum compiler for the locked dependency graph.

From the repository root:

```bash
cargo build --locked
cargo run --locked -- --help
cargo run --locked -- package --help
cargo run --locked -- docker --help
cargo test --locked
```

The first build may download crates. `--locked` keeps Cargo from silently changing the lockfile. The debug binary is `target/debug/pyscan` on Unix. Use `cargo build --release --locked` for the optimized binary.

## Start tracing a change

Read [the module map](../architecture/overview.md) and follow [one scan](../architecture/execution-flow.md). Use an isolated sample directory for manual testing so unrelated files cannot change parser selection.

Before submitting a change, document public and private code, add relevant [tests](testing.md), and update the matching [documentation pages](documentation.md). See the [contribution guide](https://github.com/ohaswin/pyscan/blob/master/CONTRIBUTING.md).
