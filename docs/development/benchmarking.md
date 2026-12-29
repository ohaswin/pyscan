# Benchmark a change

The [benchmark script](https://github.com/ohaswin/pyscan/blob/master/benchmarks/run_benchmarks.sh) compares the local release binary with `pip-audit` and `safety` on small, medium and large requirements datasets.

Use a Linux host with Bash, `hyperfine`, `pip-audit`, `safety`, `jq`, `curl` and `taskset`. The script pins commands to CPU 0. GNU `/usr/bin/time` enables optional memory measurements. Live requests require network access.

```bash
cargo build --release --locked
BENCH_RUNS=5 BENCH_WARMUP=3 bash benchmarks/run_benchmarks.sh
```

Inspect `benchmarks/results/benchmark_report.json` and the per-dataset logs. The script copies each dataset into a temporary directory under the recognized requirements filename. Hyperfine ignores nonzero status because findings can return 1. Verify each tool actually completed a scan before comparing times.

Compare identical datasets, revisions, tool versions and network conditions. CLI wall time includes work excluded from the [display timer](../internals/display/rendering.md). The separate `benchmarks/gen_graph.sh` runs Node scripts that regenerate tracked SVG assets. Review data paths before updating published graphs.
