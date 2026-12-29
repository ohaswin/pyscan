# Scanner

[scanner::start](https://github.com/ohaswin/pyscan/blob/master/src/scanner/mod.rs) takes ownership of `Vec<Dependency>` and `Option<SourceContext>`. It constructs `Osv`, prints an interactive dependency count and awaits `query_batched`.

The client handles four stages.

1. **Resolve.** Preserve pins and concrete versions with no comparator. For missing versions or non-equality comparators, call [choose](../utilities/index.md) and clear the comparator.
2. **Request.** Build a normalized version map and an ordered batch of [query models](api-models.md). A successful raw export returns here.
3. **Assemble.** Exclude ignored IDs, fetch details concurrently and [check affected versions](advisory-matching.md).
4. **Report.** Stop the timer, call [display_results](../display/index.md) and return the collected dependencies.

A nonempty vector causes `std::process::exit(1)` inside `start`. An empty vector returns `Ok(())`. The result type therefore describes propagated errors, while findings use process control. This matters for [Docker cleanup](../docker/index.md) and subprocess tests.
