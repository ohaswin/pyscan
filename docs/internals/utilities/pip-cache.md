# pip and its process cache

`SysInfo::new` calls `pip_list` during directory startup. `PipCache::init` can call it again because the probe stores availability rather than reusing the returned map.

`pip list --format=json` runs synchronously. The parser indexes names and versions using `pep503_normalize`, which lowercases names and collapses runs of dots, underscores and hyphens to one hyphen. For example, `Foo_Bar` and `foo.bar` share the key `foo-bar`.

| Cache state | Lookup behavior |
| --- | --- |
| Initialized, key present | Return the cached version |
| Initialized, key absent | Return a pip error to the chooser, which tries PyPI |
| Initialization failed | Run `pip show NAME` and look for a `Version: ` line |

Invalid JSON defaults to an empty list and can still count as successful initialization. The commands inspect stdout without requiring a successful exit status.

The warm-up condition in [main.rs](https://github.com/ohaswin/pyscan/blob/master/src/main.rs) is `!cache_off | pip_found`. An available pip can therefore trigger warming despite `--cache-off`. Later lookups can initialize the lazy cache independently. Nothing persists across invocations.
