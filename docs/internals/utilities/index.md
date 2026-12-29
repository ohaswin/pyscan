# Shared utilities

[utils.rs](https://github.com/ohaswin/pyscan/blob/master/src/utils.rs) contains the process-level helpers used by startup, version resolution and reporting. The resolution policy itself lives in [parser::structs::choose](https://github.com/ohaswin/pyscan/blob/master/src/parser/structs.rs).

```mermaid
flowchart TD
    A["Unresolved dependency"] --> B{"PyPI only?"}
    B -->|no| C["Look up local pip version"]
    B -->|yes| D["Read PyPI release keys"]
    C -->|found| E["Return version"]
    C -.->|miss or failure| D
    D -->|parsed| E
    D -->|failure| F["Print error and return empty string"]
```

The pip branch runs when `--pip` is set or `--pypi` is absent. This choice applies only to dependencies passed to `choose`. See [pip cache](pip-cache.md) and [PyPI fallback](pypi.md).

`get_vuln_ignores` loads [exclusions](../../usage/ignoring-vulnerabilities.md). `get_version` supplies the banner and user agent. `get_time` formats a UTC clock string. `vecdep_to_hashmap` builds the report index from resolved dependencies.
