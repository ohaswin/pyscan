# Architecture overview

Pyscan is a single Rust binary. The parser calls the scanner directly, and the OSV client calls the renderer before returning its findings. There is no separate server, persistent database or worker process.

<div class="diagram-scroll" markdown="1" tabindex="0" role="region" aria-label="Scrollable diagram">

```mermaid
flowchart TD
    CLI["CLI · main.rs"] -->|directory| Parser["Parser"]
    CLI -->|image| Docker["Docker CLI adapter"]
    Docker -->|copied directory| Parser
    CLI -->|package| Scanner["Scanner"]
    Parser -->|dependencies and optional source| Scanner
    Scanner --> Client["OSV client"]
    Client -.->|unresolved version| Versions["pip cache or PyPI"]
    Client -->|batch and details| OSV["api.osv.dev"]
    Client -->|normal report| Display["Display"]
    Client -->|raw export| JSON["JSON file"]
```

</div>

## Code map

| Responsibility | Entry point | Read next |
| --- | --- | --- |
| Parse arguments and select a path | [main.rs](https://github.com/ohaswin/pyscan/blob/master/src/main.rs) | [CLI](../internals/cli/index.md) |
| Copy a container path | [docker/mod.rs](https://github.com/ohaswin/pyscan/blob/master/src/docker/mod.rs) | [Docker](../internals/docker/index.md) |
| Select and parse files | [parser/mod.rs](https://github.com/ohaswin/pyscan/blob/master/src/parser/mod.rs) | [Parser](../internals/parser/index.md) |
| Query and filter advisories | [scanner/mod.rs](https://github.com/ohaswin/pyscan/blob/master/src/scanner/mod.rs) | [Scanner](../internals/scanner/index.md) |
| Format results | [display/mod.rs](https://github.com/ohaswin/pyscan/blob/master/src/display/mod.rs) | [Display](../internals/display/index.md) |
| Resolve versions and read settings | [utils.rs](https://github.com/ohaswin/pyscan/blob/master/src/utils.rs) | [Utilities](../internals/utilities/index.md) |
| Represent failures | [error.rs](https://github.com/ohaswin/pyscan/blob/master/src/error.rs) | [Error handling](error-handling.md) |

The parser keeps source text locally for optional diagnostics. OSV receives package names, versions and the PyPI ecosystem. PyPI lookups include the package name in the URL. Consider this data flow when scanning private projects.

Follow the [execution sequence](execution-flow.md) or see [how the design evolved](evolution.md).
