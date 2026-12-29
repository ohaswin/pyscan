# Display

[display_results](https://github.com/ohaswin/pyscan/blob/master/src/display/mod.rs) receives the retained dependencies, a mutable name-to-version map, optional source context and elapsed scan time. It removes reported names from the map, counts remaining keys and selects the worst severity across all advisories.

| Module | Responsibility |
| --- | --- |
| [theme.rs](https://github.com/ohaswin/pyscan/blob/master/src/display/theme.rs) | Detect output mode, classify severity and select colors and icons |
| [progress.rs](https://github.com/ohaswin/pyscan/blob/master/src/display/progress.rs) | Create and finish an indicatif spinner or progress bar |
| [table.rs](https://github.com/ohaswin/pyscan/blob/master/src/display/table.rs) | Flatten and sort advisories, build the table and diagnostic order |
| [diagnostic.rs](https://github.com/ohaswin/pyscan/blob/master/src/display/diagnostic.rs) | Select source spans, shorten details and suggest fixes |
| [card.rs](https://github.com/ohaswin/pyscan/blob/master/src/display/card.rs) | Format counts, risk and scan duration |

The map uses normalized keys, while removal uses the displayed package spelling. Casing and punctuation differences can inflate the “safe” count. Repeated names can also collapse in the map. Treat the summary as a report count, not a complete inventory.

See [rendering](rendering.md) and [source diagnostics](diagnostics.md).
