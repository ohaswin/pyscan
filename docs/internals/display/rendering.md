# Rendering and severity

`detect_output_mode` checks for `NO_COLOR` first, then `CLICOLOR_FORCE` with a value other than `0`, then whether stdout is a terminal. Banners, progress, icons and the summary also make direct terminal checks. A forced mode can therefore mix styles.

## Severity order

| Label | Database severity | Numeric fallback |
| --- | --- | --- |
| CRIT | CRITICAL | ≥ 9 |
| HIGH | HIGH | ≥ 7 and < 9 |
| MED | MODERATE | ≥ 4 and < 7 |
| LOW | LOW | < 4 |
| UNKN | Other or unavailable | No usable number |

The numeric fallback applies only when `database_specific` is absent. It parses the first severity score as a number. A CVSS vector string is not evaluated. Derived enum ordering puts Critical first. The summary uses the minimum enum value and can print `NONE` for unknown risk even when there are findings.

## What gets counted

The rich table sorts rows by severity and package name. One dependency can produce multiple rows. Plain mode emits five tab-separated fields per advisory. Both summaries count retained dependency records.

The progress indicator appears on a terminal after version resolution. Fewer than 20 entries get a spinner, otherwise a bar. Increments follow results with a `vulns` array. The recorded duration excludes startup, version selection and final rendering. See [output examples](../../usage/output-and-exit-codes.md).
