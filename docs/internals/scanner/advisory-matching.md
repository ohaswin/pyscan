# Correlate advisories with packages

[query_batched](https://github.com/ohaswin/pyscan/blob/master/src/scanner/api.rs) zips the ordered batch results with the original dependency vector. The shorter sequence limits the pairs. For each returned ID it looks up fetched details and checks the version sent in that position.

## Local version check

`is_version_affected` uses lenient semantic version parsing. For each `ECOSYSTEM` range it tracks `introduced` and `fixed` events. An introduction is inclusive and a fix is exclusive. Introduction `0` becomes `0.0.0`. A final introduction without a fix leaves an open interval.

For an advisory with only the interval `[1.2.0, 1.4.0)`, version `1.2.0` matches and `1.4.0` does not. An explicit exact string in `affected[].versions` can also retain the advisory.

An unparseable queried version or fix retains the match. A failed introduction parse leaves no lower bound. Without any ecosystem ranges the check retains the match by default. The loop considers all affected records without narrowing to the queried package. It does not implement full Python version semantics.

## Display identity

[View conversion](https://github.com/ohaswin/pyscan/blob/master/src/scanner/models.rs) takes the first affected package of the first retained advisory and looks up its normalized name in the version map. A missing key yields a parent-package message. Multiple versions under one normalized key collapse to the last value. For multi-package advisories, compare the displayed name and version with the original input.
