# PyPI release selection

[get_package_version_pypi](https://github.com/ohaswin/pyscan/blob/master/src/utils.rs) requests `https://pypi.org/pypi/{package}/json`. It checks the HTTP status and deserializes the release map.

1. Collect release keys and try `lenient_semver` on each.
2. Discard keys that fail parsing and convert accepted values to `semver::Version`.
3. Sort the versions and stringify the greatest one. An empty list returns a PyPI error.

The function does not solve dependency constraints or check file compatibility, yank status or interpreter requirements. Converting back to a string can change the spelling of a version. “Latest” in CLI help refers to this selection algorithm.

In `package` mode without a version, the error propagates. During directory resolution `choose` logs the error and returns an empty string. The separate startup request to `https://pypi.org` does not guarantee that an individual package lookup will work.
