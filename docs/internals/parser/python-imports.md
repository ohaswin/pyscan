# Python source and setup.py

Pyscan reads source text without executing Python. [Two different extractors](https://github.com/ohaswin/pyscan/blob/master/src/parser/extractor.rs) handle source files.

## setup.py

A regular expression captures the contents of a literal `install_requires = [...]` list. The extractor splits on commas, strips double quotes and backslashes, then parses each item as a requirement.

```python
setup(install_requires=["requests==2.31.0", "idna"])
```

Computed lists, single-quoted entries and specifiers containing commas can be missed or split incorrectly. A recognized `setup.py` takes precedence over general Python imports even when no dependencies are extracted.

## Import fallback

```python
import os, requests
from urllib3.util import Retry
import numpy as np
```

The line reader emits `requests`, `urllib3` and `numpy` as unresolved names. Anchored regular expressions handle direct imports and `from` statements. A built-in standard-library set and leading-underscore check suppress some names.

The regexes cannot reliably identify local modules, dynamic imports or distribution aliases such as `PIL` and `Pillow`. Repeated lines can produce duplicate queries. This pass reads top-level files only. The separate [diagnostic search](../display/diagnostics.md) looks for nearby import lines after a finding.
