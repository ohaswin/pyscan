# File discovery

`scan_dir` calls `std::fs::read_dir` once. Each entry's filename passes through [FileTypes::file_name_to_type](https://github.com/ohaswin/pyscan/blob/master/src/parser/structs.rs). The match handles `setup.py` before the general `.py` suffix. Matching uses the filename alone, with no recursive traversal or file-content sniffing.

## Why enum order matters

`FileTypes` derives `Ord`. Earlier variants have higher scan priority. `FoundFileResult::add` compares each new entry with the current winner.

| Entry encountered | Retained files |
| --- | --- |
| `main.py` | `main.py` |
| `helpers.py` | Both Python files |
| `uv.lock` | Only `uv.lock` |
| `pyproject.toml` | Still only `uv.lock` |
| `requirements.txt` | Only `requirements.txt` |

A better type clears the vector, an equal type appends, and a lower type is ignored. The winner is independent of enumeration order, though ordering within a type follows the filesystem.

`find_import` dispatches on `priority_file_type`. Extraction failures do not restart selection. When adding a format, update the [priority table](../../usage/dependency-sources.md) and test both arrival orders.
