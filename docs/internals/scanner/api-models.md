# API models

[models.rs](https://github.com/ohaswin/pyscan/blob/master/src/scanner/models.rs) contains Serde representations for both OSV and PyPI. The active structs select the fields consumed by Pyscan.

| Type | Role |
| --- | --- |
| `QueryBatched`, `Query`, `QueryPackage` | Ordered request entries with package name, ecosystem and version |
| `QueryResponse`, `QueryResult` | Ordered results with an optional `vulns` array |
| `QueryVuln` | Advisory `id` and `modified` timestamp |
| `Vuln` | Required ID, details and affected list, plus optional severity and database data |
| `Affected`, `Package`, `Range`, `Event` | Package identity, explicit versions and introduced/fixed events |
| `Vulnerability` | Local group of detailed records used to construct a `ScannedDependency` |
| `PypiResponse` | Map of release strings to optional file lists |

A minimal illustrative batch result with one match followed by one empty result is:

```json
{"results":[{"vulns":[{"id":"EXAMPLE-1","modified":"2026-01-01T00:00:00Z"}]},{}]}
```

Missing required fields can fail deserialization. For example, a detail record lacking `details` can disappear during collection, even if the batch contained its ID. The renderer derives diagnostic text from `details`. When updating these models, test missing optional objects and partially populated nested objects separately.
