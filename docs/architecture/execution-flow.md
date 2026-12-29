# Follow a scan

Suppose `requirements.txt` contains `requests==2.31.0` and `idna>=3`. The scanner keeps the first version and resolves the second before sending either query.

<div class="diagram-scroll" markdown="1" tabindex="0" role="region" aria-label="Scrollable diagram">

```mermaid
sequenceDiagram
    participant C as CLI
    participant P as Parser
    participant S as Scanner
    participant O as OSV
    C->>P: scan_dir
    P->>S: start(dependencies, source)
    S->>S: Resolve idna and index versions
    S->>O: POST /v1/querybatch
    O-->>S: Ordered batch results
    alt JSON export
        S-->>C: Write body and return empty findings
    else Normal report
        S->>S: Filter and deduplicate IDs
        loop Each unique retained ID, concurrently
            S->>O: GET /v1/vulns/{id}
            O-->>S: Advisory details
        end
        S->>S: Correlate, filter and render
        S-->>C: Return success or exit with findings
    end
```

</div>

1. `run` probes pip and PyPI for directory mode, schedules cache warming and calls `scan_dir`. Package mode goes straight to the scanner. Docker mode first copies files.
2. Discovery retains a single input type. Its reader accumulates a vector and, where possible, a source snapshot.
3. `scanner::start` creates the OSV client. `query_batched` resolves versions, posts the batch and chooses the export or reporting path.
4. Normal reporting pairs responses with queries by position. Each retained advisory must have fetched details and pass the local version check.
5. The client invokes `display_results`. The scanner exits with 1 for retained findings. A propagated error instead reaches `main`, which prints it and exits with 1.

See [data ownership](data-models.md), [concurrency](concurrency.md) and [failure paths](error-handling.md).
