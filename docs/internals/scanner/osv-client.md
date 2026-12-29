# OSV client

[Osv::new](https://github.com/ohaswin/pyscan/blob/master/src/scanner/api.rs) builds a reqwest client with a `pyscan <version>` user agent. Its `online` field starts as true without a network probe. The package subcommand also uses the batch path. The older `_query` helper is outside normal dispatch.

## Batch request

`query_batched` posts a serialized body to `https://api.osv.dev/v1/querybatch`. For one input the shape is:

```json
{"queries":[{"version":"3.6","package":{"name":"idna","ecosystem":"PyPI"}}]}
```

It checks for client and server errors, reads the body, then takes the [export branch](../../usage/output-and-exit-codes.md) if requested. Normal operation decodes `QueryResponse`. There is one batch per scan with no explicit chunking, retry loop or pagination handling.

## Detail requests

For each returned ID, the client consults the file and CLI exclusions unless pedantic mode is active. A `HashSet` deduplicates retained IDs across packages. `join_all` awaits `GET https://api.osv.dev/v1/vulns/{id}` for each one.

Successful records populate a map keyed by advisory ID. The client prints some HTTP errors but discards failed detail results through `filter_map(|r| r.ok())`. A batch match alone cannot reach the normal report. See [matching](advisory-matching.md).
