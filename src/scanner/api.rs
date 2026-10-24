use super::{
    super::utils,
    models::{Query, QueryBatched, QueryResponse},
};
use crate::{display, parser::structs, ARGS, VULN_IGNORE};
use crate::{
    error::PyscanError,
    parser::structs::ScannedDependency,
    scanner::models::Vuln,
};
/// provides the functions needed to connect to various advisory sources.
use crate::{parser::structs::Dependency, scanner::models::Vulnerability};
use display::SourceContext;
use futures::future;
use reqwest::{self, Client, Method};
use std::{env, fs, time::Instant};

/// OSV provides a distributed database for vulns, with a free API
#[derive(Debug)]
pub struct Osv {
    /// check if the host is online
    #[allow(dead_code)]
    pub online: bool,
    #[allow(dead_code)]
    pub last_queried: String,
    /// the Client which handles the API.
    client: Client,
}

impl Osv {
    pub async fn new() -> crate::error::Result<Osv> {
        let version = utils::get_version();
        let pyscan_version = format!("pyscan {}", version);
        let client = reqwest::Client::builder()
            .user_agent(pyscan_version)
            .build()
            .map_err(|e| PyscanError::Osv(format!("Could not build the network client: {e}")))?;

        Ok(Osv {
            online: true,
            last_queried: utils::get_time(),
            client,
        })
    }

    pub async fn _query(&self, d: Dependency) -> crate::error::Result<Option<Vulnerability>> {
        let version = match d.version {
            Some(v) => v,
            None => utils::get_package_version_pypi(d.name.as_str()).await?,
        };

        Ok(self._get_json(d.name.as_str(), &version).await)
    }

    pub async fn query_batched(
        &self,
        mut deps: Vec<Dependency>,
        source: Option<SourceContext>,
    ) -> crate::error::Result<Vec<ScannedDependency>> {
        // Resolve versions that are absent or only range-constrained.
        //
        // A dependency declared as `pydantic>=1.13.0` carries:
        //   version    = Some("1.13.0")  — the lower bound, NOT an installed version
        //   comparator = Some(Ge)        — a range operator
        //
        // Querying OSV with the literal lower bound is wrong: the version may not
        // even exist on PyPI, producing a silent false-negative.  We must resolve
        // range-constrained deps to the actually-installed (pip) or latest (PyPI)
        // concrete version before forming the OSV query.
        //
        // Pinned deps (`==`) and lockfile-derived deps (comparator = None, version
        // already resolved by the uv.lock parser) are left as-is.
        let _ = future::join_all(deps.iter_mut().map(|d| async {
            let needs_resolution = match &d.comparator {
                // No version at all — always resolve.
                None if d.version.is_none() => true,
                // Pinned exact version or lockfile-resolved — keep as-is.
                None => false,
                Some(pep_508::Comparator::Eq) => false,
                // Any range operator (>=, <=, >, <, ~=, !=) — resolve to real version.
                Some(_) => true,
            };
            if needs_resolution {
                d.version = Some(structs::choose(d.name.as_str()).await);
                // After resolution the version is concrete; clear the range comparator
                // so downstream code (display, to_query) never sees a stale bound.
                d.comparator = None;
            }
        }))
        .await;

        let bar = display::create_scan_progress(deps.len());
        let scan_start = Instant::now();

        let imports_info = utils::vecdep_to_hashmap(&deps);

        let url = "https://api.osv.dev/v1/querybatch";

        let queries: Vec<Query> = deps.iter().map(|d| d.to_query()).collect();
        let batched = QueryBatched::new(queries);

        let body = serde_json::to_string(&batched).map_err(|e| PyscanError::Json { source: e })?;

        let response = self
            .client
            .request(Method::POST, url)
            .body(body)
            .send()
            .await
            .map_err(|e| {
                PyscanError::Osv(format!("Could not fetch a response from osv.dev: {e}"))
            })?;

        if response.status().is_client_error() {
            return Err(PyscanError::Osv(
                "Failed connecting to OSV. [Client error]".to_string(),
            ));
        } else if response.status().is_server_error() {
            return Err(PyscanError::Osv(
                "Failed connecting to OSV. [Server error]".to_string(),
            ));
        }

        let restext = response
            .text()
            .await
            .map_err(|e| PyscanError::Osv(format!("Failed to read OSV response: {e}")))?;

        let mut scanneddeps: Vec<ScannedDependency> = Vec::new();

        // Handle --output flag for JSON export
        if ARGS.get().unwrap().output.is_some() {
            let filename = ARGS.get().unwrap().output.as_ref().unwrap();
            if filename.ends_with(".json") {
                if let Ok(dir) = env::current_dir() {
                    fs::write(dir.join(filename), &restext)
                        .map_err(|e| PyscanError::Io { source: e })?;
                    return Ok(scanneddeps);
                }
            }
        }

        let parsed: QueryResponse = serde_json::from_str(&restext)
            .map_err(|e| PyscanError::Osv(format!(
                "Invalid parse of API response at scanner/api::query_batched\nThis is usually due to an unforeseen API response or a malformed source file.\n{e}"
            )))?;

        let mut imports_info = imports_info;

        let mut unique_ids_to_fetch: std::collections::HashSet<String> =
            std::collections::HashSet::new();

        // Extraction Phase
        for vres in &parsed.results {
            if let Some(vulns) = &vres.vulns {
                for qv in vulns {
                    let should_ignore = (VULN_IGNORE.contains(&qv.id)
                        || ARGS.get().unwrap().ignorevulns.contains(&qv.id))
                        && !ARGS.get().unwrap().pedantic;

                    if should_ignore {
                        println!("Ignoring vuln with ID: {}", qv.id);
                    } else {
                        unique_ids_to_fetch.insert(qv.id.clone());
                    }
                }
            }
        }

        // Fetch Phase
        let fetched_vulns: Vec<Vuln> =
            future::join_all(unique_ids_to_fetch.iter().map(|id| self.vuln_id(id)))
                .await
                .into_iter()
                .filter_map(|r| r.ok())
                .collect();

        // Assembly Phase
        let mut vuln_map: std::collections::HashMap<String, Vuln> =
            std::collections::HashMap::new();
        for vuln in fetched_vulns {
            vuln_map.insert(vuln.id.clone(), vuln);
        }

        for (vres, dep) in parsed.results.into_iter().zip(deps.iter()) {
            if let Some(vulns) = vres.vulns {
                let installed_version = dep.version.as_deref().unwrap_or("");
                let mut vecvulns: Vec<Vuln> = Vec::new();
                for qv in vulns {
                    if let Some(v) = vuln_map.get(&qv.id) {
                        if is_version_affected(v, installed_version) {
                            vecvulns.push(v.clone());
                        }
                    }
                }

                let structvuln = Vulnerability { vulns: vecvulns };
                if let Some(ref b) = bar {
                    b.inc(1);
                }

                if structvuln.vulns.is_empty() {
                    continue;
                }
                scanneddeps.push(structvuln.to_scanned_dependency(&imports_info));
            }
        }

        display::finish_progress(bar, scanneddeps.len());

        let scan_duration = scan_start.elapsed();

        // --- passing to display module starts here ---
        display::display_results(
            &scanneddeps,
            &mut imports_info,
            source.as_ref(),
            scan_duration,
        );
        Ok(scanneddeps)
    }

    /// get a Vuln from a vuln ID from OSV
    pub async fn vuln_id(&self, id: &str) -> crate::error::Result<Vuln> {
        let url = format!("https://api.osv.dev/v1/vulns/{id}");

        let response = self
            .client
            .request(Method::GET, url)
            .send()
            .await
            .map_err(|e| {
                PyscanError::Osv(format!(
                    "Could not fetch a response from osv.dev [vuln_id]: {e}"
                ))
            })?;

        if response.status().is_client_error() {
            eprintln!("Failed connecting to OSV. [Client error]")
        } else if response.status().is_server_error() {
            eprintln!("Failed connecting to OSV. [Server error]")
        }

        let restext = response
            .text()
            .await
            .map_err(|e| PyscanError::Osv(format!("Failed to read OSV vuln response: {e}")))?;

        let parsed: Vuln = serde_json::from_str(&restext).map_err(|e| {
            PyscanError::Osv(format!(
                "Invalid parse of API response at scanner/api::vuln_id\n{e}"
            ))
        })?;

        Ok(parsed)
    }

    pub async fn _get_json(&self, name: &str, version: &str) -> Option<Vulnerability> {
        let url = r"https://api.osv.dev/v1/query";

        let body = Query::new(version, name);
        let body = serde_json::to_string(&body).unwrap();

        let res = self
            .client
            .request(Method::POST, url)
            .body(body)
            .send()
            .await;

        if let Ok(response) = res {
            if response.status().is_client_error() {
                eprintln!("Failed connecting to OSV. [Client error]")
            } else if response.status().is_server_error() {
                eprintln!("Failed connecting to OSV. [Server error]")
            }
            let restext = response.text().await.unwrap();
            if restext.len() >= 3 {
                serde_json::from_str(&restext).ok()
            } else {
                None
            }
        } else {
            eprintln!("Could not fetch a response from osv.dev");
            None
        }
    }
}

/// Returns true if `installed_version` falls within any of the affected ranges
/// for the given `Vuln`. Uses lenient semver parsing to handle pre-release
/// versions like `2.1.0b2`.
fn is_version_affected(vuln: &Vuln, installed_version: &str) -> bool {
    use lenient_semver::Version as LenientVersion;

    let installed = match LenientVersion::parse(installed_version) {
        Ok(v) => v,
        // If we can't parse the installed version, be conservative and report it.
        Err(_) => return true,
    };

    let mut has_ecosystem_range = false;

    for affected in &vuln.affected {
        if let Some(ranges) = &affected.ranges {
            for range in ranges {
                if range.range_type != "ECOSYSTEM" {
                    continue;
                }
                has_ecosystem_range = true;

                let mut introduced: Option<LenientVersion> = None;

                for event in &range.events {
                    if let Some(ref intro_str) = event.introduced {
                        if intro_str == "0" {
                            introduced = LenientVersion::parse("0.0.0").ok();
                        } else {
                            introduced = LenientVersion::parse(intro_str).ok();
                        }
                    }
                    if let Some(ref fixed_str) = event.fixed {
                        let fixed = match LenientVersion::parse(fixed_str) {
                            Ok(v) => v,
                            Err(_) => return true,
                        };
                        let intro_ok = match &introduced {
                            Some(intro) => installed >= *intro,
                            None => true,
                        };
                        if intro_ok && installed < fixed {
                            return true;
                        }
                        introduced = None;
                    }
                }

                if let Some(ref intro) = introduced {
                    if installed >= *intro {
                        return true;
                    }
                }
            }
        }

        if let Some(versions) = &affected.versions {
            if versions.iter().any(|v| v == installed_version) {
                return true;
            }
        }
    }

    if !has_ecosystem_range {
        return true;
    }

    false
}
